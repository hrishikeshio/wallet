import { weightedValidatorAbi } from "@slicekit/abi/wallet"
import { PublicKey, WebAuthnP256 } from "ox"
import {
  type Address,
  bytesToHex,
  concat,
  decodeFunctionResult,
  encodeFunctionData,
  type Hex,
  hashTypedData,
  hexToBytes,
  isAddress,
  isAddressEqual,
  isHex,
  keccak256,
  multicall3Abi,
  numberToHex,
  sha256,
  size,
  slice,
  stringToHex,
  zeroHash
} from "viem"
import { getCode, readContract } from "viem/actions"
import { assertSliceWalletAccountIndex } from "./accountIndex"
import { getSliceWalletChainPolicy } from "./chains"
import {
  sliceWalletKernelAddresses,
  sliceWalletSimulationMulticall
} from "./constants"
import { assertSliceWalletFactoryArgs } from "./factoryValidation"
import { kernelRootAbi } from "./kernel/abi"
import { kernelValidationType } from "./kernel/constants"
import { resolveSliceWalletDeployment } from "./kernel/deploymentProfiles"
import { predictKernelAddress } from "./kernel/factory"
import { getKernelValidatorValidationId } from "./kernel/permissionState"
import {
  getKernelTypedDataSignHash,
  readKernelTypedDataSignTail
} from "./kernel/typedDataSign"
import {
  getSliceWalletOwnerId,
  readSliceWalletOwnerKey,
  sliceWalletOwnerKeyPattern
} from "./ownerKey"
import {
  decodeSliceWalletWebAuthnAssertion,
  isSliceWalletP256LowSSignature
} from "./p256Server"
import { buildSliceWalletPermissionEnableTypedData } from "./permission"
import type {
  SliceWalletIndexedRootReader,
  SliceWalletRegisteredRootCredential
} from "./types/account"
import type { SliceWalletFrameSession } from "./types/frame"
import type { BuildSliceWalletPermissionEnableTypedDataParameters } from "./types/permission"
import {
  decodeSliceWalletRootApproval,
  getSliceWalletRootApprovalHash,
  getSliceWalletRootMessageApprovalHash,
  isSliceWalletRootOwner,
  sliceWalletPasskeyClientDataStart,
  verifySliceWalletRootApproval
} from "./weightedRoot"

const assertRootCredentialShape = (
  credential: SliceWalletRegisteredRootCredential
) => {
  if (!sliceWalletOwnerKeyPattern.test(credential.publicKey)) {
    throw new Error("Root credential must use an uncompressed P-256 key.")
  }
  if (hexToBytes(credential.credentialIdHash).length !== 32) {
    throw new Error("Root credential id hash must be 32 bytes.")
  }
}

/**
 * The install hash under which `credential` is an owner of `account`'s root
 * on `chainId`, or it throws: what every approval it signs for the account
 * binds. An account without code is held by the owners its factory data
 * installs, which must include the credential and derive the account: its
 * creation, under the creation salt (`assertSliceWalletFactoryArgs` takes
 * no other). A deployed account's is the install hash WeightedValidator
 * keeps, while the credential is an owner whose weight alone reaches the
 * root's threshold: one approval of its own (both of its keys) is the
 * root's.
 *
 * With `readIndexedRoot`, Slice's index answers whether the account is
 * deployed and which owners sign for it alone, in one query, while it is current, its negatives
 * included; the chain then answers only the install hash, which the index
 * doesn't hold. Without it, or where it can't answer, the chain is read: the
 * account's code, then the root, the install hash, the threshold and the
 * credential's owner slot in one call.
 */
export const assertSliceWalletRootCredentialControlsAccount = async ({
  account,
  accountFactory,
  accountFactoryData,
  accountIndex,
  chainId,
  client,
  credential,
  readIndexedRoot
}: {
  account: Address
  accountFactory?: Address
  accountFactoryData?: Hex
  accountIndex: number
  chainId: number
  client: BuildSliceWalletPermissionEnableTypedDataParameters["client"]
  credential: SliceWalletRegisteredRootCredential
  readIndexedRoot?: SliceWalletIndexedRootReader
}): Promise<Hex> => {
  const indexed =
    readIndexedRoot === undefined
      ? null
      : await readIndexedRoot({ account, chainId }).catch(() => null)
  const deployed =
    indexed?.deployed ??
    (await getCode(client, { address: account }).then(
      (code) => code !== undefined && code !== "0x"
    ))
  if (!deployed) {
    if (accountFactory === undefined || accountFactoryData === undefined) {
      throw new Error(
        "Undeployed wallet root verification requires factory data."
      )
    }
    const factoryCredential = await assertSliceWalletFactoryArgs({
      chainId,
      client,
      factory: accountFactory,
      factoryData: accountFactoryData
    })
    if (
      factoryCredential.accountIndex !==
        assertSliceWalletAccountIndex(accountIndex) ||
      !isSliceWalletRootOwner({
        owners: factoryCredential.rootOwners,
        publicKey: credential.publicKey
      })
    ) {
      throw new Error("Wallet factory data does not contain the claimed root.")
    }
    if (
      !isAddressEqual(
        predictKernelAddress({
          factory: accountFactory,
          implementation: resolveSliceWalletDeployment({
            chainId,
            factoryVersion: factoryCredential.factoryVersion
          }).implementation,
          nonce: BigInt(accountIndex),
          packages: factoryCredential.packages
        }),
        account
      )
    ) {
      throw new Error(
        "Wallet factory data does not derive the claimed account."
      )
    }
    return factoryCredential.rootInstallHash
  }

  assertRootCredentialShape(credential)
  const owner = getSliceWalletOwnerId(credential.publicKey)
  const owned = (owners: readonly Address[]) =>
    owners.some((held) => isAddressEqual(held, owner))
  if (indexed !== null && !owned(indexed.signers))
    throw new Error("The claimed credential is not an owner of the wallet.")
  // The index answered the owners: the chain answers the install hash.
  const root = await readSliceWalletRoot({
    account,
    chainId,
    client,
    owners: indexed === null ? [owner] : []
  })
  if (root.installHash === null || (indexed === null && !owned(root.signers)))
    throw new Error("The claimed credential is not an owner of the wallet.")
  return root.installHash
}

/**
 * A deployed account's root on `chainId`, in one call (Multicall3's
 * `aggregate3`): Kernel's root validation, WeightedValidator's install hash
 * and which of `owners` (owner ids, `getSliceWalletOwnerId`) hold weight,
 * and which of those sign for the account alone, their weight reaching the
 * threshold. Owners hold the root only while Kernel's root is
 * WeightedValidator: otherwise, where nothing is installed and where the
 * account has no code, the install hash is null and no owner is held. It
 * throws where any view fails.
 */
export const readSliceWalletRoot = async ({
  account,
  chainId,
  client,
  owners
}: {
  account: Address
  chainId: number
  client: BuildSliceWalletPermissionEnableTypedDataParameters["client"]
  owners: readonly Address[]
}) => {
  const { weightedValidator } = sliceWalletKernelAddresses
  // The registry's client names no chain: the manifest names the chain's
  // Multicall3.
  const multicallAddress =
    getSliceWalletChainPolicy(chainId).chain.contracts?.multicall3?.address ??
    sliceWalletSimulationMulticall
  const [root, installHash, ...reads] = await readContract(client, {
    abi: multicall3Abi,
    address: multicallAddress,
    args: [
      [
        {
          allowFailure: false,
          callData: encodeFunctionData({
            abi: kernelRootAbi,
            functionName: "root"
          }),
          target: account
        },
        {
          allowFailure: false,
          callData: encodeFunctionData({
            abi: weightedValidatorAbi,
            args: [account],
            functionName: "installHash"
          }),
          target: weightedValidator
        },
        // The threshold only matters for the owners asked about.
        ...(owners.length === 0
          ? []
          : [
              {
                allowFailure: false,
                callData: encodeFunctionData({
                  abi: weightedValidatorAbi,
                  args: [account],
                  functionName: "weightedStorage"
                }),
                target: weightedValidator
              }
            ]),
        ...owners.map((owner) => ({
          allowFailure: false,
          callData: encodeFunctionData({
            abi: weightedValidatorAbi,
            args: [owner, account],
            functionName: "owners"
          }),
          target: weightedValidator
        }))
      ]
    ],
    functionName: "aggregate3"
  })
  if (root === undefined || installHash === undefined)
    throw new Error("The chain didn't answer the root's reads.")
  // An account without code answers nothing.
  if (root.returnData === "0x")
    return { installHash: null, owners: [], signers: [] }
  const kernelRoot = decodeFunctionResult({
    abi: kernelRootAbi,
    data: root.returnData,
    functionName: "root"
  })
  const hash = decodeFunctionResult({
    abi: weightedValidatorAbi,
    data: installHash.returnData,
    functionName: "installHash"
  })
  if (
    kernelRoot.toLowerCase() !==
      getKernelValidatorValidationId(weightedValidator) ||
    hash === zeroHash
  )
    return { installHash: null, owners: [], signers: [] }
  const [storage, ...slots] = reads
  const threshold =
    storage === undefined
      ? 0
      : decodeFunctionResult({
          abi: weightedValidatorAbi,
          data: storage.returnData,
          functionName: "weightedStorage"
        })[1]
  const weights = owners.map((_, index) => {
    const slot = slots[index]
    return slot === undefined
      ? 0
      : decodeFunctionResult({
          abi: weightedValidatorAbi,
          data: slot.returnData,
          functionName: "owners"
        })[0]
  })
  return {
    installHash: hash,
    owners: owners.filter((_, index) => (weights[index] ?? 0) > 0),
    // Owners whose weight alone reaches the threshold: one approval of
    // theirs is the root's.
    signers: owners.filter(
      (_, index) => threshold > 0 && (weights[index] ?? 0) >= threshold
    )
  }
}

/**
 * Whether `assertion` is the passkey `publicKey`'s WebAuthn assertion of
 * `challenge` itself, made at Slice ID's origin with user verification, in
 * the ABI encoding WebAuthnSigner takes: a proof of a discovery or unlock
 * challenge. A root's approval is no such assertion: it is packed, of a
 * challenge bound to the root's install hash
 * (`verifySliceWalletRootApproval`). It reads no chain: whether that
 * passkey holds anything on an account is the caller's to establish.
 */
export const verifySliceWalletWebAuthnAssertion = ({
  assertion,
  challenge,
  idOrigin,
  publicKey
}: {
  assertion: Hex
  challenge: Hex
  idOrigin: string
  /** The owner's key: the assertion is its passkey's alone. */
  publicKey: Hex
}) => {
  const decoded = decodeSliceWalletWebAuthnAssertion(assertion)
  const typeIndex = Number(decoded.responseTypeLocation)
  const expectedTypeIndex = decoded.clientDataJSON.indexOf(
    '"type":"webauthn.get"'
  )
  if (
    !Number.isSafeInteger(typeIndex) ||
    typeIndex !== expectedTypeIndex ||
    !isSliceWalletP256LowSSignature(decoded.r, decoded.s)
  ) {
    return false
  }
  const origin = new URL(idOrigin).origin
  return WebAuthnP256.verify({
    challenge,
    metadata: {
      authenticatorData: decoded.authenticatorData,
      challengeIndex: decoded.clientDataJSON.indexOf('"challenge"'),
      clientDataJSON: decoded.clientDataJSON,
      typeIndex,
      userVerificationRequired: true
    },
    origin,
    publicKey: PublicKey.fromHex(readSliceWalletOwnerKey(publicKey).passkey),
    rpId: new URL(origin).hostname,
    signature: {
      r: numberToHex(decoded.r, { size: 32 }),
      s: numberToHex(decoded.s, { size: 32 })
    }
  })
}

/** The first byte of a Kernel ERC-1271 signature the account's root checks. */
const rootSignatureType = numberToHex(kernelValidationType.root, { size: 1 })

/** Whole bytes in hex, `length` of them when it is given. */
const isHexBytes = (value: string, length?: number): value is Hex =>
  isHex(value, { strict: true }) &&
  value.length % 2 === 0 &&
  (length === undefined || size(value) === length)

/**
 * Whether `signature` is `account`'s root signature, on `chainId`, of the
 * typed data whose EIP-712 hash is `hash`, made by the owner `publicKey`,
 * its passkey at Slice ID's origin, under the root's install hash
 * `installHash`. It answers true for one layout only, the one the root signs
 * typed data in (`signKernelTypedData`):
 *
 * `0x00 ‖ approval ‖ APP_DOMAIN_SEPARATOR ‖ contents ‖ contentsDescription ‖
 * uint16(contentsDescription.length)`
 *
 * 1. the tail is in its one encoding (`readKernelTypedDataSignTail`), and
 *    its domain separator and contents hash to `hash`;
 * 2. the approval is an owner's packed approval in its one encoding;
 * 3. it is that owner's (`verifySliceWalletRootApproval`) of
 *    WeightedValidator's message challenge: Kernel's `TypedDataSign` hash of
 *    the tail for this account and chain (`getKernelTypedDataSignHash`)
 *    under `installHash`.
 *
 * The signature does not carry the install hash it was signed under: the
 * caller names the one it checks, from what it knows of the account (its
 * creation, a target's signer).
 *
 * It answers false for anything else, malformed input included: a
 * permission's signature, a message's (Kernel's `PersonalSign`,
 * which has no tail), a `TypedDataSign` signed without the chain id, a
 * signature still inside an ERC-6492 wrapper
 * (`parseSliceWalletAccountSignature` takes it out), and another account,
 * chain, hash, origin, key or install hash.
 *
 * It reads no chain: whether that owner is the account's root there is
 * the caller's to establish.
 */
export const verifySliceWalletRootSignature = ({
  account,
  chainId,
  hash,
  idOrigin,
  installHash,
  publicKey,
  signature
}: {
  account: Address
  chainId: number
  /** What the account is asked about: `isValidSignature`'s first argument. */
  hash: Hex
  idOrigin: string
  /** The root's install hash the approval was signed under. */
  installHash: Hex
  /** The owner's key. */
  publicKey: Hex
  /** The account's own signature, out of any ERC-6492 wrapper. */
  signature: Hex
}): boolean => {
  try {
    if (
      !isAddress(account) ||
      !Number.isSafeInteger(chainId) ||
      chainId <= 0 ||
      !isHexBytes(installHash, 32) ||
      !isHexBytes(hash, 32) ||
      !sliceWalletOwnerKeyPattern.test(publicKey) ||
      !isHexBytes(signature)
    )
      return false
    const read = readKernelTypedDataSignTail(signature)
    if (read === null) return false
    const { signature: rootSignature, ...tail } = read
    if (
      size(rootSignature) < 2 ||
      slice(rootSignature, 0, 1) !== rootSignatureType ||
      keccak256(concat(["0x1901", tail.appDomainSeparator, tail.contents])) !==
        hash.toLowerCase()
    )
      return false
    return verifySliceWalletRootApproval({
      approval: slice(rootSignature, 1),
      hash: getSliceWalletRootMessageApprovalHash({
        hash: getKernelTypedDataSignHash({ account, chainId, ...tail }),
        installHash,
        validator: sliceWalletKernelAddresses.weightedValidator
      }),
      idOrigin,
      publicKey
    })
  } catch {
    // Bytes that decode as no approval, or an origin that is none, verify
    // nothing.
    return false
  }
}

/**
 * The passkey a root's typed-data signature names, as its uncompressed
 * P-256 key, or null: the signature is in the root's one typed-data layout (as
 * `verifySliceWalletRootSignature` reads it) over `hash`, and its approval
 * was made at `idOrigin` (a `webauthn.get` of that origin, on its own page or
 * in Slice ID's dialog embedded by another site, its authenticator data
 * naming that origin's host, with user presence and verification) with a
 * low `s`.
 *
 * It does not check the approval's P-256 signature: that signs a challenge
 * bound to the root's install hash, which the signature does not carry.
 * Read it only from a signature a chain took (`isValidSignature` under the
 * root it held, which checks the signature and that the key is an owner):
 * only then does it tell which passkey signed. With the install hash in
 * hand, `verifySliceWalletRootSignature` checks it all.
 */
export const readSliceWalletRootSignatureKey = ({
  hash,
  idOrigin,
  signature
}: {
  /** What the account was asked about: `isValidSignature`'s first argument. */
  hash: Hex
  idOrigin: string
  /** The account's own signature, out of any ERC-6492 wrapper. */
  signature: Hex
}): Hex | null => {
  try {
    if (!isHexBytes(hash, 32) || !isHexBytes(signature)) return null
    const read = readKernelTypedDataSignTail(signature)
    if (read === null) return null
    const { signature: rootSignature, ...tail } = read
    if (
      size(rootSignature) < 2 ||
      slice(rootSignature, 0, 1) !== rootSignatureType ||
      keccak256(concat(["0x1901", tail.appDomainSeparator, tail.contents])) !==
        hash.toLowerCase()
    )
      return null
    // The owner's approval, whose passkey's assertion names the origin.
    const { passkey: approval, publicKey } = decodeSliceWalletRootApproval(
      slice(rootSignature, 1)
    )
    if (!isSliceWalletP256LowSSignature(approval.r, approval.s)) return null
    // The client data around a challenge: every field after it is signed.
    const clientData = JSON.parse(
      `${sliceWalletPasskeyClientDataStart}${"A".repeat(43)}${approval.clientDataTail}`
    ) as { origin?: string; type?: string }
    const origin = new URL(idOrigin).origin
    const authenticatorData = hexToBytes(approval.authenticatorData)
    const flags = authenticatorData[32] ?? 0
    return clientData.type === "webauthn.get" &&
      clientData.origin === origin &&
      authenticatorData.length >= 37 &&
      bytesToHex(authenticatorData.slice(0, 32)) ===
        sha256(stringToHex(new URL(origin).hostname)) &&
      (flags & 0x01) !== 0 &&
      (flags & 0x04) !== 0
      ? (readSliceWalletOwnerKey(publicKey).passkey.toLowerCase() as Hex)
      : null
  } catch {
    // Bytes that decode as no approval, or an origin that is none, name no
    // passkey.
    return null
  }
}

/**
 * Whether `enableSignature` is the account root's approval of Kernel's
 * enable digest for `session`'s permission, as a message's
 * (`verifySliceWalletRootAuthorization`): how a grant's install is
 * authorized before the account runs it.
 */
export const verifySliceWalletPermissionAuthorization = async ({
  account,
  accountFactory,
  accountFactoryData,
  accountIndex,
  chainId,
  client,
  enableNonce,
  enableSignature,
  idOrigin,
  readIndexedRoot,
  rootCredential,
  session
}: {
  account: Address
  accountFactory?: Address
  accountFactoryData?: Hex
  accountIndex: number
  chainId: number
  client: BuildSliceWalletPermissionEnableTypedDataParameters["client"]
  enableNonce: string
  enableSignature: Hex
  idOrigin: string
  /** Slice's index of the account's root, where the caller holds it. */
  readIndexedRoot?: SliceWalletIndexedRootReader
  rootCredential: SliceWalletRegisteredRootCredential
  session: SliceWalletFrameSession
}) => {
  const typedData = await buildSliceWalletPermissionEnableTypedData({
    address: account,
    client,
    enableNonce: BigInt(enableNonce),
    session
  })
  return verifySliceWalletRootAuthorization({
    account,
    ...(accountFactory === undefined ? {} : { accountFactory }),
    ...(accountFactoryData === undefined ? {} : { accountFactoryData }),
    accountIndex,
    authorizationSignature: enableSignature,
    chainId,
    challenge: hashTypedData(typedData as Parameters<typeof hashTypedData>[0]),
    client,
    idOrigin,
    ...(readIndexedRoot === undefined ? {} : { readIndexedRoot }),
    rootCredential
  })
}

/**
 * Whether `authorizationSignature` is `account`'s root approval, on
 * `chainId`, of Kernel's `challenge`: the packed approval
 * (`verifySliceWalletRootApproval`), by `rootCredential`, its passkey at
 * Slice ID's origin, of the hash WeightedValidator checks
 * (`getSliceWalletRootApprovalHash`), under the install hash the credential
 * is an owner under (`assertSliceWalletRootCredentialControlsAccount`, which
 * throws where it isn't one). With `nonce`, `challenge` is an operation's
 * hash and the approval an operation's, bound to the chain unless the nonce
 * is replayable; without, a message's, as Kernel checks an enable or
 * ERC-1271 signature.
 */
export const verifySliceWalletRootAuthorization = async ({
  account,
  accountFactory,
  accountFactoryData,
  accountIndex,
  authorizationSignature,
  chainId,
  challenge,
  client,
  idOrigin,
  nonce,
  readIndexedRoot,
  rootCredential
}: {
  account: Address
  accountFactory?: Address
  accountFactoryData?: Hex
  accountIndex: number
  authorizationSignature: Hex
  chainId: number
  challenge: Hex
  client: BuildSliceWalletPermissionEnableTypedDataParameters["client"]
  idOrigin: string
  /** The operation's nonce, when `challenge` is an operation's hash. */
  nonce?: bigint
  /** Slice's index of the account's root, where the caller holds it. */
  readIndexedRoot?: SliceWalletIndexedRootReader
  rootCredential: SliceWalletRegisteredRootCredential
}) => {
  const installHash = await assertSliceWalletRootCredentialControlsAccount({
    account,
    ...(accountFactory === undefined ? {} : { accountFactory }),
    ...(accountFactoryData === undefined ? {} : { accountFactoryData }),
    accountIndex,
    chainId,
    client,
    credential: rootCredential,
    ...(readIndexedRoot === undefined ? {} : { readIndexedRoot })
  })
  return verifySliceWalletRootApproval({
    approval: authorizationSignature,
    hash: getSliceWalletRootApprovalHash({
      chainId,
      hash: challenge,
      installHash,
      ...(nonce === undefined ? {} : { nonce }),
      validator: sliceWalletKernelAddresses.weightedValidator
    }),
    idOrigin,
    publicKey: rootCredential.publicKey
  })
}
