import { PublicKey, WebAuthnP256 } from "ox"
import {
  type Address,
  bytesToHex,
  concat,
  type Hex,
  hashTypedData,
  hexToBytes,
  isAddress,
  isAddressEqual,
  isHex,
  keccak256,
  numberToHex,
  sha256,
  size,
  slice,
  stringToHex
} from "viem"
import { getCode, multicall } from "viem/actions"
import { assertSliceWalletAccountIndex } from "./accountIndex"
import { predictSliceWalletKernelAccountAddressFromInitConfig } from "./accountPrediction"
import { getSliceWalletChainPolicy } from "./chains"
import { sliceWalletKernelAddresses } from "./constants"
import { assertSliceWalletFactoryArgs } from "./factoryValidation"
import { kernelRootAbi } from "./kernel/abi"
import { kernelValidationType } from "./kernel/constants"
import { getKernelValidatorValidationId } from "./kernel/permissionState"
import {
  getKernelTypedDataSignHash,
  readKernelTypedDataSignTail
} from "./kernel/typedDataSign"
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
  decodeSliceWalletPasskeyApproval,
  getSliceWalletRootApprovalHash,
  getSliceWalletRootConfigurationHash,
  getSliceWalletRootMessageApprovalHash,
  getSliceWalletRootStateReads,
  isSliceWalletRootOwner,
  parseSliceWalletRootState,
  sliceWalletPasskeyClientDataStart,
  sliceWalletRootCreationSalt,
  verifySliceWalletPasskeyApproval
} from "./weightedRoot"

const assertRootCredentialShape = (
  credential: SliceWalletRegisteredRootCredential
) => {
  const bytes = hexToBytes(credential.publicKey)
  if (bytes.length !== 65 || bytes[0] !== 4) {
    throw new Error("Root credential must use an uncompressed P-256 key.")
  }
  if (hexToBytes(credential.credentialIdHash).length !== 32) {
    throw new Error("Root credential id hash must be 32 bytes.")
  }
}

/**
 * The root configuration hash under which `credential` holds `account`'s
 * root alone on `chainId`, or it throws. An account without code is held by
 * the root its factory data installs, which must be the credential's and
 * derive the account: its creation configuration, the passkey under the
 * creation salt (`assertSliceWalletFactoryArgs` takes no other). A deployed
 * account's is what WeightedValidator holds with its owner.
 *
 * With `readIndexedRoot`, Slice's index answers whether the account is
 * deployed and its root, in one query, while it is current, its negatives
 * included. The chain is read only without it, or where it can't answer:
 * the account's code, then the root and its owner in one call.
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
        owner: factoryCredential.rootOwner,
        publicKey: credential.publicKey
      })
    ) {
      throw new Error("Wallet factory data does not contain the claimed root.")
    }
    const derived = predictSliceWalletKernelAccountAddressFromInitConfig({
      chainId,
      credential,
      factoryVersion: factoryCredential.factoryVersion,
      index: BigInt(accountIndex),
      initConfig: factoryCredential.initConfig
    })
    if (!isAddressEqual(derived, account)) {
      throw new Error(
        "Wallet factory data does not derive the claimed account."
      )
    }
    return getSliceWalletRootConfigurationHash({
      publicKey: credential.publicKey,
      salt: sliceWalletRootCreationSalt
    })
  }

  assertRootCredentialShape(credential)
  const root = indexed ?? (await readChainRoot({ account, chainId, client }))
  if (
    root.configuration === null ||
    !isSliceWalletRootOwner({
      owner: root.owner,
      publicKey: credential.publicKey
    })
  ) {
    throw new Error("The claimed credential is not the wallet's current root.")
  }
  return root.configuration
}

/**
 * A deployed account's root, in one call: Kernel's root validation, and
 * WeightedValidator's sole owner and configuration. They hold the root only
 * while Kernel's root is WeightedValidator: otherwise no passkey does.
 */
const readChainRoot = async ({
  account,
  chainId,
  client
}: {
  account: Address
  chainId: number
  client: BuildSliceWalletPermissionEnableTypedDataParameters["client"]
}) => {
  // The registry's client names no chain: the manifest names the chain's
  // Multicall3.
  const multicallAddress =
    getSliceWalletChainPolicy(chainId).chain.contracts?.multicall3?.address
  const { weightedValidator } = sliceWalletKernelAddresses
  const [kernelRoot, ...rootState] = await multicall(client, {
    allowFailure: false,
    contracts: [
      { abi: kernelRootAbi, address: account, functionName: "root" },
      ...getSliceWalletRootStateReads({ account, validator: weightedValidator })
    ],
    ...(multicallAddress === undefined ? {} : { multicallAddress })
  })
  return kernelRoot.toLowerCase() ===
    getKernelValidatorValidationId(weightedValidator)
    ? parseSliceWalletRootState(rootState)
    : { configuration: null, owner: null }
}

/**
 * Whether `assertion` is the passkey `publicKey`'s WebAuthn assertion of
 * `challenge` itself, made at Slice ID's origin with user verification, in
 * the ABI encoding WebAuthnSigner takes: a device passkey's signature, or a
 * proof of a discovery or unlock challenge. A root's approval is no such
 * assertion: it is packed, of a challenge bound to the root's configuration
 * (`verifySliceWalletPasskeyApproval`). It reads no chain: whether that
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
  /** The passkey's uncompressed P-256 key. */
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
    publicKey: PublicKey.fromHex(publicKey),
    rpId: new URL(origin).hostname,
    signature: { r: decoded.r, s: decoded.s }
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
 * typed data whose EIP-712 hash is `hash`, made by the passkey `publicKey`
 * at Slice ID's origin under the root configuration `configuration`. It
 * answers true for one layout only, the one the root signs typed data in
 * (`signKernelTypedData`):
 *
 * `0x00 ‖ approval ‖ APP_DOMAIN_SEPARATOR ‖ contents ‖ contentsDescription ‖
 * uint16(contentsDescription.length)`
 *
 * 1. the tail is in its one encoding (`readKernelTypedDataSignTail`), and
 *    its domain separator and contents hash to `hash`;
 * 2. the approval is a packed passkey approval in its one encoding;
 * 3. it is that passkey's (`verifySliceWalletPasskeyApproval`) of
 *    WeightedValidator's message challenge: Kernel's `TypedDataSign` hash of
 *    the tail for this account and chain (`getKernelTypedDataSignHash`)
 *    under `configuration`.
 *
 * The signature does not carry the configuration it was signed under: the
 * caller names the one it checks, from what it knows of the account (the
 * passkey's creation, a target's salt).
 *
 * It answers false for anything else, malformed input included: a device's
 * or any other permission's signature, a message's (Kernel's `PersonalSign`,
 * which has no tail), a `TypedDataSign` signed without the chain id, a
 * signature still inside an ERC-6492 wrapper
 * (`parseSliceWalletAccountSignature` takes it out), and another account,
 * chain, hash, origin, key or configuration.
 *
 * It reads no chain: whether that passkey is the account's root there is
 * the caller's to establish.
 */
export const verifySliceWalletRootSignature = ({
  account,
  chainId,
  configuration,
  hash,
  idOrigin,
  publicKey,
  signature
}: {
  account: Address
  chainId: number
  /** The root configuration hash the approval was signed under. */
  configuration: Hex
  /** What the account is asked about: `isValidSignature`'s first argument. */
  hash: Hex
  idOrigin: string
  /** The passkey's uncompressed P-256 key. */
  publicKey: Hex
  /** The account's own signature, out of any ERC-6492 wrapper. */
  signature: Hex
}): boolean => {
  try {
    if (
      !isAddress(account) ||
      !Number.isSafeInteger(chainId) ||
      chainId <= 0 ||
      !isHexBytes(configuration, 32) ||
      !isHexBytes(hash, 32) ||
      !isHexBytes(publicKey, 65) ||
      !publicKey.startsWith("0x04") ||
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
    return verifySliceWalletPasskeyApproval({
      approval: slice(rootSignature, 1),
      challenge: getSliceWalletRootMessageApprovalHash({
        configuration,
        hash: getKernelTypedDataSignHash({ account, chainId, ...tail }),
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
 * The passkey a root's typed-data signature names, as its compressed P-256
 * key, or null: the signature is in the root's one typed-data layout (as
 * `verifySliceWalletRootSignature` reads it) over `hash`, and its approval
 * was made at `idOrigin` (a `webauthn.get` of that origin, on its own page or
 * in Slice ID's dialog embedded by another site, its authenticator data
 * naming that origin's host, with user presence and verification) with a
 * low `s`.
 *
 * It does not check the approval's P-256 signature: that signs a challenge
 * bound to the root's configuration hash, which the signature does not
 * carry. Read it only from a signature a chain took (`isValidSignature`
 * under the root it held, which checks the signature and that the key is an
 * owner): only then does it tell which passkey signed. With the
 * configuration in hand, `verifySliceWalletRootSignature` checks it all.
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
    const approval = decodeSliceWalletPasskeyApproval(slice(rootSignature, 1))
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
      ? (approval.publicKey.toLowerCase() as Hex)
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
 * (`verifySliceWalletPasskeyApproval`), by `rootCredential` at Slice ID's
 * origin, of the hash WeightedValidator checks, under the configuration the
 * credential holds the root alone with
 * (`assertSliceWalletRootCredentialControlsAccount`, which throws where it
 * doesn't). With `nonce`, `challenge` is an operation's hash and the
 * approval an operation's, bound to the chain unless the nonce is
 * replayable; without, a message's, as Kernel checks an enable or ERC-1271
 * signature.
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
  const configuration = await assertSliceWalletRootCredentialControlsAccount({
    account,
    ...(accountFactory === undefined ? {} : { accountFactory }),
    ...(accountFactoryData === undefined ? {} : { accountFactoryData }),
    accountIndex,
    chainId,
    client,
    credential: rootCredential,
    ...(readIndexedRoot === undefined ? {} : { readIndexedRoot })
  })
  return verifySliceWalletPasskeyApproval({
    approval: authorizationSignature,
    challenge: getSliceWalletRootApprovalHash({
      chainId,
      configuration,
      hash: challenge,
      ...(nonce === undefined ? {} : { nonce }),
      validator: sliceWalletKernelAddresses.weightedValidator
    }),
    idOrigin,
    publicKey: rootCredential.publicKey
  })
}
