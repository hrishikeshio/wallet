import { PublicKey, WebAuthnP256 } from "ox"
import {
  type Address,
  bytesToBigInt,
  concat,
  encodeAbiParameters,
  type Hex,
  hashTypedData,
  hexToBytes,
  isAddress,
  isAddressEqual,
  isHex,
  keccak256,
  numberToHex,
  size,
  slice
} from "viem"
import { getCode, readContract } from "viem/actions"
import { assertSliceWalletAccountIndex } from "./accountIndex"
import { predictSliceWalletKernelAccountAddressFromInitConfig } from "./accountPrediction"
import { sliceWalletKernelAddresses } from "./constants"
import { assertSliceWalletFactoryArgs } from "./factoryValidation"
import { kernelValidationType } from "./kernel/constants"
import {
  getKernelTypedDataSignHash,
  readKernelTypedDataSignTail
} from "./kernel/typedDataSign"
import { decodeSliceWalletWebAuthnAssertion } from "./p256Server"
import { buildSliceWalletPermissionEnableTypedData } from "./permission"
import type { SliceWalletRegisteredRootCredential } from "./types/account"
import type { SliceWalletFrameSession } from "./types/frame"
import type { BuildSliceWalletPermissionEnableTypedDataParameters } from "./types/permission"

const rootValidatorStorageAbi = [
  {
    inputs: [{ name: "kernel", type: "address" }],
    name: "webAuthnValidatorStorage",
    outputs: [
      { name: "pubKeyX", type: "uint256" },
      { name: "pubKeyY", type: "uint256" }
    ],
    stateMutability: "view",
    type: "function"
  }
] as const

const p256Order =
  0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n

const getRootPublicKeyCoordinates = (
  credential: SliceWalletRegisteredRootCredential
) => {
  const bytes = hexToBytes(credential.publicKey)
  if (bytes.length !== 65 || bytes[0] !== 4) {
    throw new Error("Root credential must use an uncompressed P-256 key.")
  }
  if (hexToBytes(credential.credentialIdHash).length !== 32) {
    throw new Error("Root credential id hash must be 32 bytes.")
  }
  return {
    x: bytesToBigInt(bytes.slice(1, 33)),
    y: bytesToBigInt(bytes.slice(33, 65))
  }
}

export const assertSliceWalletRootCredentialControlsAccount = async ({
  account,
  accountFactory,
  accountFactoryData,
  accountIndex,
  chainId,
  client,
  credential
}: {
  account: Address
  accountFactory?: Address
  accountFactoryData?: Hex
  accountIndex: number
  chainId: number
  client: BuildSliceWalletPermissionEnableTypedDataParameters["client"]
  credential: SliceWalletRegisteredRootCredential
}) => {
  const code = await getCode(client, { address: account })
  if (code === undefined || code === "0x") {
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
      factoryCredential.credentialIdHash.toLowerCase() !==
        credential.credentialIdHash.toLowerCase() ||
      factoryCredential.publicKey.toLowerCase() !==
        credential.publicKey.toLowerCase()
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
    return
  }

  const [x, y] = await readContract(client, {
    abi: rootValidatorStorageAbi,
    address: sliceWalletKernelAddresses.webAuthnRootValidator,
    args: [account],
    functionName: "webAuthnValidatorStorage"
  })
  const expected = getRootPublicKeyCoordinates(credential)
  if (x !== expected.x || y !== expected.y) {
    throw new Error("The claimed credential is not the wallet's current root.")
  }
}

/**
 * Whether `authorizationSignature` is `rootCredential`'s WebAuthn assertion
 * over `challenge`, made at Slice ID's origin with user verification, in the
 * encoding the WebAuthn modules take. It reads no chain: whether that passkey
 * is an account's root is the caller's to establish.
 */
export const verifySliceWalletRootAssertion = ({
  authorizationSignature,
  challenge,
  idOrigin,
  rootCredential
}: {
  authorizationSignature: Hex
  challenge: Hex
  idOrigin: string
  rootCredential: Pick<SliceWalletRegisteredRootCredential, "publicKey">
}) => {
  const assertion = decodeSliceWalletWebAuthnAssertion(authorizationSignature)
  const typeIndex = Number(assertion.responseTypeLocation)
  const expectedTypeIndex = assertion.clientDataJSON.indexOf(
    '"type":"webauthn.get"'
  )
  if (
    !Number.isSafeInteger(typeIndex) ||
    typeIndex !== expectedTypeIndex ||
    assertion.r <= 0n ||
    assertion.r >= p256Order ||
    assertion.s <= 0n ||
    assertion.s > p256Order / 2n
  ) {
    return false
  }
  const origin = new URL(idOrigin).origin
  return WebAuthnP256.verify({
    challenge,
    metadata: {
      authenticatorData: assertion.authenticatorData,
      challengeIndex: assertion.clientDataJSON.indexOf('"challenge"'),
      clientDataJSON: assertion.clientDataJSON,
      typeIndex,
      userVerificationRequired: true
    },
    origin,
    publicKey: PublicKey.fromHex(rootCredential.publicKey),
    rpId: new URL(origin).hostname,
    signature: { r: assertion.r, s: assertion.s }
  })
}

/** The first byte of a Kernel ERC-1271 signature the account's root checks. */
const rootSignatureType = numberToHex(kernelValidationType.root, { size: 1 })

/** The WebAuthn modules' signature: an assertion's parts, ABI-encoded. */
const webAuthnAssertionParameters = [
  { name: "authenticatorData", type: "bytes" },
  { name: "clientDataJSON", type: "string" },
  { name: "responseTypeLocation", type: "uint256" },
  { name: "r", type: "uint256" },
  { name: "s", type: "uint256" },
  { name: "usePrecompiled", type: "bool" }
] as const

/** Whole bytes in hex, `length` of them when it is given. */
const isHexBytes = (value: unknown, length?: number): value is Hex =>
  typeof value === "string" &&
  isHex(value, { strict: true }) &&
  value.length % 2 === 0 &&
  (length === undefined || size(value) === length)

/**
 * Whether `signature` is `account`'s root signature, on `chainId`, of the
 * typed data whose EIP-712 hash is `hash`, made by the passkey `publicKey`
 * at Slice ID's origin. It answers true for one layout only, the one the
 * root signs typed data in (`signKernelTypedData`):
 *
 * `0x00 ‖ assertion ‖ APP_DOMAIN_SEPARATOR ‖ contents ‖ contentsDescription ‖
 * uint16(contentsDescription.length)`
 *
 * 1. the tail is in its one encoding (`readKernelTypedDataSignTail`), and
 *    its domain separator and contents hash to `hash`;
 * 2. the assertion is in the WebAuthn modules' one ABI encoding, with
 *    nothing after it (its verifier flag, which no key signs, is either);
 * 3. the assertion is that passkey's (`verifySliceWalletRootAssertion`) over
 *    Kernel's `TypedDataSign` hash of the tail for this account and chain
 *    (`getKernelTypedDataSignHash`, which the signer signs).
 *
 * It answers false for anything else, malformed input included: a device's
 * or any other permission's signature, a message's (Kernel's `PersonalSign`,
 * which has no tail), a `TypedDataSign` signed without the chain id, a
 * signature still inside an ERC-6492 wrapper
 * (`parseSliceWalletAccountSignature` takes it out), and another account,
 * chain, hash, origin or key.
 *
 * It reads no chain: whether that passkey is the account's root there is
 * the caller's to establish.
 */
export const verifySliceWalletRootSignature = ({
  account,
  chainId,
  hash,
  idOrigin,
  publicKey,
  signature
}: {
  account: Address
  chainId: number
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
    const assertion = slice(rootSignature, 1)
    const decoded = decodeSliceWalletWebAuthnAssertion(assertion)
    if (
      encodeAbiParameters(webAuthnAssertionParameters, [
        decoded.authenticatorData,
        decoded.clientDataJSON,
        decoded.responseTypeLocation,
        decoded.r,
        decoded.s,
        decoded.usePrecompiled
      ]) !== assertion
    )
      return false
    return verifySliceWalletRootAssertion({
      authorizationSignature: assertion,
      challenge: getKernelTypedDataSignHash({ account, chainId, ...tail }),
      idOrigin,
      rootCredential: { publicKey }
    })
  } catch {
    // Bytes that decode as no assertion, or an origin that is none, verify
    // nothing.
    return false
  }
}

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
    rootCredential
  })
}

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
  rootCredential: SliceWalletRegisteredRootCredential
}) => {
  await assertSliceWalletRootCredentialControlsAccount({
    account,
    ...(accountFactory === undefined ? {} : { accountFactory }),
    ...(accountFactoryData === undefined ? {} : { accountFactoryData }),
    accountIndex,
    chainId,
    client,
    credential: rootCredential
  })
  return verifySliceWalletRootAssertion({
    authorizationSignature,
    challenge,
    idOrigin,
    rootCredential
  })
}
