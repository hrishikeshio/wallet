import {
  type Address,
  type Hex,
  hashTypedData,
  hexToBytes,
  isHex,
  size
} from "viem"
import {
  assertSliceWalletDeviceApprovalIndex,
  getSliceWalletDeviceInstallNonceKey,
  getSliceWalletDevicePermissionData
} from "./protocol/devicePermission"
import {
  type SliceWalletRegisteredRootCredential,
  sliceWalletKernelAddresses
} from "./protocol/index"
import {
  buildKernelInstallTypedData,
  getKernelPermissionInstalls
} from "./protocol/kernel"
import {
  decodeSliceWalletPasskeyApproval,
  getSliceWalletRootMessageApprovalHash,
  verifySliceWalletPasskeyApproval
} from "./protocol/weightedRoot"
import type {
  SliceWalletDeviceApproval,
  SliceWalletDeviceCredential
} from "./types/device"

/** A passkey's approval is a few hundred bytes; nothing near this is one. */
const maximumApprovalSignatureSize = 4_096

/**
 * What the main passkey signs to approve a device passkey: the install
 * digest of `buildSliceWalletDeviceApprovalTypedData`, under the root's
 * `configuration` hash, as WeightedValidator checks a Kernel install
 * approval. Every chain holding that configuration accepts it.
 */
export const getSliceWalletDeviceApprovalChallenge = ({
  account,
  approvalIndex,
  configuration,
  credential
}: {
  account: Address
  approvalIndex: number
  configuration: Hex
  credential: SliceWalletDeviceCredential
}) =>
  getSliceWalletRootMessageApprovalHash({
    configuration,
    hash: hashTypedData(
      buildSliceWalletDeviceApprovalTypedData({
        account,
        approvalIndex,
        credential
      })
    ),
    validator: sliceWalletKernelAddresses.weightedValidator
  })

/**
 * What the main passkey approves to let a device passkey in on every chain:
 * Kernel's `InstallPackages` of the device's permission, under the account's
 * domain without a chain id, at the first nonce of the device's own key.
 * Its EIP-712 hash, wrapped with the root's configuration
 * (`getSliceWalletDeviceApprovalChallenge`), is what the main passkey signs;
 * its packed approval of that challenge is the approval's `signature`. It
 * reads no chain: an account that exists nowhere yet can approve a device.
 */
export const buildSliceWalletDeviceApprovalTypedData = ({
  account,
  approvalIndex = 0,
  credential
}: {
  account: Address
  approvalIndex?: number
  credential: SliceWalletDeviceCredential
}) => {
  const permission = getSliceWalletDevicePermissionData(credential)
  return buildKernelInstallTypedData({
    account,
    nonce:
      getSliceWalletDeviceInstallNonceKey({
        approvalIndex,
        permissionId: permission.id
      }) << 64n,
    packages: getKernelPermissionInstalls(permission)
  })
}

type JsonRecord = { readonly [key: string]: unknown }

const isRecord = (value: unknown): value is JsonRecord =>
  typeof value === "object" && value !== null && !Array.isArray(value)

const readHex = (value: unknown, field: string) => {
  if (typeof value !== "string" || !isHex(value, { strict: true }))
    throw new Error(`Device approval field ${field} is not hex.`)
  return value.toLowerCase() as Hex
}

/**
 * A device approval read back from what was stored, its fields checked:
 * the index, the signing root's credential id hash (32 bytes) and
 * uncompressed P-256 key, the configuration it was signed under (32 bytes),
 * and a signature in the packed passkey approval's encoding.
 * It throws on anything else. Whether the signature is that root's, for a
 * given account and device, is `verifySliceWalletDeviceApproval`'s to say.
 */
export const parseSliceWalletDeviceApproval = (
  value: unknown
): SliceWalletDeviceApproval => {
  if (!isRecord(value) || !isRecord(value.root))
    throw new Error("A device approval is not an object naming its root.")
  if (typeof value.index !== "number")
    throw new Error("Device approval field index is not a number.")
  assertSliceWalletDeviceApprovalIndex(value.index)
  const credentialIdHash = readHex(
    value.root.credentialIdHash,
    "root.credentialIdHash"
  )
  const publicKey = readHex(value.root.publicKey, "root.publicKey")
  const configuration = readHex(value.configuration, "configuration")
  const signature = readHex(value.signature, "signature")
  if (size(configuration) !== 32)
    throw new Error("A device approval's configuration is 32 bytes.")
  const publicKeyBytes = hexToBytes(publicKey)
  if (size(credentialIdHash) !== 32)
    throw new Error("A device approval's root credential id hash is 32 bytes.")
  if (publicKeyBytes.length !== 65 || publicKeyBytes[0] !== 4)
    throw new Error(
      "A device approval's root key is an uncompressed P-256 key."
    )
  if (size(signature) > maximumApprovalSignatureSize)
    throw new Error("A device approval's signature is too long.")
  try {
    decodeSliceWalletPasskeyApproval(signature)
  } catch {
    throw new Error("A device approval's signature is not a passkey approval.")
  }
  return {
    configuration,
    index: value.index,
    root: { credentialIdHash, publicKey },
    signature
  }
}

/**
 * A device approval as the ID registry and the device store it: plain JSON,
 * its hex in lowercase. `parseSliceWalletDeviceApproval` reads it back.
 */
export const serializeSliceWalletDeviceApproval = (
  approval: SliceWalletDeviceApproval
) => {
  const { configuration, index, root, signature } =
    parseSliceWalletDeviceApproval(approval)
  return {
    configuration,
    index,
    root: {
      credentialIdHash: root.credentialIdHash,
      publicKey: root.publicKey
    },
    signature
  }
}

const isSameRoot = (
  left: SliceWalletRegisteredRootCredential,
  right: SliceWalletRegisteredRootCredential
) =>
  left.credentialIdHash.toLowerCase() ===
    right.credentialIdHash.toLowerCase() &&
  left.publicKey.toLowerCase() === right.publicKey.toLowerCase()

/**
 * Whether `approval` is `rootCredential`'s approval of the device
 * `credential` for `account`: it names that root, and its signature is that
 * passkey's packed approval, made at Slice ID's origin, of
 * `getSliceWalletDeviceApprovalChallenge` for exactly this account, device,
 * index and the approval's `configuration`. It reads no chain, so it does
 * not say that the root is (still) the account's root anywhere, or that the
 * approval is unused: `readSliceWalletDeviceState` and
 * `resolveSliceWalletDeviceAction` do, for a chain.
 */
export const verifySliceWalletDeviceApproval = ({
  account,
  approval,
  credential,
  idOrigin,
  rootCredential
}: {
  account: Address
  approval: SliceWalletDeviceApproval
  credential: SliceWalletDeviceCredential
  idOrigin: string
  rootCredential: SliceWalletRegisteredRootCredential
}) => {
  try {
    if (!isSameRoot(approval.root, rootCredential)) return false
    return verifySliceWalletPasskeyApproval({
      approval: approval.signature,
      challenge: getSliceWalletDeviceApprovalChallenge({
        account,
        approvalIndex: approval.index,
        configuration: approval.configuration,
        credential
      }),
      idOrigin,
      publicKey: rootCredential.publicKey
    })
  } catch {
    // An index, key or signature that isn't one verifies nothing.
    return false
  }
}
