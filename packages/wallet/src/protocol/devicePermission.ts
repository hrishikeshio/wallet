import {
  type Address,
  bytesToBigInt,
  concat,
  decodeAbiParameters,
  encodeAbiParameters,
  encodeFunctionData,
  type Hex,
  hexToBytes,
  isAddressEqual,
  isHex,
  keccak256,
  numberToHex,
  size,
  slice,
  stringToHex
} from "viem"
import { sliceWalletKernelAddresses } from "./constants"
import { kernelValidationManagementAbi } from "./kernel/abi"
import { getKernelPermissionInstalls } from "./kernel/permission"
import type { SliceWalletRegisteredRootCredential } from "./types/account"
import type {
  SliceKernelInstall,
  SliceKernelPermissionData
} from "./types/kernel"

/** The first byte of a device approval's install-nonce key. */
const deviceInstallNonceKeyKind = 0x01n
/** The approval keys available to one device passkey. Removal ends them all. */
export const sliceWalletDeviceApprovalLimit = 4
export const sliceWalletDeviceApprovalMaximumIndex =
  sliceWalletDeviceApprovalLimit - 1
/** A passkey's assertion is a few hundred bytes; nothing near this is one. */
const maximumApprovalSignatureSize = 4_096

/** WebAuthnSigner's install data, after the permission id. */
const webAuthnSignerDataAbiParameters = [
  {
    components: [
      { name: "pubKeyX", type: "uint256" },
      { name: "pubKeyY", type: "uint256" }
    ],
    name: "WebAuthnSignerData",
    type: "tuple"
  },
  { name: "authenticatorIdHash", type: "bytes32" }
] as const

const assertCredentialIdHash = (credentialIdHash: Hex) => {
  if (hexToBytes(credentialIdHash).length !== 32) {
    throw new Error("Device credential id hash must be 32 bytes.")
  }
}

/** Throws unless `approvalIndex` is one a device approval can carry. */
export const assertSliceWalletDeviceApprovalIndex = (approvalIndex: number) => {
  if (
    !Number.isInteger(approvalIndex) ||
    approvalIndex < 0 ||
    approvalIndex > sliceWalletDeviceApprovalMaximumIndex
  ) {
    throw new Error("A device approval index is an integer from 0 to 3.")
  }
}

/** The permission id a device passkey's credential fixes, on every chain. */
export const getSliceWalletDevicePermissionId = (
  credentialIdHash: Hex
): Hex => {
  assertCredentialIdHash(credentialIdHash)
  return slice(
    keccak256(
      concat([stringToHex("slice-wallet-device-v1"), credentialIdHash])
    ),
    0,
    4
  )
}

/** An uncompressed P-256 public key's coordinates. */
export const parseSliceWalletUncompressedPublicKey = (publicKey: Hex) => {
  const bytes = hexToBytes(publicKey)
  if (bytes.length !== 65 || bytes[0] !== 4) {
    throw new Error("Expected an uncompressed P-256 public key.")
  }
  return {
    x: bytesToBigInt(bytes.slice(1, 33)),
    y: bytesToBigInt(bytes.slice(33, 65))
  }
}

/** What WebAuthnSigner keeps of a passkey: its key and its credential's hash. */
export const encodeSliceWalletWebAuthnSignerData = ({
  credentialIdHash,
  publicKey
}: {
  credentialIdHash: Hex
  publicKey: Hex
}) => {
  const { x, y } = parseSliceWalletUncompressedPublicKey(publicKey)
  if (hexToBytes(credentialIdHash).length !== 32) {
    throw new Error("WebAuthn credential id hash must be 32 bytes.")
  }
  return encodeAbiParameters(webAuthnSignerDataAbiParameters, [
    { pubKeyX: x, pubKeyY: y },
    credentialIdHash
  ])
}

/**
 * A device passkey's permission as an account installs it: DevicePolicy, and
 * WebAuthnSigner keeping the passkey's key, under the id its credential
 * fixes. The modules are at the same addresses on every chain, so the same
 * packages install it everywhere.
 */
export const getSliceWalletDevicePermissionData = (
  credential: SliceWalletRegisteredRootCredential
): SliceKernelPermissionData => ({
  id: getSliceWalletDevicePermissionId(credential.credentialIdHash),
  policies: [
    {
      address: sliceWalletKernelAddresses.devicePolicy,
      data: "0x",
      kind: "device"
    }
  ],
  signer: {
    address: sliceWalletKernelAddresses.webAuthnSigner,
    data: encodeSliceWalletWebAuthnSignerData(credential)
  }
})

const isSameInstall = (
  given: SliceKernelInstall,
  expected: SliceKernelInstall
) =>
  given.moduleType === expected.moduleType &&
  isAddressEqual(given.module, expected.module) &&
  given.moduleData.toLowerCase() === expected.moduleData.toLowerCase() &&
  given.internalData.toLowerCase() === expected.internalData.toLowerCase()

/**
 * The passkey a package list installs as a device, with its permission id,
 * or null unless the list is exactly one device permission as
 * `getSliceWalletDevicePermissionData` builds it: DevicePolicy, then
 * WebAuthnSigner keeping the passkey's key, under the id the passkey's
 * credential fixes, and nothing else.
 */
const readDevicePermissionPackages = (
  packages: readonly SliceKernelInstall[]
) => {
  const [policy, signer, ...others] = packages
  if (policy === undefined || signer === undefined || others.length > 0)
    return null
  try {
    const [{ pubKeyX, pubKeyY }, credentialIdHash] = decodeAbiParameters(
      webAuthnSignerDataAbiParameters,
      slice(signer.moduleData, 32)
    )
    const credential: SliceWalletRegisteredRootCredential = {
      credentialIdHash,
      publicKey: concat([
        "0x04",
        numberToHex(pubKeyX, { size: 32 }),
        numberToHex(pubKeyY, { size: 32 })
      ])
    }
    const permission = getSliceWalletDevicePermissionData(credential)
    const [expectedPolicy, expectedSigner] =
      getKernelPermissionInstalls(permission)
    if (
      expectedPolicy === undefined ||
      expectedSigner === undefined ||
      !isSameInstall(policy, expectedPolicy) ||
      !isSameInstall(signer, expectedSigner)
    )
      return null
    return { credential, permissionId: permission.id }
  } catch {
    // Data that is not a WebAuthnSigner's installs no device.
    return null
  }
}

/**
 * The install-nonce key a device passkey's approval is signed on. Kernel's
 * install nonces are `[24-byte key][8-byte sequence]`, each key counting on
 * its own, and app grants are approved on key 0. A device's key is
 *
 *   [1 byte 0x01][4 bytes permission id][15 zero bytes][4 bytes approval index]
 *
 * The first byte keeps it apart from key 0 and from any key used for another
 * purpose, whatever the permission id. The id is fixed by the passkey's
 * credential. Indexes 0 through 3 bound its possible approval keys; the
 * registry keeps approvals at one index, starting at 0. Removal spends or
 * burns every unused key and is final. An approval is signed at its key's
 * sequence 0, where the key stands on every chain until it is used or burned
 * there, so the approval's nonce is this key shifted left by 64 bits.
 */
export const getSliceWalletDeviceInstallNonceKey = ({
  approvalIndex = 0,
  permissionId
}: {
  approvalIndex?: number
  permissionId: Hex
}) => {
  assertSliceWalletDeviceApprovalIndex(approvalIndex)
  if (!isHex(permissionId, { strict: true }) || size(permissionId) !== 4) {
    throw new Error("Kernel permission id must be four bytes.")
  }
  return (
    (deviceInstallNonceKeyKind << 184n) |
    (BigInt(permissionId) << 152n) |
    BigInt(approvalIndex)
  )
}

/**
 * The account's call that ends every approval signed on one of a device
 * passkey's install-nonce keys: `setNonce` moving the key to sequence 1,
 * past the approvals' own nonce (its sequence 0). Kernel refuses it where
 * the key already stands at 1 or more (an approval was used or burned
 * there), so it is sent only where the key is unused.
 */
export const encodeSliceWalletDeviceApprovalBurnCall = ({
  account,
  approvalIndex = 0,
  permissionId
}: {
  account: Address
  approvalIndex?: number
  permissionId: Hex
}): { data: Hex; to: Address; value: bigint } => ({
  data: encodeFunctionData({
    abi: kernelValidationManagementAbi,
    args: [
      getSliceWalletDeviceInstallNonceKey({ approvalIndex, permissionId }),
      1n
    ],
    functionName: "setNonce"
  }),
  to: account,
  value: 0n
})

/**
 * The approval index of a device's install nonce, or null for a nonce that
 * is not the first of one of that permission's approval keys.
 */
export const getSliceWalletDeviceInstallNonceApprovalIndex = ({
  installNonce,
  permissionId
}: {
  installNonce: bigint
  permissionId: Hex
}) => {
  if (installNonce < 0n || installNonce >> 256n !== 0n) return null
  const approvalIndex = Number((installNonce >> 64n) & 0xffff_ffffn)
  try {
    return getSliceWalletDeviceInstallNonceKey({
      approvalIndex,
      permissionId
    }) <<
      64n ===
      installNonce
      ? approvalIndex
      : null
  } catch {
    return null
  }
}

/**
 * The device a root's approval installs, read from the approval as an
 * operation or a signature carries it: the packages, the install nonce it is
 * signed at and the root's signature. Null unless the packages are exactly
 * one device permission as `getSliceWalletDevicePermissionData` builds it
 * (DevicePolicy, then WebAuthnSigner keeping the passkey's key, under the id
 * the passkey's credential fixes), the nonce is the first of one of that
 * permission's own approval keys, so it can spend no other approval of the
 * account, and the signature has the size of a passkey's assertion.
 *
 * The answer names the passkey. Whether the account's root signed the
 * approval is Kernel's to check.
 */
export const readSliceWalletDeviceApprovalInstall = ({
  installNonce,
  packages,
  signature
}: {
  installNonce: bigint
  packages: readonly SliceKernelInstall[]
  signature: Hex
}) => {
  if (size(signature) === 0 || size(signature) > maximumApprovalSignatureSize)
    return null
  const device = readDevicePermissionPackages(packages)
  if (device === null) return null
  const approvalIndex = getSliceWalletDeviceInstallNonceApprovalIndex({
    installNonce,
    permissionId: device.permissionId
  })
  return approvalIndex === null ? null : { ...device, approvalIndex }
}
