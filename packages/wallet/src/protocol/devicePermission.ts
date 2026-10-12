import {
  bytesToBigInt,
  concat,
  encodeAbiParameters,
  type Hex,
  hexToBytes,
  isHex,
  keccak256,
  size,
  slice,
  stringToHex
} from "viem"
import { sliceWalletKernelAddresses } from "./constants"
import type { SliceWalletRegisteredRootCredential } from "./types/account"
import type { SliceKernelPermissionData } from "./types/kernel"

/** The first byte of a device approval's install-nonce key. */
const deviceInstallNonceKeyKind = 0x01n
const maximumApprovalIndex = 0xffff_ffff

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
    approvalIndex > maximumApprovalIndex
  ) {
    throw new Error("A device approval index is an unsigned 32-bit integer.")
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

/** What WebAuthnSigner keeps of a passkey: its key and its credential's hash. */
export const encodeSliceWalletWebAuthnSignerData = ({
  credentialIdHash,
  publicKey
}: {
  credentialIdHash: Hex
  publicKey: Hex
}) => {
  const bytes = hexToBytes(publicKey)
  if (bytes.length !== 65 || bytes[0] !== 4) {
    throw new Error("Expected an uncompressed P-256 session public key.")
  }
  if (hexToBytes(credentialIdHash).length !== 32) {
    throw new Error("WebAuthn credential id hash must be 32 bytes.")
  }
  return encodeAbiParameters(
    [
      {
        components: [
          { name: "pubKeyX", type: "uint256" },
          { name: "pubKeyY", type: "uint256" }
        ],
        name: "WebAuthnSignerData",
        type: "tuple"
      },
      { name: "authenticatorIdHash", type: "bytes32" }
    ],
    [
      {
        pubKeyX: bytesToBigInt(bytes.slice(1, 33)),
        pubKeyY: bytesToBigInt(bytes.slice(33, 65))
      },
      credentialIdHash
    ]
  )
}

/**
 * A device passkey's permission as an account installs it: SudoPolicy, and
 * WebAuthnSigner keeping the passkey's key, under the id its credential
 * fixes. The modules are at the same addresses on every chain, so the same
 * packages install it everywhere.
 */
export const getSliceWalletDevicePermissionData = (
  credential: SliceWalletRegisteredRootCredential
): SliceKernelPermissionData => ({
  id: getSliceWalletDevicePermissionId(credential.credentialIdHash),
  policies: [
    { address: sliceWalletKernelAddresses.sudoPolicy, data: "0x", kind: "sudo" }
  ],
  signer: {
    address: sliceWalletKernelAddresses.webAuthnSigner,
    data: encodeSliceWalletWebAuthnSignerData(credential)
  }
})

/**
 * The install-nonce key a device passkey's approval is signed on. Kernel's
 * install nonces are `[24-byte key][8-byte sequence]`, each key counting on
 * its own, and app grants are approved on key 0. A device's key is
 *
 *   [1 byte 0x01][4 bytes permission id][15 zero bytes][4 bytes approval index]
 *
 * The first byte keeps it apart from key 0 and from any key used for another
 * purpose, whatever the permission id. The id is fixed by the passkey's
 * credential, so the approval index tells one passkey's approvals apart: 0
 * for its first, the next one each time it is added again after a removal
 * (which spends or burns the key before it). An approval is signed at its
 * key's sequence 0, where the key stands on every chain until it is used or
 * burned there, so the approval's nonce is this key shifted left by 64 bits.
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
