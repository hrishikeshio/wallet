import { type Hex, hexToBigInt, isHex } from "viem"
import { readSliceWalletDeviceApprovalInstall } from "../../devicePermission"
import { kernelValidationMode } from "../../kernel/constants"
import {
  decodeKernelNonce,
  getKernelPermissionNonceKey,
  isKernelEnableReplayableValidationMode,
  splitKernelNonce
} from "../../kernel/nonce"
import {
  decodeKernelEnableSignature,
  encodeKernelEnableSignature
} from "../../kernel/permission"
import type { SliceWalletDeviceEnablingOperation } from "../../types/device"
import type { SliceUserOperation } from "../../types/userOperation"

const readNonce = (nonce: Hex | bigint) => {
  if (typeof nonce === "bigint") return nonce
  try {
    return hexToBigInt(nonce)
  } catch {
    return null
  }
}

/**
 * Whether a nonce asks Kernel to install modules approved without a chain
 * id (mode bits 0x0c). The one operation Slice sends that way is a device
 * passkey's enabling operation, so a relay takes such a nonce only with
 * `parseSliceWalletDeviceEnablingUserOperation`'s answer.
 */
export const isSliceWalletChainAgnosticEnableNonce = (nonce: Hex | bigint) => {
  const value = readNonce(nonce)
  return (
    value === null ||
    value < 0n ||
    value >> 256n !== 0n ||
    isKernelEnableReplayableValidationMode(
      decodeKernelNonce(value).validationMode
    )
  )
}

/**
 * A device passkey's enabling operation, read from the operation itself, or
 * null for anything else. It is exactly:
 *
 * - a nonce on the device permission's own enabling key: mode 0x0c (the
 *   approval is checked without a chain id, the operation is signed for its
 *   chain), the permission type, the permission id, nothing else set;
 * - a signature that is Kernel's enable envelope in its one encoding, whose
 *   packages are the device permission and nothing else (DevicePolicy, then
 *   WebAuthnSigner keeping the passkey's key, as
 *   `getSliceWalletDevicePermissionData` builds them), under the id the
 *   passkey's credential fixes, which is the nonce's;
 * - an install nonce that is the first of one of that permission's own
 *   approval keys, so it can spend no other approval of the account.
 *
 * The answer names the passkey. Whether the account's root approved it is
 * Kernel's to check; what the operation calls, deploys or is paid by is the
 * relay's own policy, as for any operation.
 */
export const parseSliceWalletDeviceEnablingUserOperation = ({
  nonce,
  signature
}: {
  nonce: SliceUserOperation["nonce"] | bigint
  /** The operation's `signature` field, as it arrived. */
  signature?: unknown
}): SliceWalletDeviceEnablingOperation | null => {
  const value = readNonce(nonce)
  if (
    value === null ||
    value < 0n ||
    value >> 256n !== 0n ||
    typeof signature !== "string" ||
    !isHex(signature, { strict: true })
  )
    return null
  const { permissionId, validationMode } = decodeKernelNonce(value)
  if (
    validationMode !== kernelValidationMode.enableReplayable ||
    permissionId === undefined
  )
    return null
  try {
    if (
      splitKernelNonce(value).key !==
      getKernelPermissionNonceKey({
        enable: true,
        enableReplayable: true,
        permissionId
      })
    )
      return null
    const envelope = decodeKernelEnableSignature(signature)
    if (
      encodeKernelEnableSignature(envelope).toLowerCase() !==
      signature.toLowerCase()
    )
      return null
    const device = readSliceWalletDeviceApprovalInstall({
      installNonce: envelope.installNonce,
      packages: envelope.packages,
      signature: envelope.enableSignature
    })
    if (
      device === null ||
      device.permissionId.toLowerCase() !== permissionId.toLowerCase()
    )
      return null
    return {
      approvalIndex: device.approvalIndex,
      approvalSignature: envelope.enableSignature,
      credential: device.credential,
      installNonce: envelope.installNonce,
      permissionId,
      userOperationSignature: envelope.userOperationSignature
    }
  } catch {
    return null
  }
}
