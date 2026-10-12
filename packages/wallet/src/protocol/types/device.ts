import type { Hex } from "viem"
import type { SliceWalletRegisteredRootCredential } from "./account"

/**
 * A device passkey's enabling operation, as a relay reads it from the
 * operation alone (`parseSliceWalletDeviceEnablingUserOperation`).
 */
export type SliceWalletDeviceEnablingOperation = {
  /** Which of the passkey's approvals the operation spends. */
  approvalIndex: number
  /** The root's signature of the approval, unchecked. */
  approvalSignature: Hex
  /** The passkey the operation installs as a device, and is signed by. */
  credential: SliceWalletRegisteredRootCredential
  /** Kernel's install nonce the approval is signed at. */
  installNonce: bigint
  /** The device permission's id: the credential's, and the nonce's. */
  permissionId: Hex
  /** The device's own signature of the operation, unchecked. */
  userOperationSignature: Hex
}
