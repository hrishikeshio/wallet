import type { Hex } from "viem"
import type { SliceWalletRegisteredRootCredential } from "./account"
import type { SliceKernelInstall } from "./kernel"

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

/** What both layouts of a device passkey's sign-in proof carry. */
type SliceWalletDeviceSignInApproval = {
  /** Which of the passkey's approvals the preparation hands to the account. */
  approvalIndex: number
  /** The root's signature of the approval, unchecked. */
  approvalSignature: Hex
  /** The passkey the approval installs as a device. */
  credential: SliceWalletRegisteredRootCredential
  /** Kernel's install nonce the approval is signed at. */
  installNonce: bigint
}

/**
 * The preparation of a device passkey's sign-in proof, as a verifier reads
 * it from the signature alone (`parseSliceWalletAccountSignature`): the
 * root's approval of the device, handed to the account before it is asked.
 *
 * - `helper`: through Slice's bootstrap factory, compressed, after the
 *   account's `creation` (KernelFactory's packages and index, which derive
 *   the account). It holds whether or not the account has code.
 * - `account`: to the account itself, which must have code.
 */
export type SliceWalletDeviceSignInProof =
  | (SliceWalletDeviceSignInApproval & { layout: "account" })
  | (SliceWalletDeviceSignInApproval & {
      creation: { index: bigint; packages: readonly SliceKernelInstall[] }
      layout: "helper"
    })

/**
 * Which of a Slice account's validations checks a signature, read from the
 * signature alone (`parseSliceWalletAccountSignature`).
 *
 * - `root`: the account's root.
 * - `device`: the device permission `permissionId`. With `proof` null the
 *   account must already hold it; otherwise the signature is a sign-in
 *   proof, which installs the device in the verifier's simulation first.
 *
 * `signature` is the account's own, out of any ERC-6492 wrapper, unchecked.
 */
export type SliceWalletAccountSignature =
  | { kind: "root"; signature: Hex }
  | {
      kind: "device"
      permissionId: Hex
      proof: SliceWalletDeviceSignInProof | null
      signature: Hex
    }
