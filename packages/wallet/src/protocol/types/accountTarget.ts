import type { Address, Hex } from "viem"
import type { SliceWalletRegisteredRootCredential } from "./account"
import type { SliceWalletRecoveryGuardians } from "./recovery"

/**
 * A recovery method as a target names it: the guardians, and the permission
 * id of one of their setups (a generation of that configuration under
 * Slice's timelock). The id alone installs nothing; the guardians rebuild
 * the permission it names.
 */
export type SliceWalletAccountTargetRecovery = {
  permissionId: Hex
  recoveryGuardians: SliceWalletRecoveryGuardians
}

/**
 * A recovery request the target ends: the request's own nonce key (1 to
 * 65,535) under the target's recovery permission.
 */
export type SliceWalletAccountTargetStopped = {
  permissionId: Hex
  requestKey: number
}

/**
 * A device passkey the target removes: its credential, the approval it held
 * then (`approvalIndex`, 0 for a passkey that had none) and the version of
 * the target that removed it. A chain at or above that version already took
 * the removal: a device it holds since was added again.
 */
export type SliceWalletAccountTargetRemoved = {
  approvalIndex: number
  credentialIdHash: Hex
  version: number
}

/**
 * Where an account's settings should stand on every chain. One per account,
 * replaced by the next: `version` grows by 1 each time. It names no chain,
 * no active device and no app grant.
 *
 * Plain JSON in its canonical form (`parseSliceWalletAccountTarget`): hex in
 * lowercase, addresses checksummed, `stopped` in ascending `requestKey` and
 * `removed` in ascending `credentialIdHash`, then `approvalIndex`.
 */
export type SliceWalletAccountTarget = {
  account: Address
  /** The recovery method, or null for none. */
  recovery: SliceWalletAccountTargetRecovery | null
  removed: readonly SliceWalletAccountTargetRemoved[]
  /** The main passkey. */
  root: SliceWalletRegisteredRootCredential
  stopped: readonly SliceWalletAccountTargetStopped[]
  version: number
}

/** The passkey that signed a target's change, and how it signed. */
export type SliceWalletAccountTargetSigner =
  SliceWalletRegisteredRootCredential & {
    /**
     * `root`: Kernel's root validation checked the signature. `device`: the
     * passkey's own device permission did.
     */
    kind: "device" | "root"
  }

/**
 * The signed operation a target's proof keeps: the fields its hash covers,
 * and its signature. A replayable operation (signed once for every chain)
 * never deploys and names no paymaster; a chain-bound one may do both.
 */
export type SliceWalletAccountTargetUserOperation = {
  callData: Hex
  callGasLimit: bigint
  factory?: Address
  factoryData?: Hex
  maxFeePerGas: bigint
  maxPriorityFeePerGas: bigint
  nonce: bigint
  paymaster?: Address
  paymasterData?: Hex
  paymasterPostOpGasLimit?: bigint
  paymasterVerificationGasLimit?: bigint
  preVerificationGas: bigint
  sender: Address
  signature: Hex
  verificationGasLimit: bigint
}

/**
 * What proves a passkey signed a target: one operation of the change that
 * set it, whose calls end with the target's two markers, and who signed it.
 */
export type SliceWalletAccountTargetProof = {
  /**
   * The chain the operation is signed for, or null for one signed in
   * Kernel's replayable mode, for every chain.
   */
  chainId: number | null
  signer: SliceWalletAccountTargetSigner
  userOperation: SliceWalletAccountTargetUserOperation
}

/** A target and its proof: the account's one row. */
export type SliceWalletAccountTargetRow = {
  proof: SliceWalletAccountTargetProof
  target: SliceWalletAccountTarget
}

/** One call of the account's batch. */
export type SliceWalletAccountTargetCall = {
  data: Hex
  to: Address
  value: bigint
}

/** The two marker calls a change's batch ends with, as read back from it. */
export type SliceWalletAccountTargetMarkerCalls = {
  /** The target marker's key: `0x03 ‖ first 23 bytes of the target's hash`. */
  targetKey: bigint
  version: number
}

/**
 * What an install-nonce key is for, by its first byte: app grants (key 0),
 * a device passkey's approvals, the target's version or a target's marker.
 */
export type SliceWalletInstallNonceKeyKind =
  | { kind: "grants" }
  | { approvalIndex: number; kind: "deviceApproval"; permissionId: Hex }
  | { kind: "targetVersion" }
  | { kind: "target" }
