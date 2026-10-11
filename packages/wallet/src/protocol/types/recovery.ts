import type { Address, Hex } from "viem"
import type { SliceWalletRegisteredRootCredential } from "./account"
import type { SliceKernelPolicy } from "./kernel"

export type SliceTimelockPolicyParameters = {
  delaySec?: number
  expirationSec?: number
  guardian?: Address
  policyAddress?: Address
}

export type SliceTimelockPolicy = SliceKernelPolicy & {
  sliceTimelockPolicyParams: {
    delaySec: number
    expirationSec: number
    guardian: Address
    policyAddress: Address
    type: "slice-timelock"
  }
}

/**
 * One key that can recover an account: an EOA, or an EOA delegated with
 * EIP-7702, which signs with its own key all the same. Its weight counts
 * toward the threshold.
 */
export type SliceWalletRecoveryGuardian = {
  address: Address
  weight: number
}

/**
 * Who can recover an account: any guardians whose weights together reach
 * the threshold. A recovery key created in the browser is a single guardian
 * of weight 1 with threshold 1. Canonical when the guardians are in
 * ascending address order.
 */
export type SliceWalletRecoveryGuardians = {
  guardians: readonly SliceWalletRecoveryGuardian[]
  threshold: number
}

/**
 * Where one generation of a recovery configuration stands for an account on
 * a chain (`readSliceWalletRecoveryGenerations`): held by Kernel, never
 * used, or used and removed, which no install can undo.
 */
export type SliceWalletRecoveryGeneration = {
  generation: number
  permissionId: Hex
  state: "fresh" | "installed" | "retired"
}

/**
 * A guardian's signature, checked against the address it should recover to.
 * Approvals sign a recovery's `Proposal`; the finalizer signs its
 * `WeightedUserOperation`.
 */
export type SliceWalletRecoveryGuardianSignature = {
  guardian: Address
  signature: Hex
}

/** The operation fields a guardian's approval covers: everything but gas. */
export type SliceWalletRecoveryApprovalOperation = {
  callData: Hex
  nonce: bigint
  sender: Address
}

export type PredictSliceWalletKernelAccountAddressParameters = {
  chainId: number
  credential: SliceWalletRegisteredRootCredential
  factoryVersion?: string
  index?: bigint
  recoveryGuardians: SliceWalletRecoveryGuardians
}
