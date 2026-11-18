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
 * One key that can recover an account, by its signer id in WeightedSigner:
 * for an Ethereum key, its address (an EOA, or an EOA delegated with
 * EIP-7702, which signs with its own key all the same). Its weight counts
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
 * A guardian's approval, checked against the guardian it should come from.
 * Approvals sign a recovery's `Proposal`; the finalizer signs its
 * `WeightedUserOperation`. The approval is in WeightedSigner's packed form,
 * its key type first (`encodeSliceWalletSecp256k1Approval` for an Ethereum
 * key's signature), so a key of another type is carried the same way.
 */
export type SliceWalletRecoveryGuardianSignature = {
  approval: Hex
  guardian: Address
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
