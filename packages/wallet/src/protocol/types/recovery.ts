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
 * One guardian of a recovery, by its signer id in WeightedSigner: a
 * wallet's address, or for a key the low 20 bytes of the keccak of its
 * verifier and key (`getSliceWalletSignerId`), a composite key's among them.
 * Its weight counts toward the threshold.
 */
export type SliceWalletRecoveryGuardian = {
  address: Address
  weight: number
}

/**
 * Who can recover an account: any guardians whose weights together reach
 * the threshold. A recovery code alone is a single guardian of weight 1
 * with threshold 1. Canonical when the guardians are in ascending id order.
 */
export type SliceWalletRecoveryGuardians = {
  guardians: readonly SliceWalletRecoveryGuardian[]
  threshold: number
}

/**
 * A guardian Slice ID sets up, by its keys, each one guardian
 * (`getSliceWalletRecoveryGuardianId`): a recovery code (its secp256k1
 * key's address and its leanSPHINCS public key, both signing as one
 * composite key), a passkey (its 97-byte key, the passkey's then the
 * leanSPHINCS key from its PRF, both signing as an owner's do), or a wallet
 * (its address).
 */
export type SliceWalletRecoveryGuardianKey =
  | { address: Address; kind: "recovery-code"; leanSphincs: Hex }
  | { kind: "passkey"; publicKey: Hex }
  | { address: Address; kind: "wallet" }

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
 * A guardian's approval, checked against the guardian it should come from
 * (its signer id). Approvals sign a recovery's `Proposal`; the finalizer
 * signs its `WeightedUserOperation`. The approval is in WeightedSigner's
 * packed form, its kind first: a wallet's signature
 * (`encodeSliceWalletSecp256k1Approval`) or a key's, with its verifier and
 * key (`encodeSliceWalletKeyApproval`), a composite key's composite
 * signature among them.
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
