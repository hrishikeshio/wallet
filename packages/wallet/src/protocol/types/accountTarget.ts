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
 * A passkey removed from the root, and the target version that removed it.
 * A chain that still holds it as an owner takes its removal from its own
 * state; once no chain does, the entry leaves the target.
 */
export type SliceWalletAccountTargetRemoved =
  SliceWalletRegisteredRootCredential & { version: number }

/**
 * Where an account's settings should stand on every chain. One per account,
 * replaced by the next: `version` grows by 1 each time. It names no chain
 * and no app grant.
 *
 * Plain JSON in its canonical form (`parseSliceWalletAccountTarget`): hex in
 * lowercase, addresses checksummed, `owners` in ascending owner id
 * (`getSliceWalletP256SignerId`) and `removed` in ascending
 * `credentialIdHash`.
 */
export type SliceWalletAccountTarget = {
  account: Address
  /** Every passkey of the account: the root's owners, each at weight 1. */
  owners: readonly SliceWalletRegisteredRootCredential[]
  /** The recovery method, or null for none. */
  recovery: SliceWalletAccountTargetRecovery | null
  removed: readonly SliceWalletAccountTargetRemoved[]
  version: number
}

/**
 * The passkey that signed a target's change, an owner of the root, and the
 * root's install hash its approval binds: the creation's until a recovery
 * installs another.
 */
export type SliceWalletAccountTargetSigner =
  SliceWalletRegisteredRootCredential & { installHash: Hex }

/**
 * The signed operation a target's proof keeps: the fields its hash covers,
 * and its signature, the owner's approval of it or of several operations
 * with this one's proof (`encodeSliceWalletRootOperationsSignature`). A
 * replayable operation (signed once for every chain) never deploys and
 * names no paymaster; a chain-bound one may do both.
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
 * the target's version or a target's marker.
 */
export type SliceWalletInstallNonceKeyKind =
  | { kind: "grants" }
  | { kind: "targetVersion" }
  | { kind: "target" }
