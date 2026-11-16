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
 * A removed device passkey and the target version that recorded its removal.
 * Each chain uninstalls it and burns all four approval keys from its own state.
 */
export type SliceWalletAccountTargetRemoved = {
  credentialIdHash: Hex
  version: number
}

/**
 * Where an account's settings should stand on every chain. One per account,
 * replaced by the next: `version` grows by 1 each time. It names no chain,
 * no active device and no app grant.
 *
 * Plain JSON in its canonical form (`parseSliceWalletAccountTarget`): hex in
 * lowercase, addresses checksummed, `removed` in ascending
 * `credentialIdHash`.
 */
export type SliceWalletAccountTarget = {
  account: Address
  /** The recovery method, or null for none. */
  recovery: SliceWalletAccountTargetRecovery | null
  removed: readonly SliceWalletAccountTargetRemoved[]
  /** The main passkey. */
  root: SliceWalletRegisteredRootCredential
  /**
   * The salt the main passkey's root is installed under, the same on every
   * chain: the creation's (zero) while the account keeps the passkey it was
   * created with, a new random one from the target that names another.
   */
  rootSalt: Hex
  version: number
}

/**
 * The passkey that signed a target's change, and how it signed. `root`:
 * Kernel's root validation checked the signature, a packed approval under
 * the root `configuration` hash the chain held. `device`: the passkey's own
 * device permission did.
 */
export type SliceWalletAccountTargetSigner =
  SliceWalletRegisteredRootCredential &
    ({ kind: "device" } | { configuration: Hex; kind: "root" })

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
