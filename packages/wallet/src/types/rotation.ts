import type { Address, Hex } from "viem"
import type { SliceWalletPublicClient } from "./account"

/** The validation that signs a replayable change: the root, or a permission. */
export type SliceWalletRotationAuthority =
  | { kind: "root" }
  | { kind: "permission"; permissionId: Hex }

/** Gas limits and fees: one set for every chain of a group. */
export type SliceWalletRotationGas = {
  callGasLimit: bigint
  maxFeePerGas: bigint
  maxPriorityFeePerGas: bigint
  preVerificationGas: bigint
  verificationGasLimit: bigint
}

/**
 * A UserOperation signed in Kernel's replayable mode. It never deploys and
 * names no paymaster: every byte the hash covers is the same on each chain
 * of its group, so one signature serves them all.
 */
export type SliceWalletReplayableUserOperation = SliceWalletRotationGas & {
  callData: Hex
  nonce: bigint
  sender: Address
  signature: Hex
}

/**
 * One operation for the chains of a group, and the chain-agnostic hash its
 * signers sign once. `userOperation` is unsigned (`signature` is "0x").
 */
export type SliceWalletReplayableOperationGroup = {
  chainIds: readonly number[]
  group: string
  hash: Hex
  userOperation: SliceWalletReplayableUserOperation
}

/**
 * How the account comes to exist on a chain: KernelFactory's deploy call
 * with the packages it was created with. Anyone may send it; it installs the
 * creation root, which the account's log then replaces.
 */
export type SliceWalletAccountCreation = {
  account: Address
  factory: Address
  factoryData: Hex
}

/** A signed change: one nonce and one callData, an operation per group. */
export type SliceWalletRotationEntry = {
  callData: Hex
  nonce: bigint
  operations: readonly {
    group: string
    userOperation: SliceWalletReplayableUserOperation
  }[]
}

/**
 * Every replayable change an account made, in the order each chain applies
 * them. Entries are self-authenticating: a forged or reordered one fails
 * validation onchain.
 */
export type SliceWalletRotationLog = {
  account: Address
  creation: SliceWalletAccountCreation
  entries: readonly SliceWalletRotationEntry[]
}

/** A chain's replayable operations, in the order it ran them. */
export type SliceWalletChainRotationHistory = {
  chainId: number
  operations: readonly SliceWalletReplayableUserOperation[]
}

/** A chain's position in the log, read from its EntryPoint. */
export type SliceWalletRotationChainState = {
  chainId: number
  deployed: boolean
  /** EntryPoint's next nonce (key and sequence) per key the log uses. */
  nonces: ReadonlyMap<bigint, bigint>
}

/**
 * Where a chain stands against the log:
 * - `synced`: every entry applied.
 * - `behind`: entries from `next` on are still to apply, in order (after
 *   deploying the account when `deploy`).
 * - `diverged`: the chain consumed a replayable nonce the log doesn't hold,
 *   or applied entries out of order. Nothing more is sent there.
 */
export type SliceWalletRotationChainPlan =
  | { chainId: number; status: "synced" }
  | { chainId: number; deploy: boolean; next: number; status: "behind" }
  | { chainId: number; reason: string; status: "diverged" }

/** Pays for and sends a chain's operations. */
export type SliceWalletRotationPayer = {
  /**
   * Sends KernelFactory's deploy call and resolves once it is mined. Absent
   * when this payer can't deploy: the account then pays its own operations
   * and needs code first.
   */
  deploy?: (creation: SliceWalletAccountCreation) => Promise<void>
  /**
   * Includes one signed operation and resolves once it is mined. `success`
   * is the operation's execution; a mined operation consumed its nonce
   * either way.
   */
  submit: (
    userOperation: SliceWalletReplayableUserOperation
  ) => Promise<{ success: boolean; transactionHash: Hex }>
}

/** A chain the log is applied on. */
export type SliceWalletRotationTarget = {
  chainId: number
  client: SliceWalletPublicClient
  /** Null when nothing can pay on this chain right now. */
  payer: SliceWalletRotationPayer | null
}

/**
 * What a sync left on a chain:
 * - `synced`: every entry applied.
 * - `undeployed`: the account has no code and the payer can't deploy it.
 * - `unpaid`: no payer for this chain.
 * - `unsigned`: the next entry has no operation for this chain's group.
 * - `unfunded`: the payer can't cover the next entry's prefund there.
 * - `blocked`: the next entry charges no fee (a recovery operation) and the
 *   payer can't send it; every later entry waits behind it there.
 * - `failed`: sending the next entry failed (see `error`).
 * - `diverged`: see `SliceWalletRotationChainPlan`.
 * `applied` counts the entries applied there, in order; `reverted` lists
 * those mined whose calls reverted (their nonce is used all the same).
 */
export type SliceWalletRotationChainOutcome = {
  applied: number
  chainId: number
  error?: string
  reverted?: readonly number[]
  status:
    | "blocked"
    | "diverged"
    | "failed"
    | "synced"
    | "undeployed"
    | "unfunded"
    | "unpaid"
    | "unsigned"
}

/** One of the account's changes a chain ran, where it ran. */
export type SliceWalletRotationCheckpointOperation = {
  blockNumber: bigint
  /** Whether its calls ran (a reverted change still used its nonce). */
  success: boolean
  userOperation: SliceWalletReplayableUserOperation
}

/**
 * A chain's history of the account's changes up to a finalized block, as
 * this device read and verified it whole: a later read scans only the
 * blocks after it. Finalized blocks never reorganize, so it stays true.
 */
export type SliceWalletRotationCheckpoint = {
  /** The finalized block it covers, inclusive. */
  blockNumber: bigint
  chainId: number
  operations: readonly SliceWalletRotationCheckpointOperation[]
}

/**
 * Where a device keeps one account's checkpoints: its own storage, trusted
 * by it alone and never shared.
 */
export type SliceWalletRotationCheckpoints = {
  discard: (chainId: number) => void
  read: (chainId: number) => SliceWalletRotationCheckpoint | null
  write: (checkpoint: SliceWalletRotationCheckpoint) => void
}
