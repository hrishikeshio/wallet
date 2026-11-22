import type { Address, Hex } from "viem"
import type { SliceWalletAccountTargetUserOperation } from "../protocol/index"
import type { SliceWalletRelayQuote } from "./relay"

/** An operation's gas limits and fees. */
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
 * it runs on, so one signature serves them all.
 */
export type SliceWalletReplayableUserOperation = SliceWalletRotationGas & {
  callData: Hex
  nonce: bigint
  sender: Address
  signature: Hex
}

/**
 * One replayable operation for `chainIds`, and the chain-agnostic hash its
 * signers sign once. `userOperation` is unsigned (`signature` is "0x").
 */
export type SliceWalletReplayableOperation = {
  chainIds: readonly number[]
  hash: Hex
  userOperation: SliceWalletReplayableUserOperation
}

/**
 * How the account comes to exist on a chain: KernelFactory's deploy call
 * with the packages it was created with. Anyone may send it; it installs the
 * creation root, which later signed changes may replace.
 */
export type SliceWalletAccountCreation = {
  account: Address
  factory: Address
  factoryData: Hex
}

/** A signed replayable change: one nonce and one callData, signed once. */
export type SliceWalletRotationEntry = {
  callData: Hex
  nonce: bigint
  userOperation: SliceWalletReplayableUserOperation
}

/** Where a chain included an operation, and whether its calls ran. */
export type SliceWalletRotationInclusion = {
  /** The block that holds it, when the payer read one. */
  blockNumber?: bigint
  success: boolean
  transactionHash: Hex
}

/** Pays for and sends a chain's operations. */
export type SliceWalletRotationPayer = {
  /**
   * Sends KernelFactory's deploy call and resolves once it is mined. Absent
   * when this payer can't deploy: the account then pays its own operations
   * and needs code first.
   */
  deploy?: (creation: SliceWalletAccountCreation) => Promise<void>
  /**
   * The inclusion of an operation this payer may have sent, by its hash: null
   * when the chain holds none. One bounded read (a bundler's receipt), for
   * a confirmation that was lost. Absent when the payer has no such read.
   */
  find?: (
    userOperation: SliceWalletReplayableUserOperation
  ) => Promise<SliceWalletRotationInclusion | null>
  /**
   * Includes one signed operation and resolves once it is mined. `success`
   * is the operation's execution; a mined operation consumed its nonce
   * either way.
   */
  submit: (
    userOperation: SliceWalletReplayableUserOperation
  ) => Promise<SliceWalletRotationInclusion>
}

/**
 * What sending signed operations left on a chain:
 * - `synced`: the requested configuration and pending operations verified.
 * - `undeployed`: the account has no code and the payer can't deploy it.
 * - `unpaid`: no payer for this chain.
 * - `unsigned`: the next entry has no operation for this chain.
 * - `unfunded`: the payer can't cover the next entry's prefund there;
 *   `shortfall` is what it still needs, in wei.
 * - `blocked`: the next entry charges no fee (a recovery operation) and the
 *   payer can't send it; every later entry waits behind it there.
 * - `failed`: sending the next entry failed (see `error`).
 * - `pending`: the entries the chain misses can't be sent now. With
 *   `unchecked`, a later attempt may still send them.
 * - `diverged`: what the chain shows after sending isn't what the entries
 *   leave: another operation took a nonce, or it ended in another state.
 * `applied` counts the entries applied there, in order; `reverted` lists
 * those mined whose calls reverted (their nonce is used all the same).
 */
export type SliceWalletRotationChainOutcome = {
  applied: number
  chainId: number
  error?: string
  reverted?: readonly number[]
  /** Set on `unfunded`: the wei the payer still needs there for the entry. */
  shortfall?: bigint
  /** Set on `pending` when what the chain misses wasn't ruled out. */
  unchecked?: boolean
  status:
    | "blocked"
    | "diverged"
    | "failed"
    | "pending"
    | "synced"
    | "undeployed"
    | "unfunded"
    | "unpaid"
    | "unsigned"
}

/**
 * What one read of an account's state covers: the EntryPoint keys its
 * changes are signed on, the root's owners asked about, and the
 * permissions, guardians and recovery proposals whose state decides whether
 * a later change validates. Built from the account's creation and the
 * changes known for it; the same scope must be read on every chain
 * compared.
 */
export type SliceWalletAccountChangeScope = {
  /** Each recovery permission's guardians, as its install names them. */
  guardians: readonly { guardian: Address; permissionId: Hex }[]
  /**
   * Kernel install-nonce keys whose next sequence is read, with Kernel's
   * floor under them: the account target's markers. Absent or empty, none
   * is read. They never enter the digest.
   */
  installNonceKeys?: readonly bigint[]
  /** EntryPoint keys whose next sequence is read. */
  keys: readonly bigint[]
  /**
   * The root's owners whose slot is read, by owner id
   * (`getSliceWalletP256SignerId`): nothing on chain lists them.
   */
  owners: readonly Address[]
  /** Permissions read, by id: a recovery's, or any a change names. */
  permissionIds: readonly Hex[]
  /** Recovery proposals read: the operation each proposes. */
  proposals: readonly { callData: Hex; nonce: bigint; permissionId: Hex }[]
}

/**
 * An account's state on one chain, from a single read at one block: where
 * its change keys stand and a digest of managed security configuration.
 * Matching digests align configuration; actual nonces and signer epochs still
 * decide whether an already signed operation validates on each chain.
 */
export type SliceWalletAccountState = {
  chainId: number
  /** Whether the account has code. */
  deployed: boolean
  /**
   * What the account holds to pay its own operations there: its ETH and its
   * EntryPoint deposit. On every state a chain's read answered; absent from
   * one known without a read.
   */
  funds?: { balance: bigint; deposit: bigint }
  /**
   * keccak256 over the scope's managed configuration: Kernel's root and active
   * permissions, their keys, policies and guardians, and whether each proposal
   * can still run. Left out: what a module keeps for a permission Kernel no
   * longer holds, nonces and epochs. None of them orders intent.
   */
  digest: Hex
  /**
   * Kernel's floor under every install-nonce key (`validNonceFrom`): 0
   * unless something raised it, and where the account has no code. Null
   * when the scope names no install-nonce key.
   */
  installNonceFloor: bigint | null
  /**
   * Kernel's next sequence for every install-nonce key of the scope, the
   * floor included (`nonce(key)`): 0 where the account has no code.
   */
  installNonces: ReadonlyMap<bigint, bigint>
  /** EntryPoint's next sequence for every key of the scope. */
  nonces: ReadonlyMap<bigint, bigint>
  /**
   * The scope's recovery proposals the account can cancel here: pending,
   * under a timelock that is still installed.
   */
  pendingProposals: readonly {
    callData: Hex
    nonce: bigint
    permissionId: Hex
  }[]
  /** Each permission of the scope, by lowercase id. */
  permissions: ReadonlyMap<
    string,
    { installed: boolean; policies: readonly Address[]; signer: Address }
  >
  /**
   * Kernel's root validation and WeightedValidator's configuration, as
   * stored (zero where nothing is installed): its configuration hash (its
   * state) and install hash (what every approval binds), the scope's owners
   * holding weight and those removed for good, and its threshold and total
   * weight, which tell whether it holds any owner the scope didn't name.
   */
  root: {
    configuration: Hex
    installHash: Hex
    owners: readonly Address[]
    removed: readonly Address[]
    threshold: number
    totalWeight: number
    validationId: Hex | null
  }
}

/**
 * An account's state on one chain without its digest: what the target's
 * rules read, and what is known of an account with no code there without a
 * read (`getSliceWalletAccountStateWithoutCode`).
 */
export type SliceWalletAccountStateWithoutDigest = Omit<
  SliceWalletAccountState,
  "digest"
>

/**
 * A chain an account change is prepared for: its state, read through the
 * target's scope, and the relayer's quote of an operation the account pays
 * for there (`getSliceWalletRelayQuote`).
 */
export type SliceWalletAccountChangeChain = {
  chainId: number
  quote: SliceWalletRelayQuote
  state: SliceWalletAccountStateWithoutDigest
}

/** One chain's own operation of an account change, bound to that chain. */
export type SliceWalletAccountChangeOperation = {
  chainId: number
  /**
   * The gas at its chain's price it repays besides its own
   * (`getSliceWalletRelayOperationGas`): the catch-up the relayer sends
   * before it there, and another chain's operation it pays for.
   */
  repaysGas?: bigint
  userOperation: SliceWalletAccountTargetUserOperation
}

/**
 * An operation of an account change as its one approval covers it: a
 * chain's own, or the catch-up copy (`chainId` null, replayable).
 */
export type SliceWalletAccountChangeProofed = {
  chainId: number | null
  userOperation: SliceWalletAccountTargetUserOperation
}

/**
 * A chain an account change has no operation of its own for, and why
 * (`prepareSliceWalletAccountChange`).
 */
export type SliceWalletAccountChangeSkip = {
  chainId: number
  reason:
    | "current"
    | "no_staker"
    | "not_priced"
    | "signer_not_owner"
    | "too_many_calls"
}
