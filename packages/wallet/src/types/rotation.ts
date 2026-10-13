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
 * creation root, which later signed changes may replace.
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

/** A chain on which signed operations are applied. */
export type SliceWalletRotationTarget = {
  chainId: number
  client: SliceWalletPublicClient
  /** Null when nothing can pay on this chain right now. */
  payer: SliceWalletRotationPayer | null
}

/**
 * What a sync left on a chain:
 * - `synced`: the requested configuration and pending operations verified.
 * - `undeployed`: the account has no code and the payer can't deploy it.
 * - `unpaid`: no payer for this chain.
 * - `unsigned`: the next entry has no operation for this chain's group.
 * - `unfunded`: the payer can't cover the next entry's prefund there;
 *   `shortfall` is what it still needs, in wei.
 * - `blocked`: the next entry charges no fee (a recovery operation) and the
 *   payer can't send it; every later entry waits behind it there. For an
 *   account change, also: the chain needs an operation only a recovery's
 *   guardians can authorize.
 * - `failed`: sending the next entry failed (see `error`).
 * - `pending`: the entries the chain misses can't be sent now: the store
 *   that keeps them couldn't be read, what it holds doesn't bring the chain
 *   to an up-to-date chain's state (whether or not it runs there), they
 *   couldn't be checked, or they are more than one sync replays. With
 *   `unchecked`, a later sync may still find or check them: the store or a
 *   simulation was out of reach, or the checks one sync makes ran out.
 *   Without it, nothing kept brings the chain there.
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
 * changes are signed on, and the permissions, guardians and recovery
 * proposals whose state decides whether a later change validates. Built
 * from the account's creation and the changes known for it; the same scope
 * must be read on every chain compared.
 */
export type SliceWalletAccountChangeScope = {
  /** The permissions among `permissionIds` whose signer is a passkey's. */
  devicePermissionIds: readonly Hex[]
  /** Each recovery permission's guardians, as its install names them. */
  guardians: readonly { guardian: Address; permissionId: Hex }[]
  /**
   * Kernel install-nonce keys whose next sequence is read, with Kernel's
   * floor under them: the account target's markers and device passkeys'
   * approval keys. Absent or empty, neither is read. They never enter the
   * digest.
   */
  installNonceKeys?: readonly bigint[]
  /** EntryPoint keys whose next sequence is read. */
  keys: readonly bigint[]
  /** Permissions read, by id: a device passkey's or a recovery's. */
  permissionIds: readonly Hex[]
  /** Recovery proposals read: the operation each proposes. */
  proposals: readonly { callData: Hex; nonce: bigint; permissionId: Hex }[]
  /** The permissions among `permissionIds` whose signer is the guardians'. */
  recoveryPermissionIds: readonly Hex[]
}

/** A P-256 public key as the WebAuthn modules keep it. */
export type SliceWalletAccountStateKey = { x: bigint; y: bigint }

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
    {
      installed: boolean
      policies: readonly Address[]
      /** The key WebAuthnSigner keeps for it: a device passkey's. */
      publicKey: SliceWalletAccountStateKey | null
      signer: Address
    }
  >
  /** Kernel's root validation and the key WebAuthnValidator keeps for it. */
  root: {
    publicKey: SliceWalletAccountStateKey | null
    validationId: Hex | null
  }
}

/** A signed operation as the ID registry keeps and answers it. */
export type SliceWalletStoredAccountChange = {
  group: string
  /** The order the registry recorded it in, across the account's keys. */
  ordinal: number
  userOperation: SliceWalletReplayableUserOperation
}

/**
 * A change a chain may have missed: one nonce and one callData, with every
 * operation kept for it (a group's, or a group's again at other fees). Each
 * operation's `ordinal` orders it against the account's others (the
 * registry's recording order); null for one this device hasn't stored yet.
 */
export type SliceWalletAccountChangeCandidate = {
  callData: Hex
  nonce: bigint
  operations: readonly {
    group: string
    ordinal: number | null
    userOperation: SliceWalletReplayableUserOperation
  }[]
}

/** A chain an account's changes are applied on, with its state as read. */
export type SliceWalletAccountChangeTarget = SliceWalletRotationTarget & {
  state: SliceWalletAccountState
}

/** What a sync left on a chain, and the state it was last read in. */
export type SliceWalletAccountChangeOutcome =
  SliceWalletRotationChainOutcome & {
    state: SliceWalletAccountState
  }
