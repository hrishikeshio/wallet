import type { Address, Hex } from "viem"
import type {
  SliceWalletAccountTargetRecovery,
  SliceWalletAccountTargetSigner,
  SliceWalletAccountTargetUserOperation,
  SliceWalletRegisteredRootCredential
} from "../protocol/index"
import type { SliceWalletRecoveryStopRequest } from "./recoveryStop"
import type {
  SliceWalletAccountCreation,
  SliceWalletAccountState
} from "./rotation"
import type { SliceWalletRpcValue } from "./rpc"

/**
 * A signed operation as a relay request carries it: who signed it, the
 * operation, and the chains it is for. An operation bound to a chain (a
 * change's own) names that one chain; a replayable one (a change's
 * catch-up copy, a stop) any of the account's.
 */
export type SliceWalletRelayOperationRequest = {
  chainIds: readonly number[]
  signer: SliceWalletAccountTargetSigner
  userOperation: SliceWalletAccountTargetUserOperation
}

/**
 * What an operation the relayer sends does:
 * - `change`: a chain's own operation of an account change, bound to that
 *   chain on the chain-bound rotation key, which the account (or a
 *   paymaster it names) pays for through its signed fees, or, with none,
 *   another chain's operation of the change pays for through its own,
 *   deploying the account through the chain's Slice Staker where it has no
 *   code;
 * - `copy`: an account change's catch-up copy, replayable on the
 *   replayable rotation key at its index, charging no fee: the moving on of
 *   the chain-bound rotation key, the change itself and the markers of the
 *   target it sets (`version`);
 * - `stop`: the one-prompt stop of a recovery request, the two burns of its
 *   key and nothing else, on a key of its own, at no fee.
 */
export type SliceWalletRelayOperationKind = "change" | "copy" | "stop"

/** An operation the relayer admitted, with what it does. */
export type SliceWalletRelayOperation = SliceWalletRelayOperationRequest &
  (
    | { kind: "change" }
    | {
        kind: "copy"
        /** The version of the target it sets, read from its markers. */
        version: number
      }
    | {
        kind: "stop"
        /** The recovery request it ends, read from its call data. */
        request: SliceWalletRecoveryStopRequest
      }
  )

/**
 * Why an operation is not admitted, with no chain read:
 * - `malformed`: not the wire shape, or past the relay's size bounds;
 * - `not_account_operation`: its sender is another account;
 * - `fee_above_cap`: its fees are above its chain's caps, or its priority
 *   fee above its most;
 * - `gas_above_cap`: a signed gas limit is above the relay's, or its
 *   transaction would execute with more than `transactionGas`;
 * - `not_admitted`: it is no kind the relayer sends: its nonce is on no
 *   key a kind runs on, in the mode that kind is signed in, a call is
 *   outside the account-change policy, or it deploys or names a paymaster
 *   where it may not;
 * - `target_missing`: it names a target and the account has none stored;
 * - `target_mismatch`: it names another target than the stored one, or a
 *   copy at another index than its version's;
 * - `signature_invalid`: its signer did not sign it;
 * - `signer_unknown`: the account's rows hold no such passkey, or another
 *   key for it;
 * - `signer_removed`: its signer was removed from the account.
 */
export type SliceWalletRelayOperationRefusal =
  | "fee_above_cap"
  | "gas_above_cap"
  | "malformed"
  | "not_account_operation"
  | "not_admitted"
  | "signature_invalid"
  | "signer_removed"
  | "signer_unknown"
  | "target_mismatch"
  | "target_missing"

/** A passkey's registry row, as far as the relayer reads it. */
export type SliceWalletRelayPasskey = {
  credential: SliceWalletRegisteredRootCredential
  /** Whether the account removed it. */
  removed: boolean
}

/**
 * How the account is created, from the registry's rows: KernelFactory's
 * call, and the owners and recovery it stands with where it has no code.
 */
export type SliceWalletRelayCreation = {
  call: SliceWalletAccountCreation
  owners: readonly SliceWalletRegisteredRootCredential[]
  recovery: SliceWalletAccountTargetRecovery | null
}

/**
 * Where a chain's operation comes from: one of the request's, by its index
 * there; `copy`, one of the account's stored catch-up copies; or `stop`,
 * one of the account's stored stops.
 */
export type SliceWalletRelayOperationSource = number | "copy" | "stop"

/** The operation a chain's plan considers, and where it comes from. */
export type SliceWalletRelayOperationCandidate = {
  operation: SliceWalletRelayOperation
  source: SliceWalletRelayOperationSource
}

/** One transaction of a chain's plan, in the order they are sent. */
export type SliceWalletRelayStep =
  | { kind: "deploy" }
  | {
      kind: "operation"
      operation: SliceWalletRelayOperation
      source: SliceWalletRelayOperationSource
    }

/**
 * Why nothing is sent on a chain, from one read of it:
 * - `no_code`: the account has no code there, and nothing deploys it: the
 *   request names a stop for the chain (a stop deploys nothing), or a
 *   change that doesn't deploy it and needs no copy, on a chain Slice
 *   doesn't sponsor;
 * - `no_creation`: the account has no code there and no row derives it;
 * - `signer_without_authority`: the operation's signer is no owner there
 *   under the install hash it signed under, even after the copies the
 *   chain lacks;
 * - `not_sponsored`: the request needs what Slice pays for only on a chain
 *   it sponsors (a stop, a copy it names, the copies a chain lacks with no
 *   operation of its own after them), and it doesn't sponsor this one;
 * - `nonce_mismatch`: the chain does not stand at the operation's nonce,
 *   after the copies it lacks (for a stop: an earlier stop on the same key
 *   has not run there, or another took its sequence and the request is not
 *   ended);
 * - `floor_raised`: Kernel's floor is not 0, so no target applies there;
 * - `not_above_version`: the operation's markers are not above the
 *   version the chain is marked with once the copies before it ran: the
 *   row is stale there;
 * - `behind`: the chain is behind the stored target, and neither the
 *   request nor the stored copies bring it there; an account is never
 *   deployed by copies that stop short of the target.
 *
 * Whether a chain is in line with the target is read from its state
 * (`holdsSliceWalletAccountTarget`), never from its markers.
 */
export type SliceWalletRelayChainRefusal =
  | "behind"
  | "floor_raised"
  | "no_code"
  | "no_creation"
  | "nonce_mismatch"
  | "not_above_version"
  | "not_sponsored"
  | "signer_without_authority"

/** What the relayer does on one chain, from one read of it. */
export type SliceWalletRelayPlan =
  | { status: "current" }
  | { reason: SliceWalletRelayChainRefusal; status: "refused" }
  | { status: "planned"; steps: readonly SliceWalletRelayStep[] }

/** A transaction the relayer's own account sends for one step. */
export type SliceWalletRelayTransaction = {
  data: Hex
  /**
   * `keccak256(chainId ‖ to ‖ data)`: one step on one chain has one, so the
   * same step is never sent twice.
   */
  fingerprint: Hex
  /**
   * The gas it executes with at most, and is simulated with: a
   * deployment's cap, and for an operation its signed limits and
   * EntryPoint's overhead. Sent with the gas a chain takes for its data on
   * top (`getSliceWalletRelayGasLimit`).
   */
  gas: bigint
  kind: SliceWalletRelayStep["kind"]
  /**
   * What it is about: the account for a deployment, the operation's hash on
   * this chain for an operation.
   */
  subject: Hex
  to: Address
}

/** What one simulation of a chain's plan showed. */
export type SliceWalletRelaySimulation =
  | {
      /** The gas each transaction used, in the plan's order. */
      gasUsed: readonly bigint[]
      ok: true
      /**
       * The operation's `UserOperationEvent`, where the plan has one: what
       * EntryPoint counted and charged for it.
       */
      operation: SliceWalletUserOperationEvent | null
      /** The account's state after every transaction. */
      state: SliceWalletAccountState
    }
  | {
      /** The step that failed, or whose effect the state does not show. */
      failed: number
      ok: false
      reason: "call_failed" | "effect_missing"
    }

/**
 * The price an operation the account pays for is signed at on one chain,
 * as the relayer quotes it (`getSliceWalletRelayQuote`): its fees, Slice's
 * margin in them, and `preVerificationGas` as `fixed + perByte × size`.
 */
export type SliceWalletRelayQuote = {
  chainId: number
  maxFeePerGas: bigint
  maxPriorityFeePerGas: bigint
  preVerificationGas: { fixed: bigint; perByte: bigint }
}

/** An operation's `UserOperationEvent`, as EntryPoint emitted it. */
export type SliceWalletUserOperationEvent = {
  /** What EntryPoint repaid the beneficiary for it. */
  actualGasCost: bigint
  /** The gas EntryPoint charged it for, `preVerificationGas` included. */
  actualGasUsed: bigint
  nonce: bigint
  sender: Address
  /** Whether its calls ran: false when they reverted, and it still paid. */
  success: boolean
  /** Its EntryPoint hash on the chain. */
  userOperationHash: Hex
}

/** Why the relayer leaves an operation out of a batch, or refuses it. */
export type SliceWalletRelayBatchRefusal =
  /** EntryPoint refused its validation (`FailedOp`): its AA code. */
  | { code: string; reason: "validation_failed" }
  /** It validates and its calls revert: the account would pay for nothing. */
  | { reason: "calls_reverted" }
  /** What EntryPoint repays the relayer for it doesn't cover what it costs. */
  | { reason: "fee_below_cost" }

/**
 * An operation waiting in a chain's queue, as a batch is cut from it
 * (`cutSliceWalletRelayBatch`).
 */
export type SliceWalletRelayQueued = {
  account: Address
  /**
   * Whether a batch already carried it and was mined (or lost its nonce)
   * without it: such an operation goes alone, so a batch that reverts on
   * chain costs no more than its own gas when its operations go again.
   */
  carried?: boolean
  /** Its signed verification and call gas, with EntryPoint's overhead. */
  gas: bigint
  /** Its EntryPoint hash on the chain. */
  hash: Hex
  /** Whether it charges the account: one that does pays the relayer back. */
  repaid: boolean
  /** Whether everything it waits for (a deployment, earlier copies) was mined. */
  ready: boolean
}

/**
 * What a batch's repayments come to against what it costs the relayer
 * (`getSliceWalletRelayWorth`).
 */
export type SliceWalletRelayWorth = {
  /** The transaction's gas at the relayer's price, and the data fee. */
  costWei: bigint
  /** Whether the repayments cover the cost. */
  covered: boolean
  /** Repayments less the cost: what the relayer keeps, or loses. */
  marginWei: bigint
  /** Each operation's repayment, in the batch's order. */
  repaidWei: readonly bigint[]
}

/** What a node answers one request: its result, its refusal, or nothing. */
export type SliceWalletRelayNodeAnswer =
  | { result: SliceWalletRpcValue }
  | { error: { code: number; message: string } }
  | { unreachable: true }

/** A chain's node, asked one request at a time and never twice. */
export type SliceWalletRelayNode = {
  request: (
    method: string,
    params: readonly SliceWalletRpcValue[]
  ) => Promise<SliceWalletRelayNodeAnswer>
}
