import type { Address, Hex } from "viem"
import type {
  SliceWalletAccountTargetRecovery,
  SliceWalletAccountTargetSigner,
  SliceWalletRegisteredRootCredential
} from "../protocol/index"
import type { SliceWalletDeviceApproval } from "./device"
import type { SliceWalletRecoveryStopRequest } from "./recoveryStop"
import type {
  SliceWalletAccountCreation,
  SliceWalletAccountState,
  SliceWalletReplayableUserOperation
} from "./rotation"

/**
 * A signed operation as a relay request carries it: who signed it, the
 * operation, and the chains it is for. It names no chain of its own: it is
 * signed in Kernel's replayable mode.
 */
export type SliceWalletRelayOperationRequest = {
  chainIds: readonly number[]
  signer: SliceWalletAccountTargetSigner
  userOperation: SliceWalletReplayableUserOperation
}

/**
 * What an operation the relayer sends does:
 * - `target`: a change that ends with the markers of the account's stored
 *   target;
 * - `stop`: the one-prompt stop of a recovery request, the two burns of its
 *   key and nothing else, on a key of its own.
 */
export type SliceWalletRelayOperationKind = "stop" | "target"

/** An operation the relayer admitted, with what it does. */
export type SliceWalletRelayOperation = SliceWalletRelayOperationRequest &
  (
    | { kind: "target" }
    | {
        kind: "stop"
        /** The recovery request it ends, read from its call data. */
        request: SliceWalletRecoveryStopRequest
      }
  )

/**
 * Why an operation is not admitted, with no chain read:
 * - `malformed`: not the wire shape, or past the relay's size bounds;
 * - `not_replayable`: not signed in Kernel's replayable mode, or it deploys
 *   or names a paymaster;
 * - `not_account_operation`: its sender is another account;
 * - `fee_not_zero`: it charges the account a fee;
 * - `gas_above_cap`: a signed gas limit is above the relay's;
 * - `not_admitted`: its nonce is on no key the relayer sends for, a call is
 *   outside the account-change policy, or it is no kind the relayer sends:
 *   neither a target operation nor a one-prompt stop;
 * - `target_missing`: it names a target and the account has none stored;
 * - `target_mismatch`: it names another target than the stored one;
 * - `signature_invalid`: its signer did not sign it;
 * - `signer_unknown`: the account's rows hold no such passkey, or another
 *   key for it;
 * - `signer_removed`: its signer was removed from the account.
 */
export type SliceWalletRelayOperationRefusal =
  | "fee_not_zero"
  | "gas_above_cap"
  | "malformed"
  | "not_account_operation"
  | "not_admitted"
  | "not_replayable"
  | "signature_invalid"
  | "signer_removed"
  | "signer_unknown"
  | "target_mismatch"
  | "target_missing"

/**
 * Why a passkey is not installed, with no chain read: the account's rows
 * hold no such passkey, the account removed it, or it holds no approval
 * that verifies.
 */
export type SliceWalletRelayPasskeyRefusal =
  | "passkey_not_approved"
  | "passkey_removed"
  | "passkey_unknown"

/** A passkey's registry row, as far as the relayer reads it. */
export type SliceWalletRelayPasskey = {
  /** The approvals that install it as a device, one per signing root. */
  approvals: readonly SliceWalletDeviceApproval[]
  credential: SliceWalletRegisteredRootCredential
  /** Whether the account removed it. */
  removed: boolean
}

/**
 * How the account is created, from the registry's rows: KernelFactory's
 * call, and the root and recovery it stands with where it has no code.
 */
export type SliceWalletRelayCreation = {
  call: SliceWalletAccountCreation
  recovery: SliceWalletAccountTargetRecovery | null
  root: SliceWalletRegisteredRootCredential
}

/**
 * Where a chain's operation comes from: one of the request's, by its index
 * there; `stored`, the stored target's own proof; or `stop`, one of the
 * account's stored stops.
 */
export type SliceWalletRelayOperationSource = number | "stop" | "stored"

/** The operation a chain's plan considers, and where it comes from. */
export type SliceWalletRelayOperationCandidate = {
  operation: SliceWalletRelayOperation
  source: SliceWalletRelayOperationSource
}

/** One transaction of a chain's plan, in the order they are sent. */
export type SliceWalletRelayStep =
  | { kind: "deploy" }
  | {
      /** The approval the chain's root signed, unused there. */
      approval: SliceWalletDeviceApproval
      credential: SliceWalletRegisteredRootCredential
      kind: "install"
    }
  | {
      kind: "operation"
      operation: SliceWalletRelayOperation
      source: SliceWalletRelayOperationSource
    }

/**
 * Why nothing is sent on a chain, from one read of it:
 * - `no_code`: the account has no code there, and the request names a stop
 *   for the chain: a stop deploys nothing;
 * - `no_creation`: the account has no code there and no row derives it;
 * - `creation_root_replaced`: it has no code there, its main passkey is no
 *   longer the one it was created with, and nothing brings the chain to
 *   the target;
 * - `approval_not_valid_here`: a named passkey holds no approval the
 *   chain's root signed, unused there;
 * - `signer_without_authority`: the operation's signer has no say there;
 * - `nonce_mismatch`: the chain does not stand at the operation's nonce
 *   (for a stop: an earlier stop on the same key has not run there, or
 *   another took its sequence and the request is not ended);
 * - `floor_raised`: Kernel's floor is not 0, so no target applies there;
 * - `not_above_version`: the chain is marked above the target's version,
 *   or at it with another target: the row is stale there;
 * - `not_this_chains_change`: the operation is not the one change that
 *   brings this chain's state to the target. It lacks a call the chain
 *   needs; or the chain needs more than one operation; or its root differs
 *   and only the target's main passkey sets it; or the chain already
 *   carries the target's markers without being in line, and the operation
 *   would set them again;
 * - `stored_proof_not_relayable`: the chain's state is behind the target,
 *   and the stored proof is no operation the relayer sends.
 *
 * Whether a chain is in line with the target is read from its state
 * (`holdsSliceWalletAccountTarget`), never from its markers.
 */
export type SliceWalletRelayChainRefusal =
  | "approval_not_valid_here"
  | "creation_root_replaced"
  | "floor_raised"
  | "no_code"
  | "no_creation"
  | "nonce_mismatch"
  | "not_above_version"
  | "not_this_chains_change"
  | "signer_without_authority"
  | "stored_proof_not_relayable"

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
   * The gas it is simulated with: a deployment's or an installation's cap,
   * and for an operation the very limit it is sent with.
   */
  gas: bigint
  kind: SliceWalletRelayStep["kind"]
  /**
   * What it is about: the account for a deployment, the passkey's
   * credential id hash for an installation, the operation's hash on this
   * chain for an operation.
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
      /** The account's state after every transaction. */
      state: SliceWalletAccountState
    }
  | {
      /** The step that failed, or whose effect the state does not show. */
      failed: number
      ok: false
      reason: "call_failed" | "effect_missing"
    }
