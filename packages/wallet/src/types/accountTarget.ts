import type {
  SliceWalletAccountTargetCall,
  SliceWalletAccountTargetRecovery,
  SliceWalletRegisteredRootCredential
} from "../protocol/index"
import type { SliceWalletDeviceApproval } from "./device"
import type { SliceWalletAccountState } from "./rotation"

/**
 * The account's target as one chain records it: what the markers written by
 * the account's changes say there.
 */
export type SliceWalletAccountTargetMarkers = {
  /**
   * Kernel's floor under every install-nonce key (`validNonceFrom`). Slice
   * never raises it. While it is not 0, `nonce(key)` answers the floor for
   * a key below it, so `version` cannot be trusted.
   */
  floor: bigint
  /**
   * Whether the chain was brought to exactly the target asked about. Null
   * when the read asked about none.
   */
  holdsTarget: boolean | null
  /**
   * The version of the target the chain holds: 0 where none was ever
   * applied, and where the account has no code.
   */
  version: bigint
}

/**
 * A passkey of the account and the approvals it holds as a device: its own
 * registry row's, at most one per main passkey that signed one.
 */
export type SliceWalletAccountTargetPasskey = {
  approvals?: readonly SliceWalletDeviceApproval[]
  credential: SliceWalletRegisteredRootCredential
}

/**
 * How a passkey holds the account on one chain, read from that chain:
 * - `root`: it is the chain's root, which is the root the account is
 *   created with where it has no code;
 * - `device`: the chain holds it as a device;
 * - `approved`: it holds an approval the chain's root signed, unused there,
 *   so its next operation installs it;
 * - null: it has no say there.
 */
export type SliceWalletAccountTargetAuthority =
  | "approved"
  | "device"
  | "root"
  | null

/**
 * Whether a passkey applies a target's row to a chain, and why not:
 * - `proof_invalid`: the row's proof does not show its signer signed the
 *   target;
 * - `floor_raised`: Kernel's floor is not 0 there, so the chain's version
 *   cannot be trusted;
 * - `not_above_version`: nothing of the row is applied there. With
 *   `inLine`, the chain is marked with exactly this target and its state
 *   shows every field applied. Without it, the row is stale: the chain is
 *   marked above its version, or with another target at it;
 * - `signer_without_authority`: the passkey that signed the target has no
 *   say on that chain;
 * - `acting_without_authority`: the passkey about to act has none;
 * - `root_replaced`: the chain's root is neither the target's nor the one
 *   the account was created with (a recovery by guardians, or an earlier
 *   change of main passkey, put it there), and the passkey about to act is
 *   not the target's root: only that one replaces it.
 */
export type SliceWalletAccountTargetAction =
  | {
      apply: true
      /**
       * Whether the chain already carries this target's markers (someone
       * sent it another chain's batch, or a device left the root to the
       * target's root): its missing steps are then sent with no markers.
       */
      marked: boolean
    }
  | {
      apply: false
      reason:
        | "acting_without_authority"
        | "floor_raised"
        | "proof_invalid"
        | "root_replaced"
        | "signer_without_authority"
    }
  | { apply: false; inLine: boolean; reason: "not_above_version" }

/**
 * What the account is created with, which is how it stands on a chain where
 * it has no code until the operation that deploys it has run.
 */
export type SliceWalletAccountTargetCreation = {
  recovery: SliceWalletAccountTargetRecovery | null
  root: SliceWalletRegisteredRootCredential
}

/**
 * A recovery request a stop ended: the request's own nonce key (1 to
 * 65,535) under its recovery permission. A stop is no part of the target;
 * the caller verifies each stop it holds and names the requests it burns.
 */
export type SliceWalletAccountTargetStop = {
  permissionId: `0x${string}`
  requestKey: number
}

/**
 * Where a chain's root stands against a target's, for the passkey about to
 * act there (`getSliceWalletAccountTargetRootStanding`): `same`, `set` (the
 * target's own root sets it), `left` (the creation's root, left to the
 * target's root by any other passkey) or `replaced` (neither the target's
 * nor the creation's: nothing is applied by anyone else).
 */
export type SliceWalletAccountTargetRootStanding =
  | "left"
  | "replaced"
  | "same"
  | "set"

/** The calls that bring one chain to a target, and how to send them. */
export type SliceWalletAccountTargetCalls = {
  /** The calls that take the chain to the target, without the markers. */
  calls: readonly SliceWalletAccountTargetCall[]
  /**
   * Whether `operations` is the one batch that ends with the passkey's own
   * calls and the markers. False when that is more than one batch holds:
   * `operations` is then the calls alone, and the markers are built from a
   * read made after they landed.
   */
  final: boolean
  /**
   * Whether the chain already carries this target's markers: no batch ends
   * with them, since setting them again would revert it.
   */
  marked: boolean
  /** The target's two marker calls, which end the batch that carries them. */
  markers: readonly [SliceWalletAccountTargetCall, SliceWalletAccountTargetCall]
  /**
   * What to send now, one batch per operation, in order. With `final`, one
   * batch: the calls, the passkey's own, the markers. Without it, plain
   * changes only: none names the target, so one that reverts leaves the
   * chain behind and never marked. Read the chain again once they landed
   * and build again.
   */
  operations: readonly (readonly SliceWalletAccountTargetCall[])[]
  /**
   * Whether the chain's root differs from the target's and was left as it
   * is: only the target's own root sets it. The chain stays behind on the
   * main passkey until that passkey acts there.
   */
  rootLeft: boolean
}

/** A home chain as a target's writer just read it. */
export type SliceWalletAccountTargetChain = {
  chainId: number
  /** The chain's state, through a scope that covers the removed passkeys; null when it could not be read. */
  state: SliceWalletAccountState | null
}
