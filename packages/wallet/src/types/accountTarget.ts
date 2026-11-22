import type {
  SliceWalletAccountTargetCall,
  SliceWalletAccountTargetRecovery,
  SliceWalletRegisteredRootCredential
} from "../protocol/index"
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
 * Whether a passkey applies a target's row to a chain, and why not:
 * - `proof_invalid`: the row's proof does not show its signer signed the
 *   target;
 * - `floor_raised`: Kernel's floor is not 0 there, so the chain's version
 *   cannot be trusted;
 * - `not_above_version`: nothing of the row is applied there. With
 *   `inLine`, the chain is marked with exactly this target and its state
 *   shows every field applied. Without it, the row is stale: the chain is
 *   marked above its version, or with another target at it;
 * - `signer_without_authority`: the passkey that signed the target is no
 *   owner of that chain's root under the install it signed under;
 * - `acting_without_authority`: the passkey about to act is no owner there.
 */
export type SliceWalletAccountTargetAction =
  | {
      apply: true
      /**
       * Whether the chain already carries this target's markers (someone
       * sent it another chain's batch): its missing steps are then sent with
       * no markers.
       */
      marked: boolean
    }
  | {
      apply: false
      reason:
        | "acting_without_authority"
        | "floor_raised"
        | "proof_invalid"
        | "signer_without_authority"
    }
  | { apply: false; inLine: boolean; reason: "not_above_version" }

/**
 * What the account is created with, which is how it stands on a chain where
 * it has no code until the operation that deploys it has run: the root's
 * owners under the creation salt, and the recovery method.
 */
export type SliceWalletAccountTargetCreation = {
  owners: readonly SliceWalletRegisteredRootCredential[]
  recovery: SliceWalletAccountTargetRecovery | null
}

/**
 * One account change, the move from one target to the next:
 * - `add`: a passkey becomes an owner of the root, at weight 1;
 * - `remove`: an owner is removed for good, never the last one;
 * - `recovery`: the recovery method set up, replaced or turned off (null).
 */
export type SliceWalletAccountTargetChange =
  | { kind: "add"; passkey: SliceWalletRegisteredRootCredential }
  | { kind: "remove"; passkey: SliceWalletRegisteredRootCredential }
  | { kind: "recovery"; recovery: SliceWalletAccountTargetRecovery | null }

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
}

/** A home chain as a target's writer just read it. */
export type SliceWalletAccountTargetChain = {
  chainId: number
  /** The chain's state, through a scope that covers the removed passkeys; null when it could not be read. */
  state: SliceWalletAccountState | null
}
