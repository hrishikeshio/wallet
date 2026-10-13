import type {
  SliceWalletAccountTargetCall,
  SliceWalletAccountTargetRecovery,
  SliceWalletRegisteredRootCredential
} from "../protocol/index"
import type { SliceWalletDeviceApproval } from "./device"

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
 * - `not_above_version`: the chain already holds this version or a later
 *   one. `inLine` tells the chain that holds exactly this target from one
 *   that holds another;
 * - `signer_without_authority`: the passkey that signed the target has no
 *   say on that chain;
 * - `acting_without_authority`: the passkey about to act has none.
 */
export type SliceWalletAccountTargetAction =
  | { apply: true }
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
 * it has no code until the operation that deploys it has run.
 */
export type SliceWalletAccountTargetCreation = {
  recovery: SliceWalletAccountTargetRecovery | null
  root: SliceWalletRegisteredRootCredential
}

/** The calls that bring one chain to a target, and how to send them. */
export type SliceWalletAccountTargetCalls = {
  /** The calls that take the chain to the target, without the markers. */
  calls: readonly SliceWalletAccountTargetCall[]
  /** The target's two marker calls, which end the last operation. */
  markers: readonly [SliceWalletAccountTargetCall, SliceWalletAccountTargetCall]
  /**
   * What to send, one batch per operation, in order. All but the last are
   * plain changes; the last ends with the passkey's own calls and the
   * markers.
   */
  operations: readonly (readonly SliceWalletAccountTargetCall[])[]
}

/** A home chain as a target's writer just read it. */
export type SliceWalletAccountTargetChain = {
  chainId: number
  /** Whether the account has code there. */
  deployed: boolean
  /**
   * The version the chain holds; null when it could not be read or, its
   * floor raised, cannot be trusted.
   */
  version: bigint | null
}
