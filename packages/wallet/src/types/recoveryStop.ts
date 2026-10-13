import type { Hex } from "viem"
import type { SliceWalletAccountTargetSigner } from "../protocol/index"
import type { SliceWalletReplayableUserOperation } from "./rotation"

/**
 * A recovery request a stop ends: its recovery permission and the request's
 * own nonce key under it, 1 to 65,535. It is the one form of a stopped
 * request everywhere: a stop names it, an entry's call data is read as it
 * (`getSliceWalletRecoveryStopRequests`), and bringing a chain to the
 * account's target takes the requests to burn as it. No JSON carries one:
 * the requests an entry stops are read from its call data.
 */
export type SliceWalletRecoveryStopRequest = {
  permissionId: Hex
  requestKey: bigint
}

/**
 * A one-prompt stop of a recovery request: one operation a passkey of the
 * account signs once for every chain, whose only calls are the two burns of
 * that request's key, on the signer's replayable key under the request's
 * own nonce key.
 */
export type SliceWalletRecoveryStop = {
  /** The request it ends, read from its call data. */
  request: SliceWalletRecoveryStopRequest
  /**
   * Its sequence on the stop's own key: 0, unless this passkey already
   * stopped a request on the same nonce key.
   */
  sequence: bigint
  signer: SliceWalletAccountTargetSigner
  userOperation: SliceWalletReplayableUserOperation
}

/**
 * The evidence of a fee-paying stop: one signed operation of a stop made
 * as an account change, in Kernel's replayable mode on its signer's own
 * change key (nonce key 0), whose calls are only the account's own proposal
 * cancels and recovery-request burns, with at least one request's key
 * burned twice. Its bytes run only on the chains it was signed for, at that
 * nonce: it is kept as proof that a passkey of the account ended those
 * requests, and is never sent again.
 */
export type SliceWalletRecoveryStopEvidence = {
  /** The requests it ends: each recovery request's key it burns twice. */
  requests: readonly SliceWalletRecoveryStopRequest[]
  signer: SliceWalletAccountTargetSigner
  userOperation: SliceWalletReplayableUserOperation
}

/**
 * One entry of an account's stored stops, kept beside its target: exactly
 * one of two forms, told apart by the nonce key it runs on.
 * - `stop`: a one-prompt stop, which anyone can send on any chain;
 * - `evidence`: the evidence of a fee-paying stop.
 */
export type SliceWalletRecoveryStopEntry =
  | ({ form: "evidence" } & SliceWalletRecoveryStopEvidence)
  | ({ form: "stop" } & SliceWalletRecoveryStop)

/**
 * What a stop comes to on one chain, read from that chain:
 * - `no_code`: the account has no code there. The stop deploys nothing; its
 *   bytes run once the account exists;
 * - `ended`: for a stop at sequence 0, the request's key already stands at
 *   2 or more: neither of the request's operations can run there;
 * - `spent`: the stop's own key is past its sequence, so these bytes
 *   cannot run there. At sequence 0 they never did (the request is not
 *   ended); at a later sequence they ran there, or cannot;
 * - `earlier_stop_missing`: the stop's own key is short of its sequence: an
 *   earlier stop by the same passkey on the same nonce key has not run
 *   there, and these bytes run once it has;
 * - `signer_without_authority`: the chain does not hold the signer the way
 *   it signed, and no approval of it counts there;
 * - `install_then_send`: the signer is a device the chain's main passkey
 *   approved and the chain does not hold yet: its approval is handed in
 *   first;
 * - `send`: the bytes run there as they are.
 */
export type SliceWalletRecoveryStopAction =
  | "earlier_stop_missing"
  | "ended"
  | "install_then_send"
  | "no_code"
  | "send"
  | "signer_without_authority"
  | "spent"
