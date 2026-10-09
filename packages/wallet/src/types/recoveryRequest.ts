import type { Address, Hex } from "viem"
import type {
  SliceWalletRecoveryGuardianSignature,
  SliceWalletRecoveryGuardians
} from "../protocol/index"
import type { SliceRecoveryProposalStatus } from "./recovery"
import type {
  SliceWalletReplayableOperationGroup,
  SliceWalletReplayableUserOperation
} from "./rotation"

/**
 * A guardian recovery waiting for approvals: everything an approving
 * guardian needs to rebuild exactly what it signs. It travels in a link's
 * fragment; nothing in it is trusted, since both operations are rebuilt from
 * it and every signature is checked against the chain's guardians.
 */
export type SliceWalletRecoveryRequest = {
  account: Address
  accountIndex: number
  /** Every chain the recovery runs on, the authorization chain first. */
  chainIds: readonly number[]
  /** The guardian set's epoch every signature binds. */
  configurationEpoch: bigint
  factoryVersion: string
  /** The guardian that signs last: the one who asked. */
  finalizer: Address
  /** The proposal operation's replayable nonce; the execution's is the next. */
  nonce: bigint
  permissionId: Hex
  /** The passkey the recovery installs as the account's root. */
  replacement: { credentialIdHash: Hex; publicKey: Hex }
}

/** The two operations a request stands for, rebuilt from it. */
export type SliceWalletRecoveryRequestOperations = {
  /** The operation that records the proposal (`createProposal`). */
  creation: SliceWalletReplayableOperationGroup
  /** The operation that runs the proposal once its delay passed. */
  execution: SliceWalletReplayableOperationGroup
  /** What the creation records: the execution's callData at its nonce. */
  proposal: { callData: Hex; nonce: bigint }
  /** The signer module every guardian signature names. */
  signerModule: Address
}

/** One guardian's approval of both operations, checked against the request. */
export type SliceWalletRecoveryApproval = {
  creation: Hex
  execution: Hex
  guardian: Address
  weight: number
}

/** How far a request's approvals and its finalizer go toward the threshold. */
export type SliceWalletRecoveryApprovalTally = {
  /** Distinct approving guardians, in ascending address order. */
  approvers: readonly Address[]
  /** Whether approvals and the finalizer together reach the threshold. */
  complete: boolean
  /** The weight still missing; 0 when complete. */
  missing: number
  threshold: number
  /** The approvers' weight plus the finalizer's, each counted once. */
  weight: number
}

/** The finalizer's signatures, one per operation that needs one. */
export type SliceWalletRecoveryFinalizations = {
  creation?: SliceWalletRecoveryGuardianSignature
  execution?: SliceWalletRecoveryGuardianSignature
}

/**
 * Where a request stands on one chain, as an approving guardian checks it:
 * - `requested`: waiting for approvals; the account's recovery sequence
 *   hasn't reached the proposal yet.
 * - `proposed`: the proposal is recorded and its delay running.
 * - `executed`: the recovery finished.
 * - `cancelled`: the account's sequence moved past the request without it
 *   (one of its passkeys cancelled it and burned the nonce), or its
 *   proposal was cancelled.
 */
export type SliceWalletRecoveryRequestStatus =
  | "cancelled"
  | "executed"
  | "proposed"
  | "requested"

export type SliceWalletRecoveryRequestChainState = {
  chainId: number
  /** Whether the chain's guardian set is at the request's epoch. */
  epochMatches: boolean
  /** The chain's guardian set; null when the account has none there. */
  recoveryGuardians: SliceWalletRecoveryGuardians | null
  /** The recorded proposal's own status, when the sequence reached it. */
  proposal: SliceRecoveryProposalStatus
  status: SliceWalletRecoveryRequestStatus
}

/**
 * Where a request stands across every chain it runs on: `open` to approve,
 * or why there is nothing to approve:
 * - `cancelled`, `executed`, `proposed`: as on any one chain.
 * - `stale`: the guardians changed since the request.
 * - `foreign`: the request names a non-guardian as asking.
 * - `unverifiable`: some chain shows no guardians, so neither who may
 *   approve nor who asked can be checked.
 */
export type SliceWalletRecoveryRequestCheck =
  | {
      kind: "open"
      chains: readonly (SliceWalletRecoveryRequestChainState & {
        chainName: string
      })[]
      /** The account's guardians, the same on every chain. */
      recoveryGuardians: SliceWalletRecoveryGuardians
      request: SliceWalletRecoveryRequest
    }
  | {
      kind:
        | "cancelled"
        | "executed"
        | "foreign"
        | "proposed"
        | "stale"
        | "unverifiable"
    }

/** Where collected approval codes are kept: a page's `localStorage`. */
export type SliceWalletRecoveryCollectionStorage = Pick<
  Storage,
  "getItem" | "removeItem" | "setItem"
>

/** The approvals collected for one request, and how to add or drop one. */
export type SliceWalletRecoveryCollection = {
  /** Checks and keeps a pasted code, one per guardian; rejects with why not. */
  add: (code: string) => Promise<SliceWalletRecoveryApproval>
  approvals: () => readonly SliceWalletRecoveryApproval[]
  /** Forgets the request's codes. */
  clear: () => void
  remove: (guardian: Address) => void
  tally: () => SliceWalletRecoveryApprovalTally
}

/** What the collection step shows while the runtime waits for approvals. */
export type SliceWalletRecoveryCollecting = {
  collection: SliceWalletRecoveryCollection
  /** The link the other guardians open. */
  link: string
  recoveryGuardians: SliceWalletRecoveryGuardians
  request: SliceWalletRecoveryRequest
  /** The code both people compare out loud. */
  requestCode: string
}

/**
 * A recovery's finish, signed when it started: one replayable operation that
 * rotates the account's root on every chain once the wait is over.
 */
export type SliceWalletRecoveryFinish = {
  chainIds: readonly number[]
  permissionId: Hex
  userOperation: SliceWalletReplayableUserOperation
}
