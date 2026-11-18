import type { Address, Hex } from "viem"
import type {
  SliceWalletRecoveryGuardianSignature,
  SliceWalletRecoveryGuardians
} from "../protocol/index"
import type { SliceRecoveryProposalStatus } from "./recovery"
import type { SliceWalletReplayableOperationGroup } from "./rotation"

/**
 * The passkey a recovery makes the account's root, and the salt of that
 * root's configuration: chosen once for the recovery, so every chain installs
 * the same data and shares one configuration hash.
 */
export type SliceWalletRecoveryReplacement = {
  credentialIdHash: Hex
  publicKey: Hex
  salt: Hex
}

/**
 * A guardian recovery waiting for approvals: everything an approving
 * guardian needs to rebuild exactly what it signs. It travels in a link's
 * fragment; nothing in it is trusted, since both operations are rebuilt from
 * it and every signature is checked against the chain's guardians.
 */
export type SliceWalletRecoveryRequest = {
  account: Address
  accountIndex: number
  /**
   * The chains this request's signatures are for, the authorization chain
   * first: every chain the recovery runs on, unless some hold the guardians
   * under another permission id and take a request of their own.
   */
  chainIds: readonly number[]
  /** Every chain the recovery runs on, when `chainIds` is only some of them. */
  scopeChainIds?: readonly number[]
  /**
   * The guardians' configuration hash every approval binds: the keccak of
   * their install data (`getSliceWalletRecoveryConfigurationHash`).
   */
  configuration: Hex
  factoryVersion: string
  /** The guardian that signs last: the one who asked. */
  finalizer: Address
  /**
   * The proposal operation's nonce: sequence 0 of the request's own key
   * (`getSliceWalletRecoveryNonceKey`). The execution's is the next.
   */
  nonce: bigint
  permissionId: Hex
  /** The passkey the recovery installs as the account's root. */
  replacement: SliceWalletRecoveryReplacement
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

/**
 * One guardian's approval of both operations, checked against the request,
 * each in WeightedSigner's packed form.
 */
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
 * - `requested`: waiting for approvals; nothing ran on the request's key.
 * - `proposed`: the proposal is recorded and its delay running.
 * - `executed`: the recovery finished.
 * - `cancelled`: the request's key moved without its proposal (one of the
 *   account's passkeys stopped it and burned the key), or its proposal was
 *   cancelled.
 */
export type SliceWalletRecoveryRequestStatus =
  | "cancelled"
  | "executed"
  | "proposed"
  | "requested"

export type SliceWalletRecoveryRequestChainState = {
  chainId: number
  /**
   * The recovery's waiting period there, from its TimelockPolicy; null when
   * the permission has none installed there.
   */
  delaySec: number | null
  /** Whether the chain holds the guardians at the request's configuration hash. */
  configurationMatches: boolean
  /**
   * Whether the request's key is unused there, at the request's nonce: the
   * creation runs next, as approved.
   */
  nonceMatches: boolean
  /** The chain's guardian set; null when the account has none there. */
  recoveryGuardians: SliceWalletRecoveryGuardians | null
  /** The recorded proposal's own status. */
  proposal: SliceRecoveryProposalStatus
  status: SliceWalletRecoveryRequestStatus
}

/**
 * Where a request stands across every chain it runs on: `open` to approve,
 * or why there is nothing to approve:
 * - `scope`: the request names a chain the checking page doesn't serve, so
 *   it can't be read there. A request may cover fewer chains than the page
 *   serves: a recovery runs where the guardians are the account's recovery.
 * - `cancelled`, `executed`, `proposed`: as on any one chain.
 * - `stale`: the guardians or the waiting period changed since the request.
 * - `foreign`: the request names a non-guardian as asking.
 * - `unverifiable`: some chain shows no guardians or waiting period, or
 *   isn't at the request's nonce, so it can't be checked there.
 */
export type SliceWalletRecoveryRequestCheck =
  | {
      kind: "open"
      chains: readonly (SliceWalletRecoveryRequestChainState & {
        chainName: string
      })[]
      /** The waiting period, the same on every chain. */
      delaySec: number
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
        | "scope"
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
 * A recovery's finish, signed when it started: the execution that rotates
 * the account's root to `replacement` once the wait is over, one replayable
 * operation for every chain of its request. It carries only what the
 * operation is rebuilt from, and its signature: never its calls, target or
 * gas, so whoever sends it pays for exactly the recovery's fixed, zero-fee
 * operation. A recovery of several requests has one finish for each
 * (`encodeSliceWalletRecoveryFinishes`).
 */
export type SliceWalletRecoveryFinish = {
  account: Address
  chainIds: readonly number[]
  factoryVersion: string
  /** The execution's nonce, the proposal's: sequence 1 of the request's key. */
  nonce: bigint
  permissionId: Hex
  replacement: SliceWalletRecoveryReplacement
  /** The operation's full signature, as Kernel reads it. */
  signature: Hex
}
