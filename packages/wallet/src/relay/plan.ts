import { type Address, isAddressEqual } from "viem"
import {
  getSliceWalletAccountTargetMarkers,
  hasSliceWalletAccountTargetAuthority
} from "../accountTarget"
import { parseSliceWalletAccountTarget } from "../protocol/accountTarget"
import { readSliceWalletAccountTargetMarkers } from "../protocol/accountTargetMarkers"
import type { SliceWalletAccountTargetRow } from "../protocol/index"
import { splitKernelNonce } from "../protocol/kernel"
import {
  sliceWalletChainRotationNonceKey,
  sliceWalletReplayableRotationNonceKey
} from "../protocol/rotationNonce"
import type { SliceWalletRecoveryStop } from "../types/recoveryStop"
import type {
  SliceWalletRelayChainRefusal,
  SliceWalletRelayCreation,
  SliceWalletRelayOperation,
  SliceWalletRelayOperationCandidate,
  SliceWalletRelayPlan,
  SliceWalletRelayStep
} from "../types/relay"
import type { SliceWalletAccountState } from "../types/rotation"
import { sliceWalletRelayLimits } from "./limits"
import { planSliceWalletRelayStop, storedStopOperation } from "./planStop"
import { holdsSliceWalletRelayTarget, targetReadingOf } from "./scope"

type Refused = { reason: SliceWalletRelayChainRefusal; status: "refused" }

const refused = (reason: SliceWalletRelayChainRefusal): Refused => ({
  reason,
  status: "refused"
})

type CopyOperation = Extract<SliceWalletRelayOperation, { kind: "copy" }>

const sequenceOf = (state: SliceWalletAccountState, key: bigint) => {
  const stands = state.nonces.get(key)
  if (stands === undefined)
    throw new Error("The chain was read without a rotation key.")
  return stands
}

/**
 * What the relayer does on the chain `state` was read from, for one
 * account: its deployment where the account has no code, the catch-up
 * copies it lacks, in order, and its own operation, in that order;
 * `current` when the chain needs none of it; or why nothing is sent there.
 * Everything is decided from that one read, the registry's rows and the
 * request. Nothing here sends: the plan is simulated first.
 *
 * The catch-up before a chain's own operation, the copies it lacks and the
 * deployment before them where it has no code, goes on every chain: that
 * operation repays it (`repaysGas`), or another chain's does; whether it
 * covers it is the caller's to check. Only on a chain Slice sponsors
 * (`sponsored`) does it send copies alone, a stop, or a deployment before
 * a change that runs as the chain stands.
 *
 * - **A stop** the request names for the chain
 *   (`planSliceWalletRelayStop`): never where the account has no code, and
 *   nothing else is sent with it.
 * - **Stored stops** (`stops`): where the request names no operation for
 *   the chain, the first of them that has something to do there is its
 *   plan (`source: "stop"`), before any copy.
 * - **A change** (the request's `operation`, a chain's own): its nonce is
 *   on the chain-bound rotation key, which each copy moves on once. Where
 *   it stands at the operation's sequence, the operation runs as the chain
 *   stands, its signer an owner there under the install hash it signed
 *   under (`signer_without_authority`). Where it stands below, the copies
 *   that fill the gap run first: the chain must be on the copy track (its
 *   replayable rotation key at the version it is marked with), the gap no
 *   more than `sliceWalletRelayLimits.copies` and the stored copies must
 *   hold them, in order (`nonce_mismatch`). Above it, `nonce_mismatch`.
 *   Its markers, where
 *   it has them, must be above the version those copies leave
 *   (`not_above_version`). A change that deploys the account runs only
 *   where it has no code (`nonce_mismatch`).
 * - **Copies alone**, where Slice sponsors the chain: the stored copies a
 *   chain on the copy track lacks, in order from its version, at most
 *   `sliceWalletRelayLimits.copies`; a request that names a copy, only
 *   there (`not_sponsored`).
 * - **The deployment**: only where there is no code and no operation
 *   deploys it, from `creation` (`no_creation` without one), before copies,
 *   or before a change with none where Slice sponsors the chain (`no_code`
 *   otherwise), and only with copies or a change that bring the chain to
 *   the stored target: a fresh account never stands with an owner a later
 *   change removed (`behind`).
 *
 * With nothing to send, a chain in line with the stored target, or with
 * none stored, is `current`; any other `behind`. Kernel's floor must be 0
 * for any copy or marked change (`floor_raised`).
 *
 * `state` must cover the request and `stops` (`getSliceWalletRelayScope`).
 * `copies` are the account's stored copies the caller read and verified
 * (`getSliceWalletRelayStoredCopies`), and `stops` its stored stops
 * (`getSliceWalletRelayStoredStops`); one of another account is passed
 * over.
 */
export const planSliceWalletRelay = ({
  account,
  copies: storedCopies = [],
  creation,
  operation = null,
  row,
  sponsored,
  state,
  stops: storedStops = []
}: {
  account: Address
  /** The account's stored copies, each read and verified by the caller. */
  copies?: readonly CopyOperation[]
  /** How the account is created; null when no registry row derives it. */
  creation: SliceWalletRelayCreation | null
  /** The operation the request names for this chain. */
  operation?: SliceWalletRelayOperationCandidate | null
  /** The account's stored target and its proof, or null for none. */
  row: SliceWalletAccountTargetRow | null
  /**
   * Whether Slice sponsors this chain: copies alone, a stop, and a
   * deployment before a change that needs no copy.
   */
  sponsored: boolean
  state: SliceWalletAccountState
  /** The account's stored stops, each read and verified by the caller. */
  stops?: readonly SliceWalletRecoveryStop[]
}): SliceWalletRelayPlan => {
  if (storedStops.length > sliceWalletRelayLimits.storedStops)
    throw new Error("A plan considers no more stops than an account keeps.")
  const named = operation?.operation ?? null
  if (!sponsored && named !== null && named.kind !== "change")
    return refused("not_sponsored")
  if (named?.kind === "stop") {
    if (!state.deployed) return refused("no_code")
    return planSliceWalletRelayStop({
      source: operation?.source ?? 0,
      state,
      stop: named
    })
  }
  if (named === null && sponsored)
    for (const stop of storedStops) {
      // An entry of another account is none of this one's.
      if (!isAddressEqual(stop.userOperation.sender, account)) continue
      const planned = planSliceWalletRelayStop({
        source: "stop",
        state,
        stop: storedStopOperation(state.chainId, stop)
      })
      if (planned.status === "planned") return planned
    }

  // The copies at hand, the request's own among them, by version.
  const copies = [
    ...new Map(
      [...(named?.kind === "copy" ? [named] : []), ...storedCopies]
        .filter(({ userOperation }) =>
          isAddressEqual(userOperation.sender, account)
        )
        .sort((left, right) => left.version - right.version)
        .map((copy) => [copy.version, copy])
    ).values()
  ]
  const change = named?.kind === "change" ? named : null
  const target = row === null ? null : parseSliceWalletAccountTarget(row.target)
  const markers = getSliceWalletAccountTargetMarkers({
    state,
    targetHash: null
  })
  const copied = sequenceOf(state, sliceWalletReplayableRotationNonceKey)
  const chainKey = sequenceOf(state, sliceWalletChainRotationNonceKey)
  // Copies line up only where every change the chain took was a copy.
  const lacking =
    copied === markers.version
      ? copies.filter(({ version }) => BigInt(version) > markers.version)
      : []
  const inOrder = (count: number) =>
    lacking
      .slice(0, count)
      .every(
        ({ version }, index) =>
          BigInt(version) === markers.version + BigInt(index) + 1n
      )
  const copyStep = (copy: CopyOperation): SliceWalletRelayStep => ({
    kind: "operation",
    operation: copy,
    source: "copy"
  })
  const deploys = change?.userOperation.factory != null
  if (!state.deployed && creation === null) return refused("no_creation")
  const deployment: SliceWalletRelayStep[] =
    state.deployed || deploys ? [] : [{ kind: "deploy" }]

  if (change !== null) {
    if (deploys && state.deployed) return refused("nonce_mismatch")
    const { sequence } = splitKernelNonce(change.userOperation.nonce)
    const gap = sequence - chainKey
    if (
      gap < 0n ||
      gap > BigInt(sliceWalletRelayLimits.copies) ||
      gap > BigInt(lacking.length) ||
      !inOrder(Number(gap))
    )
      return refused("nonce_mismatch")
    // A deployment with no copy after it is no catch-up.
    if (deployment.length > 0 && gap === 0n && !sponsored)
      return refused("no_code")
    const own = readSliceWalletAccountTargetMarkers({
      account,
      callData: change.userOperation.callData
    })
    if ((gap > 0n || own !== null) && markers.floor !== 0n)
      return refused("floor_raised")
    if (own !== null && BigInt(own.version) <= markers.version + gap)
      return refused("not_above_version")
    // As the chain stands, the signer must be an owner there; after copies,
    // the simulation says whether it is.
    if (
      gap === 0n &&
      !hasSliceWalletAccountTargetAuthority({
        creation: targetReadingOf(creation).creation,
        credential: change.signer,
        installHash: change.signer.installHash,
        state
      })
    )
      return refused("signer_without_authority")
    // A fresh account is deployed only together with what brings it to the
    // stored target.
    if (
      deployment.length > 0 &&
      target !== null &&
      (own === null || own.version !== target.version)
    )
      return refused("behind")
    return {
      status: "planned",
      steps: [
        ...deployment,
        ...lacking.slice(0, Number(gap)).map(copyStep),
        {
          kind: "operation",
          operation: change,
          source: operation?.source ?? 0
        }
      ]
    }
  }

  // Copies alone, where Slice pays for them.
  const run = lacking
    .slice(0, sliceWalletRelayLimits.copies)
    .filter((_, index) => inOrder(index + 1))
  const reaches = target !== null && run.at(-1)?.version === target.version
  if (run.length > 0 && sponsored && (state.deployed || reaches)) {
    if (markers.floor !== 0n) return refused("floor_raised")
    return {
      status: "planned",
      steps: [...deployment, ...run.map(copyStep)]
    }
  }
  if (holds(row, creation, state)) return { status: "current" }
  return refused(run.length > 0 && !sponsored ? "not_sponsored" : "behind")
}

/** Whether the chain is in line with the stored target, or none is stored. */
const holds = (
  row: SliceWalletAccountTargetRow | null,
  creation: SliceWalletRelayCreation | null,
  state: SliceWalletAccountState
) =>
  row === null ||
  holdsSliceWalletRelayTarget({ creation, state, target: row.target })

/**
 * Every step a request could come to on one chain, whatever the chain's
 * state: its deployment and each of `copies`; the operation; and, where
 * the request names no operation for the chain and Slice sponsors it
 * (`sponsored`), each stored stop. Their transactions' fingerprints are how
 * a request finds what an earlier one already sent for it. At most one
 * deployment, the copies given, one operation and the stored stops.
 */
export const listSliceWalletRelaySteps = ({
  account,
  chainId,
  copies = [],
  creation,
  operation = null,
  sponsored,
  stops = []
}: {
  account: Address
  chainId: number
  copies?: readonly CopyOperation[]
  creation: SliceWalletRelayCreation | null
  operation?: SliceWalletRelayOperationCandidate | null
  sponsored: boolean
  stops?: readonly SliceWalletRecoveryStop[]
}): SliceWalletRelayStep[] => {
  const stored =
    !sponsored || operation !== null
      ? []
      : stops.filter(({ userOperation }) =>
          isAddressEqual(userOperation.sender, account)
        )
  return [
    ...(creation === null ? [] : [{ kind: "deploy" as const }]),
    ...copies
      .filter(({ userOperation }) =>
        isAddressEqual(userOperation.sender, account)
      )
      .map((copy) => ({
        kind: "operation" as const,
        operation: copy,
        source: "copy" as const
      })),
    ...(operation === null
      ? []
      : [{ kind: "operation" as const, ...operation }]),
    ...stored.map((stop) => ({
      kind: "operation" as const,
      operation: storedStopOperation(chainId, stop),
      source: "stop" as const
    }))
  ]
}

/** The operation a relay sends on `chainId`, among the request's. */
export const getSliceWalletRelayOperationFor = ({
  chainId,
  operations
}: {
  chainId: number
  operations: readonly SliceWalletRelayOperation[]
}): SliceWalletRelayOperationCandidate | null => {
  const source = operations.findIndex(({ chainIds }) =>
    chainIds.includes(chainId)
  )
  const operation = operations[source]
  return operation === undefined ? null : { operation, source }
}
