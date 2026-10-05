import type {
  SliceWalletRecoveryFlowStage,
  SliceWalletRecoveryProposalState,
  SliceWalletRecoveryRuntimeStatus,
  SliceWalletRecoveryTiming,
  SliceWalletRecoveryWaitProgress
} from "../types/recoveryRuntime"

/** EntryPoint treats validAfter as exclusive and validUntil as inclusive. */
export const canExecuteSliceWalletRecoveryProposal = (
  proposal: SliceWalletRecoveryProposalState | null,
  blockTimestamp: bigint
) =>
  proposal?.status === "executed" ||
  (proposal?.status === "pending" &&
    blockTimestamp > proposal.validAfter &&
    (proposal.validUntil === 0n || blockTimestamp <= proposal.validUntil))

/** A pending proposal that has not expired: its waiting period is running. */
export const isSliceWalletRecoveryProposalOpen = ({
  blockTimestamp,
  proposal
}: Pick<SliceWalletRecoveryTiming, "blockTimestamp" | "proposal">) =>
  proposal?.status === "pending" &&
  (proposal.validUntil === 0n || blockTimestamp <= proposal.validUntil)

/** The step a status calls for; the chain decides, never a local clock. */
export const getSliceWalletRecoveryStage = (
  status: SliceWalletRecoveryRuntimeStatus
): Exclude<SliceWalletRecoveryFlowStage, "unlock"> => {
  if (status.completed) return "done"
  if (status.recoveredRoot !== null || status.proposal?.status === "executed")
    return "finish"
  if (status.pending !== null && isSliceWalletRecoveryProposalOpen(status))
    return "wait"
  return "start"
}

/**
 * The waiting period from the chain's own clock: `elapsedSec` advances it
 * locally between reads, so a countdown can tick without a request.
 */
export const getSliceWalletRecoveryWaitProgress = (
  timing: SliceWalletRecoveryTiming,
  elapsedSec = 0
): SliceWalletRecoveryWaitProgress => {
  const validAfter = timing.proposal?.validAfter ?? 0n
  const startedAt = validAfter - BigInt(timing.config.delaySec)
  const readyAt = validAfter + 1n
  const now =
    timing.blockTimestamp + BigInt(Math.max(0, Math.floor(elapsedSec)))
  const remainingSec = readyAt > now ? readyAt - now : 0n
  const duration = readyAt - startedAt
  const elapsed = now - startedAt
  const percent =
    duration <= 0n
      ? 0
      : Math.max(0, Math.min(100, Number((elapsed * 10000n) / duration) / 100))
  return { percent, readyAt, remainingSec, startedAt }
}

export const formatSliceWalletRecoveryDuration = (seconds: bigint) => {
  const days = seconds / 86400n
  const hours = (seconds % 86400n) / 3600n
  const minutes = (seconds % 3600n) / 60n
  const part = (value: bigint, unit: string) =>
    `${value} ${unit}${value === 1n ? "" : "s"}`
  if (days > 0n)
    return `${part(days, "day")}${hours > 0n ? `, ${part(hours, "hour")}` : ""}`
  if (hours > 0n)
    return `${part(hours, "hour")}${minutes > 0n ? `, ${part(minutes, "minute")}` : ""}`
  if (minutes > 0n) return part(minutes, "minute")
  return part(seconds > 0n ? seconds : 0n, "second")
}

/** Background checks: rare during the wait, every 15 seconds close to its end. */
export const getSliceWalletRecoveryPollDelayMs = (
  timing: SliceWalletRecoveryTiming
) => {
  if (
    canExecuteSliceWalletRecoveryProposal(
      timing.proposal,
      timing.blockTimestamp
    )
  )
    return 300_000
  const { remainingSec } = getSliceWalletRecoveryWaitProgress(timing)
  return remainingSec > 120n
    ? Math.min(300_000, Number(remainingSec - 120n) * 1000)
    : 15_000
}

/**
 * What a step's transactions need from the recovery key's address: each one
 * is checked against the same funding estimate, so a step that sends two
 * needs twice the balance before it starts.
 */
export const getSliceWalletRecoveryStepFunding = ({
  operations,
  status
}: {
  operations: number
  status: Pick<SliceWalletRecoveryRuntimeStatus, "balance" | "funding">
}) => {
  const required = status.funding.requiredEoaBalance * BigInt(operations)
  return {
    operations,
    required,
    shortfall: required > status.balance ? required - status.balance : 0n
  }
}

/**
 * The transactions finishing still sends from the recovery key's address:
 * the rotation unless it already landed, the sign-out when requested,
 * possible on this chain and not yet confirmed, and any the host's own
 * completion adds.
 */
export const countSliceWalletRecoveryFinishOperations = ({
  completionOperations = 0,
  signOutEveryApp,
  status
}: {
  completionOperations?: number
  signOutEveryApp: boolean
  status: SliceWalletRecoveryRuntimeStatus
}) =>
  (status.recoveredRoot === null && status.proposal?.status !== "executed"
    ? 1
    : 0) +
  (signOutEveryApp &&
  status.canSignOutApps &&
  !status.authorizationInvalidationConfirmed
    ? 1
    : 0) +
  completionOperations
