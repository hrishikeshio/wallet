import type {
  SliceWalletRecoveryChainStatus,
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

/**
 * One waiting period for a recovery on several chains, on the latest chain's
 * clock: each pending proposal's remaining time is measured on its own chain,
 * so the combined proposal is executable once every chain's is, and expires
 * once any chain's does. A chain without a live proposal makes it `none`, one
 * cancelled anywhere makes it `cancelled`; executed chains wait for nothing.
 */
export const combineSliceWalletRecoveryTiming = (
  chains: readonly (Pick<
    SliceWalletRecoveryChainStatus,
    "blockTimestamp" | "proposal"
  > & { config: SliceWalletRecoveryTiming["config"] })[]
): SliceWalletRecoveryTiming => {
  const blockTimestamp = chains.reduce(
    (latest, chain) =>
      chain.blockTimestamp > latest ? chain.blockTimestamp : latest,
    0n
  )
  const config = {
    delaySec: Math.max(0, ...chains.map((chain) => chain.config.delaySec))
  }
  const proposals = chains.map((chain) => chain.proposal)
  if (proposals.every((proposal) => proposal === null))
    return { blockTimestamp, config, proposal: null }
  const ended = (status: SliceWalletRecoveryProposalState["status"]) => ({
    blockTimestamp,
    config,
    proposal: { status, validAfter: 0n, validUntil: 0n }
  })
  if (proposals.some((proposal) => proposal?.status === "cancelled"))
    return ended("cancelled")
  if (
    proposals.some(
      (proposal) => proposal === null || proposal.status === "none"
    )
  )
    return ended("none")
  const pending = chains.filter((chain) => chain.proposal?.status === "pending")
  if (pending.length === 0) return ended("executed")
  const offsets = pending.map(({ blockTimestamp: at, proposal }) => ({
    after: (proposal?.validAfter ?? 0n) - at,
    until:
      proposal === null || proposal.validUntil === 0n
        ? null
        : proposal.validUntil - at
  }))
  const after = offsets.reduce(
    (latest, { after: offset }) => (offset > latest ? offset : latest),
    offsets[0]?.after ?? 0n
  )
  const untils = offsets.flatMap(({ until }) => (until === null ? [] : [until]))
  const until = untils.reduce(
    (earliest, offset) => (offset < earliest ? offset : earliest),
    untils[0] ?? 0n
  )
  return {
    blockTimestamp,
    config,
    proposal: {
      status: "pending",
      validAfter: blockTimestamp + after,
      validUntil: untils.length === 0 ? 0n : blockTimestamp + until
    }
  }
}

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
 * What a step's transactions need from the payer's address on one chain:
 * each one is checked against the same funding estimate, so a step that
 * sends two there needs twice the balance before it starts.
 */
export const getSliceWalletRecoveryStepFunding = ({
  chain,
  operations
}: {
  chain: Pick<SliceWalletRecoveryChainStatus, "balance" | "funding">
  operations: number
}) => {
  const required = chain.funding.requiredEoaBalance * BigInt(operations)
  return {
    operations,
    required,
    shortfall: required > chain.balance ? required - chain.balance : 0n
  }
}

/**
 * Which chains starting proposes on. A recovery whose live proposals reached
 * only some chains resumes: its passkey is reused for the rest. Otherwise
 * (none was sent, or one was cancelled or expired) it starts over on every
 * chain. `proposal` is the state of the proposal recorded for a chain.
 */
export const planSliceWalletRecoveryStart = (
  chains: readonly Pick<
    SliceWalletRecoveryChainStatus,
    "blockTimestamp" | "chainId" | "proposal"
  >[]
) => {
  const live = ({ blockTimestamp, proposal }: (typeof chains)[number]) =>
    proposal?.status === "executed" ||
    (proposal?.status === "pending" &&
      (proposal.validUntil === 0n || blockTimestamp <= proposal.validUntil))
  const ended = (chain: (typeof chains)[number]) =>
    chain.proposal?.status === "cancelled" ||
    (chain.proposal?.status === "pending" && !live(chain))
  const resume = chains.some(live) && !chains.some(ended)
  return {
    chainIds: chains
      .filter((chain) => !resume || !live(chain))
      .map(({ chainId }) => chainId),
    resume
  }
}

/**
 * The transactions each chain sends from the payer's address in `stage`.
 * Starting proposes on every chain still without a live proposal. Finishing
 * rotates the root wherever it hasn't landed, signs every app out on the
 * authorization chain when requested and not yet confirmed, and adds any
 * the host's own completion sends there.
 */
export const countSliceWalletRecoveryStepOperations = ({
  completionOperations = () => 0,
  signOutEveryApp,
  stage,
  status
}: {
  completionOperations?: (chainId: number) => number
  signOutEveryApp: boolean
  stage: SliceWalletRecoveryFlowStage
  status: SliceWalletRecoveryRuntimeStatus
}) =>
  status.chains.map((chain) => ({
    chain,
    operations:
      stage === "start"
        ? planSliceWalletRecoveryStart(status.chains).chainIds.includes(
            chain.chainId
          )
          ? 1
          : 0
        : stage === "finish"
          ? (status.recoveredRoot === null &&
            chain.proposal?.status !== "executed" &&
            !chain.recovered
              ? 1
              : 0) +
            (chain.authorization &&
            signOutEveryApp &&
            !status.authorizationInvalidationConfirmed
              ? 1
              : 0) +
            completionOperations(chain.chainId)
          : 0
  }))
