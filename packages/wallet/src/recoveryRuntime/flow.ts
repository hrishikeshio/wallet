import type {
  SliceWalletRecoveryFlowError,
  SliceWalletRecoveryFlowMessages,
  SliceWalletRecoveryFlowState,
  SliceWalletRecoveryRuntime,
  SliceWalletRecoveryRuntimeStatus
} from "../types/recoveryRuntime"
import {
  canExecuteSliceWalletRecoveryProposal,
  getSliceWalletRecoveryPollDelayMs,
  getSliceWalletRecoveryStage
} from "./progress"

/**
 * Whether the wait is due a background check: never while an action runs or
 * an error shows, at most every 15 seconds, and only once the status read at
 * `observedAt` is as old as its poll delay.
 */
export const isSliceWalletRecoveryPollDue = ({
  now,
  observedAt,
  polledAt,
  state
}: {
  now: number
  observedAt: number
  polledAt: number
  state: SliceWalletRecoveryFlowState
}) =>
  state.stage === "wait" &&
  !state.busy &&
  state.error === null &&
  state.status !== null &&
  now - polledAt >= 15_000 &&
  now - observedAt >= getSliceWalletRecoveryPollDelayMs(state.status)

/** Why a proposal this browser started no longer waits, if it ended. */
export const describeSliceWalletRecoveryEndedProposal = (
  status: SliceWalletRecoveryRuntimeStatus
) =>
  status.pending === null
    ? null
    : status.cancelled || status.proposal?.status === "cancelled"
      ? "Your recovery was cancelled with one of the account’s passkeys. You can start it again."
      : status.proposal?.status === "pending" &&
          status.proposal.validUntil !== 0n &&
          status.blockTimestamp > status.proposal.validUntil
        ? "Your recovery expired before it was finished. You can start it again."
        : null

/**
 * WebAuthn reports a cancelled or timed-out prompt as `NotAllowedError`,
 * often wrapped by the library that created the credential.
 */
export const isSliceWalletRecoveryPasskeyCancellation = (
  error: Error | null
) => {
  const seen = new Set<Error>()
  for (
    let current: unknown = error;
    current instanceof Error && !seen.has(current);
    current = current.cause
  ) {
    seen.add(current)
    if (
      current.name === "NotAllowedError" ||
      current.name === "SliceWalletUserRejectedRequestError" ||
      /cancel|NotAllowed|denied|ceremony timed out/i.test(current.message)
    )
      return true
  }
  return false
}

/** A request the user declined in their wallet (EIP-1193 4001). */
export const isSliceWalletRecoveryWalletRejection = (error: Error | null) => {
  const seen = new Set<unknown>()
  for (
    let current: unknown = error;
    typeof current === "object" && current !== null && !seen.has(current);
    current = (current as { cause?: unknown }).cause
  ) {
    seen.add(current)
    if (
      (current as { code?: unknown }).code === 4001 ||
      (current instanceof Error &&
        (current.name === "UserRejectedRequestError" ||
          /user (?:rejected|denied)/i.test(current.message)))
    )
      return true
  }
  return false
}

const noticeName = "SliceWalletRecoveryNotice"

/** A failure already said in words for people, shown as it is. */
export const createSliceWalletRecoveryNotice = (message: string) =>
  Object.assign(new Error(message), { name: noticeName })

/**
 * Recovery rotates the root on every chain, the authorization chain
 * included, or nowhere: a chain without it set up stops it before it starts.
 */
export const createSliceWalletRecoveryUnavailableNotice = (
  chainNames: readonly string[]
) =>
  createSliceWalletRecoveryNotice(
    `Recovery isn’t set up on ${
      chainNames.length <= 1
        ? (chainNames[0] ?? "")
        : `${chainNames.slice(0, -1).join(", ")} and ${chainNames.at(-1)}`
    } for this account, so it can’t be recovered with this key or wallet.`
  )

/** A failure in words, with the original message kept as its detail. */
export const describeSliceWalletRecoveryError = (
  error: Error | null
): SliceWalletRecoveryFlowError => {
  const detail = error?.message ?? "Recovery could not continue."
  if (error?.name === noticeName) return { detail, message: detail }
  const fundingNetwork = / ETH on ([^.]+)\.$/.exec(detail)?.[1]
  const message = isSliceWalletRecoveryWalletRejection(error)
    ? "The request was declined in your wallet. You can try again when you’re ready."
    : isSliceWalletRecoveryPasskeyCancellation(error)
      ? "The passkey request was cancelled or timed out. You can try again when you’re ready."
      : /fund .+with at least|insufficient funds/i.test(detail)
        ? `The address that pays for recovery needs more ETH for network fees${fundingNetwork === undefined ? "" : ` on ${fundingNetwork}`}. Add the amount shown, then try again.`
        : /recovery (?:code|key)|bundle|passphrase|decrypt|checksum/i.test(
              detail
            )
          ? "That recovery key or file could not be unlocked. Check it and try again."
          : /rpc|fetch|http request|network|connection|timeout|took too long/i.test(
                detail
              )
            ? "The network could not be reached. Check your connection and try again."
            : "Recovery could not continue. Check its status before trying again."
  return { detail, message }
}

/**
 * The guided recovery: start, wait, finish, done. Every mutating step re-reads
 * the chain first; a displayed countdown grants no authority. `complete` ends
 * recovery once the replacement root is installed: in place on Slice ID, or
 * through the standalone tool's handoff.
 */
export const createSliceWalletRecoveryFlow = ({
  complete,
  messages,
  onChange,
  runtime
}: {
  complete: () => Promise<void>
  messages: SliceWalletRecoveryFlowMessages
  onChange: (state: SliceWalletRecoveryFlowState) => void
  runtime: Pick<
    SliceWalletRecoveryRuntime,
    "execute" | "getStatus" | "invalidateAuthorizations" | "propose"
  >
}) => {
  let state: SliceWalletRecoveryFlowState = {
    busy: false,
    error: null,
    message: "",
    readable: false,
    signOutEveryApp: true,
    stage: "start",
    status: null
  }
  // Each action starts a new epoch; a background check from an earlier one
  // never overwrites what the action read.
  let epoch = 0
  const emit = (next: Partial<SliceWalletRecoveryFlowState>) => {
    state = { ...state, ...next }
    onChange(state)
  }
  const show = (status: SliceWalletRecoveryRuntimeStatus) => {
    emit({
      readable: true,
      stage:
        state.stage === "finish" &&
        canExecuteSliceWalletRecoveryProposal(
          status.proposal,
          status.blockTimestamp
        )
          ? "finish"
          : getSliceWalletRecoveryStage(status),
      status
    })
    return status
  }
  const read = async () => show(await runtime.getStatus())
  const run = async (message: string, task: () => Promise<void>) => {
    if (state.busy) return
    epoch += 1
    emit({ busy: true, error: null, message })
    try {
      await task()
      emit({ message: "" })
    } catch (error) {
      emit({
        error: describeSliceWalletRecoveryError(
          error instanceof Error ? error : null
        ),
        message: "",
        readable: false
      })
    } finally {
      emit({ busy: false })
    }
  }
  return {
    backToWait: () => {
      if (!state.busy) emit({ error: null, stage: "wait" })
    },
    /** Clears a shown error so the step can be tried again. */
    dismissError: () => {
      if (!state.busy) emit({ error: null })
    },
    finish: () =>
      run("Confirming recovery…", async () => {
        let status = await read()
        if (status.completed) return
        if (status.recoveredRoot === null) {
          if (
            !canExecuteSliceWalletRecoveryProposal(
              status.proposal,
              status.blockTimestamp
            )
          )
            throw new Error(
              "The recovery waiting period is not complete or the proposal has expired."
            )
          await runtime.execute()
          status = await read()
          if (status.recoveredRoot === null)
            throw new Error("The replacement root could not be confirmed.")
        }
        // Every recovery rotates the root on the authorization chain, where
        // the recovered passkey then signs every app out.
        if (
          state.signOutEveryApp &&
          !status.authorizationInvalidationConfirmed
        ) {
          emit({ message: "Signing out every app…" })
          await runtime.invalidateAuthorizations()
          status = await read()
          if (!status.authorizationInvalidationConfirmed)
            throw new Error(
              "App authorization invalidation could not be confirmed."
            )
        }
        emit({ message: messages.complete })
        await complete()
        status = await read()
        if (!status.completed)
          throw new Error("The new passkey could not be confirmed.")
        emit({ stage: "done" })
      }),
    getState: () => state,
    /**
     * A quiet background check: controls stay enabled, nothing is announced,
     * and a failure keeps the last status until Check again reports it.
     */
    poll: async () => {
      if (state.busy || state.error !== null) return
      const current = epoch
      try {
        const status = await runtime.getStatus()
        if (current === epoch && !state.busy && state.error === null)
          show(status)
      } catch {
        /* The next check, or Check again, reports the failure. */
      }
    },
    refresh: () =>
      run("Checking recovery…", async () => {
        await read()
      }),
    reviewFinish: () =>
      run("Checking the waiting period…", async () => {
        const status = await read()
        if (
          status.recoveredRoot !== null ||
          canExecuteSliceWalletRecoveryProposal(
            status.proposal,
            status.blockTimestamp
          )
        )
          emit({ stage: "finish" })
      }),
    setSignOutEveryApp: (enabled: boolean) => {
      if (!state.busy && state.stage !== "done")
        emit({ signOutEveryApp: enabled })
    },
    start: () =>
      run(messages.start, async () => {
        const status = await read()
        const missing = status.chains.filter(
          ({ config }) => !config.initialized
        )
        if (missing.length > 0)
          throw createSliceWalletRecoveryUnavailableNotice(
            missing.map(({ chainName }) => chainName)
          )
        if (getSliceWalletRecoveryStage(status) !== "start") return
        // Starting again after a cancelled or expired recovery is the
        // person's choice, made here: only then is the old request dropped.
        await runtime.propose(
          describeSliceWalletRecoveryEndedProposal(status) === null
            ? undefined
            : { restart: true }
        )
        await read()
      })
  }
}
