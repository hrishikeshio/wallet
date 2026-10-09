import { type Address, getAbiItem, type Hex } from "viem"
import { entryPoint09Abi, entryPoint09Address } from "viem/account-abstraction"
import { getCode, getLogs } from "viem/actions"
import { getAction } from "viem/utils"
import { getKernelEntryPointNonce, splitKernelNonce } from "../protocol/kernel"
import type { SliceWalletPublicClient } from "../types/account"
import type {
  SliceWalletChainRotationHistory,
  SliceWalletReplayableUserOperation,
  SliceWalletRotationChainOutcome,
  SliceWalletRotationChainState,
  SliceWalletRotationCheckpoints,
  SliceWalletRotationEntry,
  SliceWalletRotationLog,
  SliceWalletRotationTarget
} from "../types/rotation"
import { assertSliceWalletAccountCreation } from "./creation"
import {
  SliceWalletRotationRelayRequiredError,
  SliceWalletRotationUnfundedError
} from "./errors"
import {
  assertSliceWalletRotationLog,
  getSliceWalletRotationLogKeys,
  planSliceWalletRotationChain
} from "./log"
import {
  getSliceWalletReplayableEntryPointHash,
  getSliceWalletRotationGroup,
  getSliceWalletRotationOperation
} from "./operation"
import {
  compareSliceWalletRotationHistory,
  readSliceWalletChainRotations
} from "./reconstruct"

/** A chain's code and EntryPoint nonces for the keys the log uses. */
export const readSliceWalletRotationChainState = async ({
  account,
  chainId,
  client,
  entries
}: {
  account: Address
  chainId: number
  client: SliceWalletPublicClient
  entries: readonly SliceWalletRotationEntry[]
}): Promise<SliceWalletRotationChainState> => {
  const keys = getSliceWalletRotationLogKeys(entries)
  const [code, nonces] = await Promise.all([
    getAction(client, getCode, "getCode")({ address: account }),
    Promise.all(
      keys.map(
        async (key) =>
          [
            key,
            await getKernelEntryPointNonce({ account, client, key })
          ] as const
      )
    )
  ])
  return {
    chainId,
    deployed: code !== undefined && code !== "0x",
    nonces: new Map(nonces)
  }
}

const userOperationEvent = getAbiItem({
  abi: entryPoint09Abi,
  name: "UserOperationEvent"
})

/** The EntryPoint's record of an operation by its hash, if it was mined. */
export const findSliceWalletUserOperationEvent = async ({
  client,
  userOperationHash
}: {
  client: SliceWalletPublicClient
  userOperationHash: Hex
}) => {
  const [log] = await getAction(
    client,
    getLogs,
    "getLogs"
  )({
    address: entryPoint09Address,
    args: { userOpHash: userOperationHash },
    event: userOperationEvent,
    fromBlock: "earliest",
    toBlock: "latest"
  })
  return log === undefined || log.transactionHash === null
    ? null
    : {
        success: log.args.success === true,
        transactionHash: log.transactionHash
      }
}

const describe = (error: unknown) =>
  error instanceof Error ? error.message : String(error)

/**
 * Brings one chain up to the log: deploys the account's creation where it
 * has no code, then sends each missing entry in order, one mined operation
 * at a time. EntryPoint validates every operation of a bundle before running
 * any, so an entry whose signer the previous one installed can't share its
 * bundle. Stops at the first entry the chain can't take.
 */
export const syncSliceWalletRotationChain = async ({
  checkpoints,
  groupOf = getSliceWalletRotationGroup,
  history,
  log,
  target
}: {
  /** This device's checkpoints, for a history read here. */
  checkpoints?: SliceWalletRotationCheckpoints
  groupOf?: (chainId: number) => string
  /** The chain's own history, when already read; read here otherwise. */
  history?: readonly SliceWalletReplayableUserOperation[]
  log: SliceWalletRotationLog
  target: SliceWalletRotationTarget
}): Promise<SliceWalletRotationChainOutcome> => {
  const { chainId, client, payer } = target
  // A cached or rebuilt log is not trusted: every operation must be the
  // account's, and its creation the canonical deployment of that account.
  assertSliceWalletRotationLog(log)
  // Nothing is sent on top of operations the log doesn't hold: a chain
  // that ran another operation in an entry's place, or more than the log,
  // follows another history.
  let operations: readonly SliceWalletReplayableUserOperation[]
  try {
    // Read whole, cross-checked on every key the log uses, or not trusted.
    operations =
      history ??
      (await readSliceWalletChainRotations({
        account: log.account,
        chainId,
        ...(checkpoints === undefined ? {} : { checkpoints }),
        client,
        creation: log.creation,
        keys: getSliceWalletRotationLogKeys(log.entries)
      }))
  } catch (error) {
    return { applied: 0, chainId, error: describe(error), status: "failed" }
  }
  const standing = compareSliceWalletRotationHistory({
    entries: log.entries,
    operations
  })
  if (standing !== "behind")
    return {
      applied: 0,
      chainId,
      error:
        standing === "forked"
          ? "The chain ran another operation in a log entry's place."
          : "The chain ran operations the log doesn't hold.",
      status: "diverged"
    }
  const read = () =>
    readSliceWalletRotationChainState({
      account: log.account,
      chainId,
      client,
      entries: log.entries
    })
  let state: SliceWalletRotationChainState
  try {
    state = await read()
  } catch (error) {
    return { applied: 0, chainId, error: describe(error), status: "failed" }
  }
  const plan = planSliceWalletRotationChain({ entries: log.entries, state })
  if (plan.status === "synced")
    return { applied: log.entries.length, chainId, status: "synced" }
  if (plan.status === "diverged")
    return { applied: 0, chainId, error: plan.reason, status: "diverged" }
  let applied = plan.next
  const reverted: number[] = []
  const outcome = (
    status: SliceWalletRotationChainOutcome["status"],
    error?: string
  ): SliceWalletRotationChainOutcome => ({
    applied,
    chainId,
    ...(error === undefined ? {} : { error }),
    ...(reverted.length === 0 ? {} : { reverted }),
    status
  })
  if (payer === null) return outcome("unpaid")
  if (plan.deploy) {
    if (payer.deploy === undefined) return outcome("undeployed")
    assertSliceWalletAccountCreation({
      account: log.account,
      chainId,
      creation: log.creation
    })
    try {
      await payer.deploy(log.creation)
    } catch (error) {
      // Someone else's deployment of the same creation counts.
      const deployed = await read().then(
        ({ deployed }) => deployed,
        () => false
      )
      if (!deployed) return outcome("failed", describe(error))
    }
  }
  for (const [position, entry] of log.entries.entries()) {
    if (position < applied) continue
    const operation = getSliceWalletRotationOperation({
      chainId,
      entry,
      groupOf
    })
    if (operation === null) return outcome("unsigned")
    const { key, sequence } = splitKernelNonce(entry.nonce)
    try {
      const included = await payer.submit(operation)
      if (!included.success) reverted.push(position)
    } catch (error) {
      if (error instanceof SliceWalletRotationUnfundedError)
        return outcome("unfunded", error.message)
      if (error instanceof SliceWalletRotationRelayRequiredError)
        return outcome("blocked", error.message)
      const consumed = await getKernelEntryPointNonce({
        account: log.account,
        client,
        key
      }).then(
        (nonce) => splitKernelNonce(nonce).sequence,
        () => null
      )
      if (consumed === null || consumed <= sequence)
        return outcome("failed", describe(error))
      // The nonce is used: by this entry (its confirmation was lost), or by
      // another operation, and then the chain no longer follows the log.
      const event = await findSliceWalletUserOperationEvent({
        client,
        userOperationHash: getSliceWalletReplayableEntryPointHash({
          chainId,
          userOperation: operation
        })
      }).catch(() => undefined)
      // Unreadable: whether it ran is unknown, so nothing more is sent.
      if (event === undefined) return outcome("failed", describe(error))
      if (event === null)
        return outcome(
          "diverged",
          `Entry ${position}'s nonce was consumed by another operation (${describe(error)}).`
        )
      if (!event.success) reverted.push(position)
    }
    applied = position + 1
  }
  return outcome("synced")
}

/**
 * Applies the log on every chain at once: each chain gets its missing
 * entries right away, so an old key loses its power everywhere as soon as
 * each chain can include the change.
 */
export const syncSliceWalletRotationLog = ({
  checkpoints,
  groupOf,
  histories,
  log,
  targets
}: {
  /** This device's checkpoints, for the chains whose history isn't given. */
  checkpoints?: SliceWalletRotationCheckpoints
  groupOf?: (chainId: number) => string
  /** Each chain's own history, when already read. */
  histories?: readonly SliceWalletChainRotationHistory[]
  log: SliceWalletRotationLog
  targets: readonly SliceWalletRotationTarget[]
}) =>
  Promise.all(
    targets.map((target) => {
      const history = histories?.find(
        ({ chainId }) => chainId === target.chainId
      )?.operations
      return syncSliceWalletRotationChain({
        ...(checkpoints === undefined ? {} : { checkpoints }),
        ...(groupOf === undefined ? {} : { groupOf }),
        ...(history === undefined ? {} : { history }),
        log,
        target
      })
    })
  )
