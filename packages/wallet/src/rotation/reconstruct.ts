import {
  type Address,
  decodeFunctionData,
  getAbiItem,
  type Hex,
  hexToBigInt,
  isAddressEqual,
  slice
} from "viem"
import { entryPoint09Abi, entryPoint09Address } from "viem/account-abstraction"
import { getBlockNumber, getLogs, getTransaction } from "viem/actions"
import { getAction } from "viem/utils"
import { decodeKernelNonce, kernelValidationMode } from "../protocol/kernel"
import { sliceWalletRotationLogBlockSpan } from "../rpc/recoveryRpc"
import type { SliceWalletPublicClient } from "../types/account"
import type {
  SliceWalletAccountCreation,
  SliceWalletChainRotationHistory,
  SliceWalletReplayableUserOperation,
  SliceWalletRotationEntry,
  SliceWalletRotationLog
} from "../types/rotation"
import { findSliceWalletAccountDeployment } from "./creation"
import {
  appendSliceWalletRotationEntry,
  assertSliceWalletRotationLog,
  mergeSliceWalletRotationLogs
} from "./log"
import { getSliceWalletRotationGroup } from "./operation"

const userOperationEvent = getAbiItem({
  abi: entryPoint09Abi,
  name: "UserOperationEvent"
})

const unpack = (packed: Hex) => ({
  high: hexToBigInt(slice(packed, 0, 16)),
  low: hexToBigInt(slice(packed, 16, 32))
})

/**
 * The replayable operations a chain's EntryPoint ran for the account, in the
 * order it ran them, each read back from its `handleOps` calldata.
 */
export const readSliceWalletChainRotations = async ({
  account,
  client,
  fromBlock
}: {
  account: Address
  client: SliceWalletPublicClient
  /** Where to start; the account's deployment when absent. */
  fromBlock?: bigint
}): Promise<SliceWalletReplayableUserOperation[]> => {
  const start =
    fromBlock ??
    (await findSliceWalletAccountDeployment({ account, client }))?.blockNumber
  // No deployment: no operation ever ran.
  if (start === undefined) return []
  const head = await getAction(client, getBlockNumber, "getBlockNumber")({})
  // Window by window, each within the relay's bound.
  const windows: { fromBlock: bigint; toBlock: bigint }[] = []
  for (
    let from = start;
    from <= head;
    from += sliceWalletRotationLogBlockSpan
  ) {
    const to = from + sliceWalletRotationLogBlockSpan - 1n
    windows.push({ fromBlock: from, toBlock: to < head ? to : head })
  }
  const events = (
    await Promise.all(
      windows.map((window) =>
        getAction(
          client,
          getLogs,
          "getLogs"
        )({
          address: entryPoint09Address,
          args: { sender: account },
          event: userOperationEvent,
          ...window
        })
      )
    )
  ).flat()
  const replayable = events
    .filter(
      ({ args }) =>
        args.nonce !== undefined &&
        decodeKernelNonce(args.nonce).validationMode ===
          kernelValidationMode.replayable
    )
    .sort((left, right) => {
      const leftBlock = left.blockNumber ?? 0n
      const rightBlock = right.blockNumber ?? 0n
      return leftBlock === rightBlock
        ? (left.logIndex ?? 0) - (right.logIndex ?? 0)
        : leftBlock < rightBlock
          ? -1
          : 1
    })
  const operations: SliceWalletReplayableUserOperation[] = []
  for (const event of replayable) {
    if (event.transactionHash === null) continue
    const transaction = await getAction(
      client,
      getTransaction,
      "getTransaction"
    )({ hash: event.transactionHash })
    let decoded: ReturnType<typeof decodeFunctionData<typeof entryPoint09Abi>>
    try {
      decoded = decodeFunctionData({
        abi: entryPoint09Abi,
        data: transaction.input
      })
    } catch {
      throw new Error(
        `Transaction ${event.transactionHash} ran the account's operation without calling handleOps directly.`
      )
    }
    if (decoded.functionName !== "handleOps") {
      throw new Error(
        `Transaction ${event.transactionHash} is not a handleOps call.`
      )
    }
    const [ops] = decoded.args
    const op = ops.find(
      (candidate) =>
        isAddressEqual(candidate.sender, account) &&
        candidate.nonce === event.args.nonce
    )
    // A replayable operation never deploys or names a paymaster.
    if (
      op === undefined ||
      op.initCode !== "0x" ||
      op.paymasterAndData !== "0x"
    )
      continue
    const accountGasLimits = unpack(op.accountGasLimits)
    const gasFees = unpack(op.gasFees)
    operations.push({
      callData: op.callData,
      callGasLimit: accountGasLimits.low,
      maxFeePerGas: gasFees.low,
      maxPriorityFeePerGas: gasFees.high,
      nonce: op.nonce,
      preVerificationGas: op.preVerificationGas,
      sender: op.sender,
      signature: op.signature,
      verificationGasLimit: accountGasLimits.high
    })
  }
  return operations
}

/**
 * Where a chain's own history stands against a log:
 * - `behind`: a prefix of it (or all of it).
 * - `ahead`: the whole log, then operations the log doesn't hold.
 * - `forked`: an operation where the log has another.
 */
export const compareSliceWalletRotationHistory = ({
  entries,
  operations
}: {
  entries: readonly SliceWalletRotationEntry[]
  operations: readonly SliceWalletReplayableUserOperation[]
}) => {
  for (const [position, operation] of operations.entries()) {
    const entry = entries[position]
    if (entry === undefined) return "ahead" as const
    if (
      entry.nonce !== operation.nonce ||
      entry.callData.toLowerCase() !== operation.callData.toLowerCase()
    )
      return "forked" as const
  }
  return "behind" as const
}

const toEntries = (
  { chainId, operations }: SliceWalletChainRotationHistory,
  groupOf: (chainId: number) => string
) =>
  operations.map(
    (userOperation): SliceWalletRotationEntry => ({
      callData: userOperation.callData,
      nonce: userOperation.nonce,
      operations: [{ group: groupOf(chainId), userOperation }]
    })
  )

/** Raised when the chains trusted to anchor the log disagree with each other. */
export class SliceWalletRotationForkError extends Error {
  constructor(message: string) {
    super(message)
    this.name = "SliceWalletRotationForkError"
  }
}

/**
 * The log a sync may apply, from what chains ran and what this device
 * signed itself. Nothing else is trusted, a cache's entries included.
 *
 * - With `anchorChainIds` (chains where the acting key holds authority, so
 *   whose history is the acting party's own): the longest anchor history is
 *   the log, and every anchor must agree with it.
 * - Without: only what every chain agrees on. When one chain ran an
 *   operation another contradicts, the log stops before it.
 *
 * Other chains contribute only their operations for groups the log lacks,
 * at positions where they agree. `journal`, entries this device signed,
 * extends the log where it continues it exactly. Each chain is reported
 * behind (to sync), ahead (it ran operations the log doesn't hold) or forked
 * (it ran another operation in the log's place); a sync never sends on top
 * of either.
 */
export const resolveSliceWalletRotationLog = ({
  account,
  anchorChainIds = [],
  creation,
  groupOf = getSliceWalletRotationGroup,
  histories,
  journal = []
}: {
  account: Address
  anchorChainIds?: readonly number[]
  creation: SliceWalletAccountCreation
  groupOf?: (chainId: number) => string
  histories: readonly SliceWalletChainRotationHistory[]
  journal?: readonly SliceWalletRotationEntry[]
}) => {
  const byLength = [...histories].sort(
    (left, right) => right.operations.length - left.operations.length
  )
  const anchors = byLength.filter(({ chainId }) =>
    anchorChainIds.includes(chainId)
  )
  let trusted: SliceWalletRotationEntry[]
  if (anchors.length > 0) {
    const [longest] = anchors
    trusted = longest === undefined ? [] : toEntries(longest, groupOf)
    for (const anchor of anchors)
      if (
        compareSliceWalletRotationHistory({
          entries: trusted,
          operations: anchor.operations
        }) !== "behind"
      )
        throw new SliceWalletRotationForkError(
          `The account's history on chain ${anchor.chainId} disagrees with chain ${longest?.chainId}.`
        )
  } else {
    // What every chain agrees on: the longest common prefix.
    const [longest] = byLength
    trusted = longest === undefined ? [] : toEntries(longest, groupOf)
    for (const history of byLength) {
      let agreed = 0
      while (
        agreed < history.operations.length &&
        agreed < trusted.length &&
        compareSliceWalletRotationHistory({
          entries: trusted.slice(agreed, agreed + 1),
          operations: history.operations.slice(agreed, agreed + 1)
        }) === "behind"
      )
        agreed += 1
      if (agreed < history.operations.length && agreed < trusted.length)
        trusted = trusted.slice(0, agreed)
    }
  }
  // Each chain's operation for its group, where it agrees with the log.
  const entries = trusted.map((entry, position) => {
    const operations = [...entry.operations]
    for (const history of histories) {
      const operation = history.operations[position]
      const group = groupOf(history.chainId)
      if (
        operation === undefined ||
        operations.some((candidate) => candidate.group === group) ||
        compareSliceWalletRotationHistory({
          entries: trusted,
          operations: history.operations.slice(0, position + 1)
        }) !== "behind"
      )
        continue
      operations.push({ group, userOperation: operation })
    }
    return { ...entry, operations }
  })
  let log: SliceWalletRotationLog = { account, creation, entries }
  assertSliceWalletRotationLog(log)
  // This device's own entries: their operations for groups no chain ran yet,
  // and those past every chain.
  for (const [position, own] of journal.entries()) {
    const known = log.entries[position]
    if (known === undefined) {
      if (position !== log.entries.length) break
      try {
        log = appendSliceWalletRotationEntry(log, own)
      } catch {
        break
      }
      continue
    }
    if (
      known.nonce !== own.nonce ||
      known.callData.toLowerCase() !== own.callData.toLowerCase()
    )
      break
    log = mergeSliceWalletRotationLogs(log, {
      ...log,
      entries: [...log.entries.slice(0, position), own]
    })
  }
  return {
    chains: histories.map(({ chainId, operations }) => ({
      chainId,
      status: compareSliceWalletRotationHistory({
        entries: log.entries,
        operations
      })
    })),
    log
  }
}

/**
 * Reads every chain's history of the account's replayable operations and
 * resolves the log from them (`resolveSliceWalletRotationLog`): chain data
 * alone, without any registry.
 */
export const reconstructSliceWalletRotationLog = async ({
  account,
  anchorChainIds,
  chains,
  creation,
  groupOf,
  journal
}: {
  account: Address
  anchorChainIds?: readonly number[]
  chains: readonly {
    chainId: number
    client: SliceWalletPublicClient
    fromBlock?: bigint
  }[]
  creation: SliceWalletAccountCreation
  groupOf?: (chainId: number) => string
  journal?: readonly SliceWalletRotationEntry[]
}) => {
  const histories = await Promise.all(
    chains.map(async ({ chainId, client, fromBlock }) => ({
      chainId,
      operations: await readSliceWalletChainRotations({
        account,
        client,
        ...(fromBlock === undefined ? {} : { fromBlock })
      })
    }))
  )
  return {
    ...resolveSliceWalletRotationLog({
      account,
      ...(anchorChainIds === undefined ? {} : { anchorChainIds }),
      creation,
      ...(groupOf === undefined ? {} : { groupOf }),
      histories,
      ...(journal === undefined ? {} : { journal })
    }),
    histories
  }
}
