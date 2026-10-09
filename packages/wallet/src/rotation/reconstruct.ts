import {
  type Address,
  decodeFunctionData,
  getAbiItem,
  type Hex,
  hashTypedData,
  hexToBigInt,
  isAddressEqual,
  parseEventLogs,
  slice,
  toHex
} from "viem"
import { entryPoint09Abi, entryPoint09Address } from "viem/account-abstraction"
import {
  getBlockNumber,
  getChainId,
  getCode,
  getLogs,
  getTransaction,
  getTransactionReceipt
} from "viem/actions"
import { getAction } from "viem/utils"
import { isAcceptedSliceRotationUserOperation } from "../protocol/execution/utils/sliceUserOperationPolicy"
import {
  decodeKernelNonce,
  getKernelEntryPointNonce,
  getKernelReplayableRootNonceKey,
  isKernelReplayableValidationMode,
  splitKernelNonce
} from "../protocol/kernel"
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
import { SliceWalletRotationHistoryError } from "./errors"
import {
  appendSliceWalletRotationEntry,
  assertSliceWalletRotationLog,
  getSliceWalletRotationEntryBurns,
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
 * The account's replayable operation at `nonce` in a `handleOps` call's
 * input, refused unless it is one of the account's changes.
 */
/**
 * EntryPoint v0.9's hash of a packed operation, as `getUserOpHash` computes
 * it, for an operation with no EIP-7702 initCode and no paymaster
 * signature: anything else hashes otherwise, so it is never matched.
 */
const hashPackedUserOperation = ({
  chainId,
  packed
}: {
  chainId: number
  packed: {
    accountGasLimits: Hex
    callData: Hex
    gasFees: Hex
    initCode: Hex
    nonce: bigint
    paymasterAndData: Hex
    preVerificationGas: bigint
    sender: Address
  }
}) =>
  hashTypedData({
    domain: {
      chainId,
      name: "ERC4337",
      verifyingContract: entryPoint09Address,
      version: "1"
    },
    message: {
      accountGasLimits: packed.accountGasLimits,
      callData: packed.callData,
      gasFees: packed.gasFees,
      initCode: packed.initCode,
      nonce: packed.nonce,
      paymasterAndData: packed.paymasterAndData,
      preVerificationGas: packed.preVerificationGas,
      sender: packed.sender
    },
    primaryType: "PackedUserOperation",
    types: {
      PackedUserOperation: [
        { name: "sender", type: "address" },
        { name: "nonce", type: "uint256" },
        { name: "initCode", type: "bytes" },
        { name: "callData", type: "bytes" },
        { name: "accountGasLimits", type: "bytes32" },
        { name: "preVerificationGas", type: "uint256" },
        { name: "gasFees", type: "bytes32" },
        { name: "paymasterAndData", type: "bytes" }
      ]
    }
  })

/**
 * The replayable operation a transaction ran, bound to its event, and whose
 * it is. The account's own changes are its root's, and the rotations its
 * recovery and device permissions sign; anything another permission (an
 * app's or an agent's key) runs in replayable mode is `foreign`: not a
 * change of the account, never part of its log, and never allowed to stop
 * a chain's history from being read.
 */
const decodeReplayableOperation = ({
  account,
  chainId,
  fail,
  transaction,
  userOperationHash
}: {
  account: Address
  chainId: number
  fail: (message: string) => never
  transaction: { hash: Hex; input: Hex; to: Address | null }
  /** The event's hash: the operation decoded must be the one that ran. */
  userOperationHash: Hex
}): { foreign: boolean; userOperation: SliceWalletReplayableUserOperation } => {
  // Only a direct call to the canonical EntryPoint ran an operation as its
  // calldata says.
  if (
    transaction.to === null ||
    !isAddressEqual(transaction.to, entryPoint09Address)
  )
    return fail(
      `Transaction ${transaction.hash} didn't call the EntryPoint directly.`
    )
  let decoded: ReturnType<typeof decodeFunctionData<typeof entryPoint09Abi>>
  try {
    decoded = decodeFunctionData({
      abi: entryPoint09Abi,
      data: transaction.input
    })
  } catch {
    return fail(`Transaction ${transaction.hash} is not a handleOps call.`)
  }
  if (decoded.functionName !== "handleOps")
    return fail(`Transaction ${transaction.hash} is not a handleOps call.`)
  const [ops] = decoded.args
  // The operation whose hash is the event's: the one that ran.
  const op = ops.find(
    (candidate) =>
      isAddressEqual(candidate.sender, account) &&
      hashPackedUserOperation({ chainId, packed: candidate }).toLowerCase() ===
        userOperationHash.toLowerCase()
  )
  if (op === undefined)
    return fail(
      `Transaction ${transaction.hash} doesn't hold the operation its event names.`
    )
  const accountGasLimits = unpack(op.accountGasLimits)
  const gasFees = unpack(op.gasFees)
  const userOperation: SliceWalletReplayableUserOperation = {
    callData: op.callData,
    callGasLimit: accountGasLimits.low,
    maxFeePerGas: gasFees.low,
    maxPriorityFeePerGas: gasFees.high,
    nonce: op.nonce,
    preVerificationGas: op.preVerificationGas,
    sender: op.sender,
    signature: op.signature,
    verificationGasLimit: accountGasLimits.high
  }
  // A change never deploys or names a paymaster (those bytes differ by
  // chain). The root's every replayable operation is the account's change,
  // so one that does breaks the history; a permission's is someone else's.
  const portable = op.initCode === "0x" && op.paymasterAndData === "0x"
  if (splitKernelNonce(op.nonce).key === getKernelReplayableRootNonceKey()) {
    if (!portable)
      return fail(
        `The root's replayable operation at nonce ${op.nonce} isn't a change every chain can run.`
      )
    return { foreign: false, userOperation }
  }
  return {
    foreign:
      !portable ||
      !isAcceptedSliceRotationUserOperation({
        chainId,
        userOperation: {
          callData: op.callData,
          nonce: toHex(op.nonce),
          sender: op.sender
        }
      }),
    userOperation
  }
}

/**
 * The account's one replayable operation a mined transaction ran, read back
 * from its `handleOps` calldata and its receipt's `UserOperationEvent`: what
 * a cache may record, since it validated onchain.
 */
export const readSliceWalletRotationOperationFromTransaction = async ({
  account,
  chainId,
  client,
  transactionHash
}: {
  account: Address
  chainId?: number
  client: SliceWalletPublicClient
  transactionHash: Hex
}) => {
  const fail = (message: string): never => {
    throw new SliceWalletRotationHistoryError(message, chainId)
  }
  const [transaction, receipt] = await Promise.all([
    getAction(
      client,
      getTransaction,
      "getTransaction"
    )({ hash: transactionHash }),
    getAction(
      client,
      getTransactionReceipt,
      "getTransactionReceipt"
    )({ hash: transactionHash })
  ])
  if (receipt.status !== "success")
    return fail(`Transaction ${transactionHash} reverted.`)
  const events = parseEventLogs({
    abi: entryPoint09Abi,
    eventName: "UserOperationEvent",
    logs: receipt.logs
  }).filter(
    (log) =>
      isAddressEqual(log.address, entryPoint09Address) &&
      isAddressEqual(log.args.sender, account) &&
      isKernelReplayableValidationMode(
        decodeKernelNonce(log.args.nonce).validationMode
      )
  )
  const [event] = events
  if (event === undefined || events.length !== 1)
    return fail(
      `Transaction ${transactionHash} ran ${events.length} of the account's replayable operations, not one.`
    )
  const { foreign, userOperation } = decodeReplayableOperation({
    account,
    chainId: chainId ?? (await getAction(client, getChainId, "getChainId")({})),
    fail,
    transaction,
    userOperationHash: event.args.userOpHash
  })
  if (foreign)
    return fail(
      `The replayable operation at nonce ${userOperation.nonce} isn't a change of the account.`
    )
  return { success: event.args.success, userOperation }
}

/**
 * The account's changes a chain's EntryPoint ran, in the order it ran them,
 * each read back from its `handleOps` calldata: its root's replayable
 * operations and its recovery and device permissions' rotations. Another
 * key holder's replayable operation (an app's or an agent's) is left out.
 * Read whole or not at all (`SliceWalletRotationHistoryError`): every
 * window must be read, an account with code must have a deployment to
 * start from, and the EntryPoint's nonces must count exactly what was read
 * (each operation, and each burn an operation that ran made) on every
 * rotation key in `keys` or the history.
 */
export const readSliceWalletChainRotations = async (parameters: {
  account: Address
  /** For errors; the client's chain. */
  chainId?: number
  client: SliceWalletPublicClient
  /** Rotation keys to count even when no operation on them was read. */
  keys?: readonly bigint[]
}): Promise<SliceWalletReplayableUserOperation[]> =>
  (await readChainHistory(parameters)).operations

const readChainHistory = async ({
  account,
  chainId,
  client,
  keys = []
}: {
  account: Address
  chainId?: number
  client: SliceWalletPublicClient
  keys?: readonly bigint[]
}) => {
  const fail = (message: string) => {
    throw new SliceWalletRotationHistoryError(message, chainId)
  }
  let knownChainId = chainId
  const chainIdOf = async () => {
    knownChainId ??= await getAction(client, getChainId, "getChainId")({})
    return knownChainId
  }
  const [code, deployment] = await Promise.all([
    getAction(client, getCode, "getCode")({ address: account }),
    findSliceWalletAccountDeployment({ account, client })
  ])
  const deployed = code !== undefined && code !== "0x"
  if (!deployed) {
    // No code: nothing ever ran, unless a nonce says otherwise.
    const counts = new Map<bigint, bigint>()
    await assertNonces({ account, client, counts, fail, keys })
    return { counts, operations: [] }
  }
  if (deployment === null)
    return fail(
      "The account has code but no deployment to read its history from."
    )
  // The head as it is now, never a cached one: a history read right after a
  // send must reach the block that included it.
  const head = await getAction(
    client,
    getBlockNumber,
    "getBlockNumber"
  )({ cacheTime: 0 })
  // Window by window, each within the relay's bound; any failure fails all.
  const windows: { fromBlock: bigint; toBlock: bigint }[] = []
  for (
    let from = deployment.blockNumber;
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
        isKernelReplayableValidationMode(
          decodeKernelNonce(args.nonce).validationMode
        )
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
  const counts = new Map<bigint, bigint>()
  const count = (key: bigint) => counts.set(key, (counts.get(key) ?? 0n) + 1n)
  for (const event of replayable) {
    if (event.transactionHash === null || event.blockNumber === null)
      return fail("A replayable operation isn't mined yet.")
    const transaction = await getAction(
      client,
      getTransaction,
      "getTransaction"
    )({ hash: event.transactionHash })
    const { foreign, userOperation: operation } = decodeReplayableOperation({
      account,
      chainId: await chainIdOf(),
      fail,
      transaction,
      userOperationHash: event.args.userOpHash as Hex
    })
    // Another key holder's operation: not the account's history.
    if (foreign) continue
    operations.push(operation)
    count(splitKernelNonce(operation.nonce).key)
    // A burn moves its key only when the operation's calls ran.
    if (event.args.success === true)
      for (const burned of getSliceWalletRotationEntryBurns({
        callData: operation.callData,
        nonce: operation.nonce,
        operations: []
      }))
        count(burned)
  }
  await assertNonces({ account, client, counts, fail, keys })
  return { counts, operations }
}

/**
 * Every rotation key's EntryPoint sequence equals what was read on it: one
 * past it means an operation or burn that wasn't read.
 */
const assertNonces = async ({
  account,
  client,
  counts,
  fail,
  keys
}: {
  account: Address
  client: SliceWalletPublicClient
  counts: ReadonlyMap<bigint, bigint>
  fail: (message: string) => never
  keys: readonly bigint[]
}) => {
  const checked = [...new Set([...keys, ...counts.keys()])]
  const sequences = await Promise.all(
    checked.map(
      async (key) =>
        splitKernelNonce(
          await getKernelEntryPointNonce({ account, client, key })
        ).sequence
    )
  )
  checked.forEach((key, index) => {
    const read = counts.get(key) ?? 0n
    if (sequences[index] !== read)
      fail(
        `The EntryPoint counts ${sequences[index]} operations on a rotation key where ${read} were read.`
      )
  })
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
  anchorChainIds = [],
  chains,
  creation,
  groupOf,
  journal = []
}: {
  account: Address
  anchorChainIds?: readonly number[]
  chains: readonly {
    chainId: number
    client: SliceWalletPublicClient
  }[]
  creation: SliceWalletAccountCreation
  groupOf?: (chainId: number) => string
  journal?: readonly SliceWalletRotationEntry[]
}) => {
  // The keys any history should be counted on: the root's rotation key and
  // the journal's, then any key some chain's history shows.
  const baseKeys = [
    ...new Set([
      getKernelReplayableRootNonceKey(),
      ...journal.map(({ nonce }) => splitKernelNonce(nonce).key)
    ])
  ]
  const reads = await Promise.all(
    chains.map(async ({ chainId, client }) => {
      try {
        return {
          chainId,
          client,
          ...(await readChainHistory({
            account,
            chainId,
            client,
            keys: baseKeys
          }))
        }
      } catch (error) {
        return { chainId, error }
      }
    })
  )
  const keys = [
    ...new Set([
      ...baseKeys,
      ...reads.flatMap((read) =>
        "counts" in read ? [...read.counts.keys()] : []
      )
    ])
  ]
  // A key another chain shows must count exactly on this one too.
  const checked = await Promise.all(
    reads.map(async (read) => {
      if (!("counts" in read)) return read
      try {
        await assertNonces({
          account,
          client: read.client,
          counts: read.counts,
          fail: (message) => {
            throw new SliceWalletRotationHistoryError(message, read.chainId)
          },
          keys
        })
        return read
      } catch (error) {
        return { chainId: read.chainId, error }
      }
    })
  )
  const unreadable = checked.flatMap((read) =>
    "error" in read
      ? [
          {
            chainId: read.chainId,
            reason:
              read.error instanceof Error
                ? read.error.message
                : String(read.error)
          }
        ]
      : []
  )
  // An anchor read in part can't anchor anything.
  const unreadableAnchor = unreadable.find(({ chainId }) =>
    anchorChainIds.includes(chainId)
  )
  if (unreadableAnchor !== undefined)
    throw new SliceWalletRotationHistoryError(
      `The account's history on chain ${unreadableAnchor.chainId} can't be read whole: ${unreadableAnchor.reason}`,
      unreadableAnchor.chainId
    )
  const histories = checked.flatMap((read) =>
    "operations" in read
      ? [{ chainId: read.chainId, operations: read.operations }]
      : []
  )
  return {
    ...resolveSliceWalletRotationLog({
      account,
      anchorChainIds,
      creation,
      ...(groupOf === undefined ? {} : { groupOf }),
      histories,
      journal
    }),
    histories,
    unreadable
  }
}
