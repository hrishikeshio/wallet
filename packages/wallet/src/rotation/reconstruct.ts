import {
  type Address,
  decodeFunctionData,
  getAbiItem,
  type Hex,
  hashTypedData,
  hexToBigInt,
  isAddressEqual,
  slice,
  toHex,
  zeroAddress
} from "viem"
import { entryPoint09Abi, entryPoint09Address } from "viem/account-abstraction"
import {
  getBlock,
  getBlockNumber,
  getChainId,
  getCode,
  getLogs,
  getTransaction,
  readContract
} from "viem/actions"
import { getAction } from "viem/utils"
import { sliceWalletKernelAddresses } from "../protocol/constants"
import { isAcceptedSliceRotationUserOperation } from "../protocol/execution/utils/sliceUserOperationPolicy"
import {
  decodeKernelNonce,
  getKernelEntryPointNonce,
  getKernelPermissionValidationId,
  getKernelReplayableRootNonceKey,
  isKernelReplayableValidationMode,
  kernelValidationInfoAbi,
  kernelValidationType,
  splitKernelNonce
} from "../protocol/kernel"
import { sliceWalletRotationLogBlockSpan } from "../rpc/recoveryRpc"
import type { SliceWalletPublicClient } from "../types/account"
import type {
  SliceWalletAccountCreation,
  SliceWalletChainRotationHistory,
  SliceWalletReplayableUserOperation,
  SliceWalletRotationCheckpointOperation,
  SliceWalletRotationCheckpoints,
  SliceWalletRotationEntry,
  SliceWalletRotationLog
} from "../types/rotation"
import { findSliceWalletAccountDeployment } from "./creation"
import { SliceWalletRotationHistoryError } from "./errors"
import {
  getSliceWalletChangeInstallKeys,
  getSliceWalletCreationInstallKeys,
  SliceWalletUnreadableInstallError
} from "./installs"
import {
  appendSliceWalletRotationEntry,
  assertSliceWalletRotationLog,
  getSliceWalletRotationEntryBurns,
  mergeSliceWalletRotationLogs
} from "./log"
import {
  getSliceWalletRotationGroup,
  isSliceWalletChangeCallData
} from "./operation"

const userOperationEvent = getAbiItem({
  abi: entryPoint09Abi,
  name: "UserOperationEvent"
})

const unpack = (packed: Hex) => ({
  high: hexToBigInt(slice(packed, 0, 16)),
  low: hexToBigInt(slice(packed, 16, 32))
})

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
 * The replayable operation a transaction ran, bound to its event, and
 * whether every chain could run it (`portable`: no deployment, no
 * paymaster, whose bytes differ by chain).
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
}): {
  portable: boolean
  userOperation: SliceWalletReplayableUserOperation
} => {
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
  return {
    portable: op.initCode === "0x" && op.paymasterAndData === "0x",
    userOperation
  }
}

/**
 * Whether a replayable operation's key is positively another permission's:
 * an app's or an agent's, read from the chain where it ran, as Kernel held
 * it once the operation's block was done (at the chain head when the node
 * keeps no history). Such a permission is scoped by CallPolicy, never Sudo,
 * and isn't recovery's guardian signer: it can't change the account. Any
 * key this doesn't prove foreign is the account's.
 */
const isForeignPermission = async ({
  account,
  blockNumber,
  client,
  nonce
}: {
  account: Address
  blockNumber: bigint
  client: SliceWalletPublicClient
  nonce: bigint
}) => {
  const { permissionId, validationType } = decodeKernelNonce(nonce)
  if (
    validationType !== kernelValidationType.permission ||
    permissionId === undefined
  )
    return false
  const read = (at?: bigint) =>
    getAction(
      client,
      readContract,
      "readContract"
    )({
      abi: kernelValidationInfoAbi,
      address: account,
      args: [getKernelPermissionValidationId(permissionId)],
      ...(at === undefined ? {} : { blockNumber: at }),
      functionName: "validationInfo"
    })
  const info = await read(blockNumber)
    .catch(() => read())
    .catch(() => null)
  return (
    info?.installed &&
    info.policies.some((policy) =>
      isAddressEqual(policy, sliceWalletKernelAddresses.callPolicy)
    ) &&
    !info.policies.some((policy) =>
      isAddressEqual(policy, sliceWalletKernelAddresses.sudoPolicy)
    ) &&
    !isAddressEqual(info.signer, zeroAddress) &&
    !isAddressEqual(info.signer, sliceWalletKernelAddresses.weightedEcdsaSigner)
  )
}

/**
 * Whether an operation on one of the account's change keys is a change it
 * may be. Every chain can run it, and:
 * - on the root's key, it ends with the account's record of its own nonce,
 *   once, whatever its holder signs before that;
 * - on a device's or a recovery's key, Slice's rotation admission accepts
 *   it: a device's change, which ends with its record too, or the guardians'
 *   proposal and execution, which have no room for one.
 */
const isAccountChange = ({
  chainId,
  portable,
  userOperation
}: {
  chainId: number
  portable: boolean
  userOperation: SliceWalletReplayableUserOperation
}) =>
  portable &&
  (splitKernelNonce(userOperation.nonce).key ===
  getKernelReplayableRootNonceKey()
    ? isSliceWalletChangeCallData(userOperation)
    : isAcceptedSliceRotationUserOperation({
        chainId,
        userOperation: {
          callData: userOperation.callData,
          nonce: toHex(userOperation.nonce),
          sender: userOperation.sender
        }
      }))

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
  /** This device's checkpoints: a read starts after one when it can. */
  checkpoints?: SliceWalletRotationCheckpoints
  client: SliceWalletPublicClient
  /** How the account was created: the change keys it installs. */
  creation?: SliceWalletAccountCreation
  /** Rotation keys to count even when no operation on them was read. */
  keys?: readonly bigint[]
}): Promise<SliceWalletReplayableUserOperation[]> =>
  (await readChainHistory(parameters)).operations

/** A checkpoint the chain's nonces don't bear out: it is dropped. */
class SliceWalletStaleCheckpointError extends Error {}

const readChainHistory = async ({
  account,
  chainId,
  checkpoints,
  client,
  creation,
  keys = []
}: {
  account: Address
  chainId?: number
  checkpoints?: SliceWalletRotationCheckpoints
  client: SliceWalletPublicClient
  creation?: SliceWalletAccountCreation
  keys?: readonly bigint[]
}) => {
  const fail = (message: string) => {
    throw new SliceWalletRotationHistoryError(message, chainId)
  }
  /** Installs read strictly: one the reader can't account for fails it. */
  const readInstalls = (read: () => bigint[]) => {
    try {
      return read()
    } catch (error) {
      if (error instanceof SliceWalletUnreadableInstallError)
        return fail(error.message)
      throw error
    }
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
  // The keys that change the account: its root's, every key `keys` names,
  // and every key its creation installs; each change that runs adds those it
  // installs. An operation on any of them is part of the history, and must
  // be a change every chain can run. A key outside them is the account's
  // too, unless the chain proves it an app's or an agent's.
  const baseKeys = [
    getKernelReplayableRootNonceKey(),
    ...keys,
    ...(creation === undefined
      ? []
      : readInstalls(() => getSliceWalletCreationInstallKeys(creation)))
  ]
  const deployed = code !== undefined && code !== "0x"
  if (!deployed) {
    // No code: nothing ever ran, unless a nonce says otherwise.
    const changeKeys = new Set(baseKeys)
    const counts = new Map<bigint, bigint>()
    await assertNonces({ account, client, counts, fail, keys: [...changeKeys] })
    return { changeKeys, counts, operations: [] }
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

  /** Every replayable operation of the account from `fromBlock` on, in order. */
  const scan = async (fromBlock: bigint) => {
    // Window by window, each within the relay's bound; any failure fails all.
    const windows: { fromBlock: bigint; toBlock: bigint }[] = []
    for (
      let from = fromBlock;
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
    )
      .flat()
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
    const scanned: (SliceWalletRotationCheckpointOperation & {
      portable: boolean
    })[] = []
    for (const event of events) {
      if (event.transactionHash === null || event.blockNumber === null)
        return fail("A replayable operation isn't mined yet.")
      const transaction = await getAction(
        client,
        getTransaction,
        "getTransaction"
      )({ hash: event.transactionHash })
      const { portable, userOperation } = decodeReplayableOperation({
        account,
        chainId: await chainIdOf(),
        fail,
        transaction,
        userOperationHash: event.args.userOpHash as Hex
      })
      scanned.push({
        blockNumber: event.blockNumber,
        portable,
        success: event.args.success === true,
        userOperation
      })
    }
    return scanned
  }

  /**
   * The history from what this device verified before (`saved`) and what
   * the chain ran since (`scanned`), cross-checked against EntryPoint's
   * nonces on every change key; `onMismatch` decides what a mismatch means.
   */
  const assemble = async (
    saved: readonly SliceWalletRotationCheckpointOperation[],
    scanned: Awaited<ReturnType<typeof scan>>,
    onMismatch: (message: string) => never
  ) => {
    const changeKeys = new Set(baseKeys)
    const history: SliceWalletRotationCheckpointOperation[] = []
    const counts = new Map<bigint, bigint>()
    const count = (key: bigint) => counts.set(key, (counts.get(key) ?? 0n) + 1n)
    const accept = (operation: SliceWalletRotationCheckpointOperation) => {
      const { success, userOperation } = operation
      changeKeys.add(splitKernelNonce(userOperation.nonce).key)
      history.push(operation)
      count(splitKernelNonce(userOperation.nonce).key)
      if (!success) return
      // What a change installs signs for the account from then on, and its
      // burns move their keys: only when its calls ran.
      for (const installed of readInstalls(() =>
        getSliceWalletChangeInstallKeys(userOperation)
      ))
        changeKeys.add(installed)
      for (const burned of getSliceWalletRotationEntryBurns({
        callData: userOperation.callData,
        nonce: userOperation.nonce,
        operations: []
      }))
        count(burned)
    }
    for (const operation of saved) accept(operation)
    for (const { portable, ...operation } of scanned) {
      const { userOperation } = operation
      const key = splitKernelNonce(userOperation.nonce).key
      // Another permission's own operation (an app's or an agent's key): not
      // the account's history.
      if (
        !changeKeys.has(key) &&
        (await isForeignPermission({
          account,
          blockNumber: operation.blockNumber,
          client,
          nonce: userOperation.nonce
        }))
      )
        continue
      if (
        !isAccountChange({
          chainId: await chainIdOf(),
          portable,
          userOperation
        })
      )
        return fail(
          `The operation at nonce ${userOperation.nonce} (key ${toHex(key)}) is the account's, but isn't a change every chain can run.`
        )
      accept(operation)
    }
    // Every change key is cross-checked, whether or not anything ran on it.
    await assertNonces({
      account,
      client,
      counts,
      fail: onMismatch,
      keys: [...changeKeys]
    })
    return { changeKeys, counts, history }
  }

  // Only the blocks after what this device verified before, when it has a
  // checkpoint here; one the chain's nonces don't bear out is dropped for a
  // whole read, never failed on.
  const checkpointChainId = checkpoints === undefined ? null : await chainIdOf()
  const checkpoint =
    checkpointChainId === null
      ? null
      : (checkpoints?.read(checkpointChainId) ?? null)
  let assembled: Awaited<ReturnType<typeof assemble>> | null = null
  if (checkpoint !== null && checkpoint.blockNumber <= head) {
    const from = checkpoint.blockNumber + 1n
    try {
      assembled = await assemble(
        checkpoint.operations,
        await scan(
          from > deployment.blockNumber ? from : deployment.blockNumber
        ),
        (message) => {
          throw new SliceWalletStaleCheckpointError(message)
        }
      )
    } catch (error) {
      if (!(error instanceof SliceWalletStaleCheckpointError)) throw error
    }
  }
  if (assembled === null) {
    if (checkpoint !== null && checkpointChainId !== null)
      checkpoints?.discard(checkpointChainId)
    assembled = await assemble([], await scan(deployment.blockNumber), fail)
  }
  // What is final now starts the next read: finalized blocks never
  // reorganize, so what they hold stays the chain's history.
  if (checkpoints !== undefined && checkpointChainId !== null) {
    const finalized = await getAction(
      client,
      getBlock,
      "getBlock"
    )({ blockTag: "finalized" })
      .then(({ number }) => number)
      .catch(() => null)
    if (finalized !== null && finalized <= head)
      checkpoints.write({
        blockNumber: finalized,
        chainId: checkpointChainId,
        operations: assembled.history.filter(
          ({ blockNumber }) => blockNumber <= finalized
        )
      })
  }
  return {
    changeKeys: assembled.changeKeys,
    counts: assembled.counts,
    operations: assembled.history.map(({ userOperation }) => userOperation)
  }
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
  checkpoints,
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
  /** This device's checkpoints: each chain's read starts after its own. */
  checkpoints?: SliceWalletRotationCheckpoints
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
            ...(checkpoints === undefined ? {} : { checkpoints }),
            client,
            creation,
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
        "counts" in read ? [...read.counts.keys(), ...read.changeKeys] : []
      )
    ])
  ]
  // A key another chain shows, or can change the account with, must count
  // exactly on this one too.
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
