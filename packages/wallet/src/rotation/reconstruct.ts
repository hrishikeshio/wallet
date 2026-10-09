import {
  type Address,
  type BlockNumber,
  type BlockTag,
  decodeFunctionData,
  getAbiItem,
  type Hex,
  hexToBigInt,
  isAddressEqual,
  slice
} from "viem"
import { entryPoint09Abi, entryPoint09Address } from "viem/account-abstraction"
import { getLogs, getTransaction } from "viem/actions"
import { getAction } from "viem/utils"
import { decodeKernelNonce, kernelValidationMode } from "../protocol/kernel"
import type { SliceWalletPublicClient } from "../types/account"
import type {
  SliceWalletAccountCreation,
  SliceWalletReplayableUserOperation,
  SliceWalletRotationEntry,
  SliceWalletRotationLog
} from "../types/rotation"
import { mergeSliceWalletRotationLogs } from "./log"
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
  fromBlock = "earliest"
}: {
  account: Address
  client: SliceWalletPublicClient
  fromBlock?: BlockNumber | BlockTag
}): Promise<SliceWalletReplayableUserOperation[]> => {
  const events = await getAction(
    client,
    getLogs,
    "getLogs"
  )({
    address: entryPoint09Address,
    args: { sender: account },
    event: userOperationEvent,
    fromBlock,
    toBlock: "latest"
  })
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
 * An account's rotation log rebuilt from chain data alone: every chain ran
 * its entries in log order, so each chain's replayable operations are a
 * prefix of the log, and their union, with each group's operation from a
 * chain of that group, is the log as far as any chain applied it. A chain
 * whose history disagrees with the others is reported, not merged.
 */
export const reconstructSliceWalletRotationLog = async ({
  account,
  chains,
  creation,
  groupOf = getSliceWalletRotationGroup
}: {
  account: Address
  chains: readonly {
    chainId: number
    client: SliceWalletPublicClient
    fromBlock?: BlockNumber | BlockTag
  }[]
  creation: SliceWalletAccountCreation
  groupOf?: (chainId: number) => string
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
  const candidates = histories
    .map(({ chainId, operations }) => ({
      chainId,
      log: {
        account,
        creation,
        entries: operations.map(
          (userOperation): SliceWalletRotationEntry => ({
            callData: userOperation.callData,
            nonce: userOperation.nonce,
            operations: [{ group: groupOf(chainId), userOperation }]
          })
        )
      } satisfies SliceWalletRotationLog
    }))
    // The longest history first: every other must be its prefix.
    .sort((left, right) => right.log.entries.length - left.log.entries.length)
  let log: SliceWalletRotationLog = { account, creation, entries: [] }
  const diverged: { chainId: number; reason: string }[] = []
  for (const candidate of candidates) {
    try {
      log = mergeSliceWalletRotationLogs(log, candidate.log)
    } catch (error) {
      diverged.push({
        chainId: candidate.chainId,
        reason: error instanceof Error ? error.message : String(error)
      })
    }
  }
  return { diverged, log }
}
