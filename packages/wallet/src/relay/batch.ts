import {
  type Address,
  decodeErrorResult,
  decodeEventLog,
  encodeFunctionData,
  type Hex,
  isAddressEqual,
  size
} from "viem"
import {
  entryPoint09Abi,
  entryPoint09Address,
  getUserOperationHash,
  toPackedUserOperation,
  type UserOperation
} from "viem/account-abstraction"
import { getSliceWalletExecutionSafetyEnvelope } from "../executionSafety"
import type { SliceWalletAccountTargetUserOperation } from "../protocol/index"
import type {
  SliceWalletRelayQueued,
  SliceWalletRelayWorth,
  SliceWalletUserOperationEvent
} from "../types/relay"
import { sliceWalletRelayLimits } from "./limits"

const padded = (bytes: number) => Math.ceil(bytes / 32) * 32

/**
 * An operation's bytes in a `handleOps` call: its offset in the array, its
 * nine head words, the length words of its four byte fields and its init
 * code (factory and its data), call data, paymaster fields and signature,
 * padded. What `preVerificationGas` is priced on.
 */
export const getSliceWalletRelayOperationSize = ({
  callData,
  factory,
  factoryData,
  paymaster,
  paymasterData,
  signature
}: Pick<
  SliceWalletAccountTargetUserOperation,
  | "callData"
  | "factory"
  | "factoryData"
  | "paymaster"
  | "paymasterData"
  | "signature"
>) =>
  32 +
  9 * 32 +
  4 * 32 +
  padded(factory == null ? 0 : 20 + size(factoryData ?? "0x")) +
  padded(size(callData)) +
  // The paymaster, its two gas limits (16 bytes each) and its data.
  padded(paymaster == null ? 0 : 52 + size(paymasterData ?? "0x")) +
  padded(size(signature))

/**
 * An operation as viem packs and hashes it: its deployment only with a
 * factory, a paymaster's fields only with a paymaster, each absent part of
 * either as empty.
 */
const toViemUserOperation = (
  userOperation: SliceWalletAccountTargetUserOperation
): UserOperation<"0.9"> => ({
  callData: userOperation.callData,
  callGasLimit: userOperation.callGasLimit,
  ...(userOperation.factory == null
    ? {}
    : {
        factory: userOperation.factory,
        factoryData: userOperation.factoryData ?? "0x"
      }),
  maxFeePerGas: userOperation.maxFeePerGas,
  maxPriorityFeePerGas: userOperation.maxPriorityFeePerGas,
  nonce: userOperation.nonce,
  ...(userOperation.paymaster == null
    ? {}
    : {
        paymaster: userOperation.paymaster,
        paymasterData: userOperation.paymasterData ?? "0x",
        paymasterPostOpGasLimit: userOperation.paymasterPostOpGasLimit ?? 0n,
        paymasterVerificationGasLimit:
          userOperation.paymasterVerificationGasLimit ?? 0n
      }),
  preVerificationGas: userOperation.preVerificationGas,
  sender: userOperation.sender,
  signature: userOperation.signature,
  verificationGasLimit: userOperation.verificationGasLimit
})

/**
 * An operation's EntryPoint hash on `chainId`, its deployment and
 * paymaster included: what its `UserOperationEvent` names. It leaves the
 * signature out.
 */
export const getSliceWalletRelayOperationHash = ({
  chainId,
  userOperation
}: {
  chainId: number
  userOperation: SliceWalletAccountTargetUserOperation
}) =>
  getUserOperationHash({
    chainId,
    entryPointAddress: entryPoint09Address,
    entryPointVersion: "0.9",
    userOperation: toViemUserOperation(userOperation)
  })

/**
 * The gas a batch counts an operation for: what EntryPoint wants on hand
 * to run it, its paymaster's limits included. Its execution alone: a
 * chain's gas for the transaction's data is on top
 * (`getSliceWalletRelayL1Gas`).
 */
export const getSliceWalletRelayOperationBatchGas = (
  userOperation: Pick<
    SliceWalletAccountTargetUserOperation,
    | "callGasLimit"
    | "paymasterPostOpGasLimit"
    | "paymasterVerificationGasLimit"
    | "verificationGasLimit"
  >
) =>
  userOperation.verificationGasLimit +
  userOperation.callGasLimit +
  (userOperation.paymasterVerificationGasLimit ?? 0n) +
  (userOperation.paymasterPostOpGasLimit ?? 0n) +
  sliceWalletRelayLimits.operationOverheadGas

/**
 * The gas a transaction is sent with, beside what it executes, for a chain
 * that takes the cost of its data on Ethereum out of its gas limit before
 * it runs (Arbitrum; `readSliceWalletRelayDataFee`'s `l1Gas`, 0 elsewhere):
 * that gas and a quarter more (`sliceWalletRelayLimits.gasHeadroom`), for an
 * Ethereum price that rises before it is mined. No cap counts it: the caps
 * bound what the transaction executes.
 */
export const getSliceWalletRelayL1Gas = (l1Gas: bigint) => {
  const { denominator, numerator } = sliceWalletRelayLimits.gasHeadroom
  return (l1Gas * numerator + denominator - 1n) / denominator
}

/**
 * One `handleOps` of 1 to 8 operations, in order, with `beneficiary` as the
 * account EntryPoint repays. Each goes as signed, its deployment and its
 * paymaster packed where it has them.
 */
export const encodeSliceWalletHandleOps = ({
  beneficiary,
  userOperations
}: {
  beneficiary: Address
  userOperations: readonly SliceWalletAccountTargetUserOperation[]
}) => {
  if (
    userOperations.length === 0 ||
    userOperations.length > sliceWalletRelayLimits.batchOperations
  )
    throw new Error("A batch holds one to eight operations.")
  return encodeFunctionData({
    abi: entryPoint09Abi,
    args: [
      userOperations.map((userOperation) =>
        toPackedUserOperation(toViemUserOperation(userOperation))
      ),
      beneficiary
    ],
    functionName: "handleOps"
  })
}

/**
 * Every `UserOperationEvent` among a transaction's or a simulation's logs,
 * in their order: EntryPoint's alone, any other log or event left out.
 */
export const readSliceWalletUserOperationEvents = (
  logs: readonly { address: Address; data: Hex; topics: readonly Hex[] }[]
): SliceWalletUserOperationEvent[] =>
  logs.flatMap((log) => {
    if (!isAddressEqual(log.address, entryPoint09Address)) return []
    const [topic, ...topics] = log.topics
    if (topic === undefined) return []
    try {
      const event = decodeEventLog({
        abi: entryPoint09Abi,
        data: log.data,
        topics: [topic, ...topics]
      })
      if (event.eventName !== "UserOperationEvent") return []
      return [
        {
          actualGasCost: event.args.actualGasCost,
          actualGasUsed: event.args.actualGasUsed,
          nonce: event.args.nonce,
          sender: event.args.sender,
          success: event.args.success,
          userOperationHash: event.args.userOpHash
        }
      ]
    } catch {
      // A log of EntryPoint's that is no such event.
      return []
    }
  })

/**
 * The operation `handleOps` refused, from its revert data: its index in the
 * batch and the AA code EntryPoint gave (`FailedOp`, `FailedOpWithRevert`).
 * Null for any other revert: the batch failed for a reason of its own.
 */
export const readSliceWalletHandleOpsFailure = (data: Hex) => {
  try {
    const error = decodeErrorResult({ abi: entryPoint09Abi, data })
    if (
      error.errorName !== "FailedOp" &&
      error.errorName !== "FailedOpWithRevert"
    )
      return null
    const [index, reason] = error.args
    // The AA code is the reason's first word.
    return { code: reason.replace(/ .*$/s, ""), index: Number(index) }
  } catch {
    return null
  }
}

/**
 * The next batch from a chain's queue, first queued first, as hashes:
 *
 * - only operations whose deployment was mined, and the operation before
 *   them included or ready too (`ready`);
 * - one a batch already carried (`carried`: its batch reverted on chain, or
 *   lost its nonce) alone: first in line it is the batch, behind it waits
 *   for its turn, so a batch that reverts costs no more than its own gas
 *   when its operations go again;
 * - an account's operations in their order: one goes only behind every
 *   operation of its account queued before it. They all validate before
 *   any runs, so one that validates only once those ran (signed by a
 *   passkey one of them adds) leaves the batch's dry run for the next
 *   (`dryRunSliceWalletRelayBatch`);
 * - operations that pay the relayer back, or ones that don't, never both:
 *   the first ready operation says which, and only a batch of the first
 *   is checked for worth;
 * - at most `batchOperations` and `batchGas`, and its gas at `maxFeePerGas`
 *   within the chain's `maxNativeCostWei`.
 *
 * An operation that doesn't fit waits for the next batch, and so do those
 * of its account behind it; one that fits no batch alone is never cut, and
 * its row expires.
 */
export const cutSliceWalletRelayBatch = ({
  chainId,
  maxFeePerGas,
  queue
}: {
  chainId: number
  /** The most the relayer pays for a gas unit of the batch. */
  maxFeePerGas: bigint
  /** The queue, first queued first. */
  queue: readonly SliceWalletRelayQueued[]
}): Hex[] => {
  const ceiling =
    getSliceWalletExecutionSafetyEnvelope(chainId).maxNativeCostWei
  const first = queue.find((operation) => operation.ready)
  if (first === undefined) return []
  // One a batch already carried: first in line it is the batch, and behind
  // it waits for its turn.
  const alone = first.carried === true
  // The accounts with an operation left out: those behind it wait too.
  const waiting = new Set<string>()
  const batch: Hex[] = []
  let gas = 0n
  for (const operation of queue) {
    if (batch.length >= sliceWalletRelayLimits.batchOperations) break
    const account = operation.account.toLowerCase()
    if (waiting.has(account)) continue
    const next = gas + operation.gas
    if (
      !operation.ready ||
      (alone ? operation !== first : operation.carried === true) ||
      operation.repaid !== first.repaid ||
      next > sliceWalletRelayLimits.batchGas ||
      next * maxFeePerGas > ceiling
    ) {
      waiting.add(account)
      continue
    }
    batch.push(operation.hash)
    gas = next
  }
  return batch
}

const least = (left: bigint, right: bigint) => (left < right ? left : right)

/**
 * What EntryPoint repays the relayer for a batch against what the batch
 * costs it, at the next block's base fee:
 *
 * - each operation repays `actualGasUsed` (its `UserOperationEvent` in the
 *   dry run) at `min(maxFeePerGas, baseFee + maxPriorityFeePerGas)`;
 * - the transaction costs its gas (the dry run's) at the relayer's own
 *   `min(maxFeePerGas, baseFee + tip)`, and the chain's fee for its data.
 *
 * `covered` when the repayments reach the cost. Pure arithmetic: the reads
 * are the caller's.
 */
export const getSliceWalletRelayWorth = ({
  baseFeePerGas,
  dataFeeWei,
  operations,
  transaction
}: {
  /** The base fee of the block the batch is sent for. */
  baseFeePerGas: bigint
  /** The chain's fee for the transaction's data; 0 where it has none. */
  dataFeeWei: bigint
  operations: readonly {
    actualGasUsed: bigint
    maxFeePerGas: bigint
    maxPriorityFeePerGas: bigint
  }[]
  transaction: {
    gasUsed: bigint
    maxFeePerGas: bigint
    maxPriorityFeePerGas: bigint
  }
}): SliceWalletRelayWorth => {
  const repaidWei = operations.map(
    ({ actualGasUsed, maxFeePerGas, maxPriorityFeePerGas }) =>
      actualGasUsed * least(maxFeePerGas, baseFeePerGas + maxPriorityFeePerGas)
  )
  const costWei =
    transaction.gasUsed *
      least(
        transaction.maxFeePerGas,
        baseFeePerGas + transaction.maxPriorityFeePerGas
      ) +
    dataFeeWei
  const repaid = repaidWei.reduce((sum, value) => sum + value, 0n)
  return {
    costWei,
    covered: repaid >= costWei,
    marginWei: repaid - costWei,
    repaidWei
  }
}
