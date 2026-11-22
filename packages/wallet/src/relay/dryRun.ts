import { type Address, type Hex, isAddressEqual } from "viem"
import { entryPoint09Address } from "viem/account-abstraction"
import type { SliceWalletAccountTargetUserOperation } from "../protocol/index"
import type { SliceWalletPublicClient } from "../types/account"
import type {
  SliceWalletRelayBatchRefusal,
  SliceWalletRelayWorth,
  SliceWalletUserOperationEvent
} from "../types/relay"
import {
  encodeSliceWalletHandleOps,
  getSliceWalletRelayL1Gas,
  getSliceWalletRelayOperationBatchGas,
  getSliceWalletRelayOperationHash,
  getSliceWalletRelayWorth,
  readSliceWalletHandleOpsFailure,
  readSliceWalletUserOperationEvents
} from "./batch"
import { chargesSliceWalletRelayL1Gas } from "./dataFee"
import {
  readSliceWalletRelaySimulatedGas,
  simulateSliceWalletRelayCalls
} from "./simulateCalls"

/**
 * The gas a batch's `handleOps` is sent with: each operation's signed
 * verification and call gas and EntryPoint's overhead, and on a chain that
 * takes its data's cost on Ethereum out of the gas limit, `l1Gas` with room
 * (`getSliceWalletRelayL1Gas`; 0 elsewhere). `batchGas` bounds the first
 * part alone.
 */
export const getSliceWalletRelayBatchGasLimit = ({
  l1Gas,
  userOperations
}: {
  /** The chain's gas for the batch's data (`readSliceWalletRelayDataFee`). */
  l1Gas: bigint
  userOperations: readonly SliceWalletAccountTargetUserOperation[]
}) =>
  userOperations.reduce(
    (sum, userOperation) =>
      sum + getSliceWalletRelayOperationBatchGas(userOperation),
    getSliceWalletRelayL1Gas(l1Gas)
  )

/**
 * One `handleOps` of `userOperations` run on the chain as it stands, as the
 * transaction a node would run, without sending it
 * (`simulateSliceWalletRelayCalls`, from `beneficiary`: EntryPoint takes
 * `handleOps` from no contract), with the gas it executes with once mined.
 * Answers the gas the transaction used and each operation's
 * `UserOperationEvent`, or, when it reverted, the operation EntryPoint
 * refused (`readSliceWalletHandleOpsFailure`; null for a revert that names
 * none). A reverted call's bytes are its `returnData`, or, where a node
 * answers none there (Anvil and geth answer `0x`), its error's `data`.
 */
const simulateBatch = async ({
  beneficiary,
  chainId,
  client,
  userOperations
}: {
  beneficiary: Address
  chainId: number
  client: SliceWalletPublicClient
  userOperations: readonly SliceWalletAccountTargetUserOperation[]
}): Promise<
  | {
      data: Hex
      events: SliceWalletUserOperationEvent[]
      gasUsed: bigint
      ok: true
    }
  | { failure: { code: string; index: number } | null; ok: false }
> => {
  const data = encodeSliceWalletHandleOps({ beneficiary, userOperations })
  const [result] = await simulateSliceWalletRelayCalls({
    calls: [
      {
        data,
        from: beneficiary,
        gas: getSliceWalletRelayBatchGasLimit({ l1Gas: 0n, userOperations }),
        to: entryPoint09Address
      }
    ],
    chainId,
    client
  })
  if (result === undefined)
    throw new Error(`Chain ${chainId} answered another simulation.`)
  if (result.status !== "0x1") {
    const revert =
      result.returnData !== undefined && result.returnData !== "0x"
        ? result.returnData
        : result.error?.data !== undefined &&
            /^0x[0-9a-f]*$/i.test(result.error.data)
          ? result.error.data
          : undefined
    return {
      failure:
        revert === undefined ? null : readSliceWalletHandleOpsFailure(revert),
      ok: false
    }
  }
  return {
    data,
    events: readSliceWalletUserOperationEvents(result.logs ?? []),
    gasUsed: readSliceWalletRelaySimulatedGas(chainId, result),
    ok: true
  }
}

/** An operation a batch's dry run is asked about. */
type DryRunOperation = {
  /** Whether it pays the relayer back: then it is checked for worth. */
  repaid: boolean
  userOperation: SliceWalletAccountTargetUserOperation
}

/**
 * `operations` without `leaving` and the operations of its account behind
 * it, which go only after it.
 */
const without = <Operation extends DryRunOperation>(
  operations: readonly Operation[],
  leaving: Operation
) => {
  const at = operations.indexOf(leaving)
  return operations.filter(
    (operation, index) =>
      index < at ||
      (index > at &&
        !isAddressEqual(
          operation.userOperation.sender,
          leaving.userOperation.sender
        ))
  )
}

/**
 * The batch the relayer may sign, from the operations it was cut with, by
 * running it before anything is signed, with the gas it executes with once
 * mined:
 *
 * - an operation EntryPoint refuses (`FailedOp`) leaves the batch with its
 *   AA code, and the rest run again. Behind an operation of its account in
 *   the batch, it may validate only once that one ran (signed by a passkey
 *   it adds): it leaves for the next batch instead, failing nothing;
 * - an operation whose calls revert leaves it too (`calls_reverted`): the
 *   account would pay for nothing;
 * - with `price`, a batch of operations that pay the relayer back is kept
 *   only while their repayments cover its cost (`getSliceWalletRelayWorth`,
 *   with `readDataFee`'s fee for its data): until they do, the operation
 *   repaying least for each gas unit leaves (`fee_below_cost`).
 *
 * A batch that reverts naming no operation runs its head alone, the rest
 * left for the next batch (neither kept nor dropped); a head that reverts
 * alone, or an operation that ran with no event, leaves as
 * `validation_failed`. Whatever leaves takes its account's operations
 * behind it out too, left for the next batch: they go only after it. Every
 * run that sends nothing leaves the batch at least one operation shorter,
 * so it runs at most once for each operation.
 *
 * The batch kept is answered with the gas limit it is sent with
 * (`getSliceWalletRelayBatchGasLimit`): `readDataFee` is asked for its
 * data's gas where the chain takes it out of the gas limit
 * (`chargesSliceWalletRelayL1Gas`), once a run, and its answer serves the
 * worth check too. Throws only for a node that doesn't answer: nothing is
 * signed then.
 */
export const dryRunSliceWalletRelayBatch = async <
  Operation extends DryRunOperation
>({
  beneficiary,
  chainId,
  client,
  operations,
  price,
  readDataFee = async () => ({ feeWei: 0n, l1Gas: 0n })
}: {
  beneficiary: Address
  chainId: number
  client: SliceWalletPublicClient
  operations: readonly Operation[]
  /** The relayer's fees now, and the next block's base fee. */
  price?: {
    baseFeePerGas: bigint
    maxFeePerGas: bigint
    maxPriorityFeePerGas: bigint
  }
  /** The chain's fee and gas for a transaction of these call data. */
  readDataFee?: (data: Hex) => Promise<{ feeWei: bigint; l1Gas: bigint }>
}): Promise<{
  data: Hex | null
  dropped: { operation: Operation; refusal: SliceWalletRelayBatchRefusal }[]
  /** The gas limit the batch is sent with; 0 when nothing is kept. */
  gasLimit: bigint
  gasUsed: bigint
  kept: { event: SliceWalletUserOperationEvent; operation: Operation }[]
  worth: SliceWalletRelayWorth | null
}> => {
  const dropped: {
    operation: Operation
    refusal: SliceWalletRelayBatchRefusal
  }[] = []
  let current = [...operations]
  for (let run = 0; run < operations.length; run += 1) {
    if (current.length === 0) break
    const simulated = await simulateBatch({
      beneficiary,
      chainId,
      client,
      userOperations: current.map(({ userOperation }) => userOperation)
    })
    if (!simulated.ok) {
      const { failure } = simulated
      const offender = failure === null ? undefined : current[failure.index]
      if (offender !== undefined && failure !== null) {
        const behind = current
          .slice(0, failure.index)
          .some(({ userOperation }) =>
            isAddressEqual(userOperation.sender, offender.userOperation.sender)
          )
        if (!behind)
          dropped.push({
            operation: offender,
            refusal: { code: failure.code, reason: "validation_failed" }
          })
        current = without(current, offender)
        continue
      }
      // The batch reverted naming no operation: its head runs alone, and
      // the rest wait for the next batch. A head that reverts alone fails.
      const [head] = current
      if (head === undefined) break
      if (current.length > 1) {
        current = [head]
        continue
      }
      dropped.push({
        operation: head,
        refusal: { code: "reverted", reason: "validation_failed" }
      })
      current = []
      continue
    }
    const kept = current.map((operation) => {
      const hash = getSliceWalletRelayOperationHash({
        chainId,
        userOperation: operation.userOperation
      }).toLowerCase()
      const event = simulated.events.find(
        ({ userOperationHash }) => userOperationHash.toLowerCase() === hash
      )
      return { event, operation }
    })
    // An operation that ran with no event of its own is no operation the
    // relayer can account for: it leaves as EntryPoint refused it.
    const unaccounted = kept.filter(({ event }) => event === undefined)
    if (unaccounted.length > 0) {
      for (const { operation } of unaccounted) {
        if (!current.includes(operation)) continue
        dropped.push({
          operation,
          refusal: { code: "no_event", reason: "validation_failed" }
        })
        current = without(current, operation)
      }
      continue
    }
    const accounted = kept.flatMap(({ event, operation }) =>
      event === undefined ? [] : [{ event, operation }]
    )
    const reverted = accounted.filter(({ event }) => !event.success)
    if (reverted.length > 0) {
      for (const { operation } of reverted) {
        if (!current.includes(operation)) continue
        dropped.push({ operation, refusal: { reason: "calls_reverted" } })
        current = without(current, operation)
      }
      continue
    }
    const worthy = price !== undefined && current.every(({ repaid }) => repaid)
    const dataFee =
      worthy || chargesSliceWalletRelayL1Gas(chainId)
        ? await readDataFee(simulated.data)
        : { feeWei: 0n, l1Gas: 0n }
    const sent = {
      data: simulated.data,
      dropped,
      gasLimit: getSliceWalletRelayBatchGasLimit({
        l1Gas: dataFee.l1Gas,
        userOperations: current.map(({ userOperation }) => userOperation)
      }),
      gasUsed: simulated.gasUsed,
      kept: accounted
    }
    if (!worthy) return { ...sent, worth: null }
    const worth = getSliceWalletRelayWorth({
      baseFeePerGas: price.baseFeePerGas,
      dataFeeWei: dataFee.feeWei,
      operations: accounted.map(({ event, operation }) => ({
        actualGasUsed: event.actualGasUsed,
        maxFeePerGas: operation.userOperation.maxFeePerGas,
        maxPriorityFeePerGas: operation.userOperation.maxPriorityFeePerGas
      })),
      transaction: { gasUsed: simulated.gasUsed, ...price }
    })
    if (worth.covered) return { ...sent, worth }
    // The operation repaying least for each gas unit it was charged; the
    // later one on a tie.
    let lowest = 0
    for (const [index, { event }] of accounted.entries()) {
      const best = accounted[lowest]
      if (best === undefined) break
      const repaid = worth.repaidWei[index] ?? 0n
      const least = worth.repaidWei[lowest] ?? 0n
      if (
        repaid * best.event.actualGasUsed <=
        least * (event.actualGasUsed === 0n ? 1n : event.actualGasUsed)
      )
        lowest = index
    }
    const leaving = accounted[lowest]?.operation
    if (leaving === undefined) break
    dropped.push({ operation: leaving, refusal: { reason: "fee_below_cost" } })
    current = without(current, leaving)
  }
  return {
    data: null,
    dropped,
    gasLimit: 0n,
    gasUsed: 0n,
    kept: [],
    worth: null
  }
}
