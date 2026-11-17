import { type Address, type Hex, toHex } from "viem"
import { entryPoint09Address } from "viem/account-abstraction"
import { getSliceWalletReplayableEntryPointHash } from "../rotation/operation"
import type { SliceWalletPublicClient } from "../types/account"
import type {
  SliceWalletRelayBatchRefusal,
  SliceWalletRelayWorth,
  SliceWalletUserOperationEvent
} from "../types/relay"
import type { SliceWalletReplayableUserOperation } from "../types/rotation"
import {
  encodeSliceWalletHandleOps,
  getSliceWalletRelayOperationBatchGas,
  getSliceWalletRelayWorth,
  readSliceWalletHandleOpsFailure,
  readSliceWalletUserOperationEvents
} from "./batch"

type SimulatedCall = {
  gasUsed?: string
  logs?: readonly { address: Address; data: Hex; topics: readonly Hex[] }[]
  returnData?: Hex
  status?: Hex
}

/**
 * The gas a batch's `handleOps` is sent with, and simulated with: each
 * operation's signed verification and call gas and EntryPoint's overhead.
 */
export const getSliceWalletRelayBatchGasLimit = (
  userOperations: readonly SliceWalletReplayableUserOperation[]
) =>
  userOperations.reduce(
    (sum, userOperation) =>
      sum + getSliceWalletRelayOperationBatchGas(userOperation),
    0n
  )

/**
 * One `handleOps` of `userOperations` run on the chain as it stands, as the
 * transaction a node would run, without sending it: one `eth_simulateV1` at
 * `latest`, from `beneficiary` (EntryPoint takes `handleOps` from no
 * contract), with no validation of fees or balance. Answers the gas the
 * transaction used and each operation's `UserOperationEvent`, or, when it
 * reverted, the operation EntryPoint refused (`readSliceWalletHandleOpsFailure`;
 * null for a revert that names none).
 */
export const simulateSliceWalletRelayBatch = async ({
  beneficiary,
  chainId,
  client,
  userOperations
}: {
  beneficiary: Address
  chainId: number
  client: SliceWalletPublicClient
  userOperations: readonly SliceWalletReplayableUserOperation[]
}): Promise<
  | {
      data: Hex
      events: SliceWalletUserOperationEvent[]
      gasUsed: bigint
      ok: true
    }
  | { failure: { code: string; index: number } | null; ok: false }
> => {
  const data = encodeSliceWalletHandleOps({
    beneficiary,
    chainId,
    userOperations
  })
  const request = client.request as (parameters: {
    method: "eth_simulateV1"
    params: readonly unknown[]
  }) => Promise<unknown>
  const blocks = (await request({
    method: "eth_simulateV1",
    params: [
      {
        blockStateCalls: [
          {
            calls: [
              {
                data,
                from: beneficiary,
                gas: toHex(getSliceWalletRelayBatchGasLimit(userOperations)),
                to: entryPoint09Address
              }
            ]
          }
        ],
        validation: false
      },
      "latest"
    ]
  })) as readonly { calls?: readonly SimulatedCall[] }[] | null
  const [result] = blocks?.[0]?.calls ?? []
  if (blocks?.length !== 1 || result === undefined)
    throw new Error(`Chain ${chainId} answered another simulation.`)
  if (result.status !== "0x1")
    return {
      failure:
        result.returnData === undefined
          ? null
          : readSliceWalletHandleOpsFailure(result.returnData),
      ok: false
    }
  if (
    typeof result.gasUsed !== "string" ||
    !/^0x[0-9a-f]+$/i.test(result.gasUsed)
  )
    throw new Error(`Chain ${chainId} answered a call without its gas.`)
  return {
    data,
    events: readSliceWalletUserOperationEvents(result.logs ?? []),
    gasUsed: BigInt(result.gasUsed),
    ok: true
  }
}

/** An operation a batch's dry run is asked about. */
type DryRunOperation = {
  /** Whether it pays the relayer back: then it is checked for worth. */
  repaid: boolean
  userOperation: SliceWalletReplayableUserOperation
}

/**
 * The batch the relayer may sign, from the operations it was cut with, by
 * running it before anything is signed (`simulateSliceWalletRelayBatch`):
 *
 * - an operation EntryPoint refuses (`FailedOp`) leaves the batch with its
 *   AA code, and the rest run again;
 * - an operation whose calls revert leaves it too (`calls_reverted`): the
 *   account would pay for nothing;
 * - with `price`, a batch of operations that pay the relayer back is kept
 *   only while their repayments cover its cost (`getSliceWalletRelayWorth`,
 *   with `readDataFee` for the chain's fee for its data): until they do, the
 *   operation repaying least for each gas unit leaves (`fee_below_cost`).
 *
 * At most one run for each operation and one more. Throws when the batch
 * reverts and EntryPoint names no operation, or an operation has no event:
 * nothing is signed for a batch that can't be told apart.
 */
export const dryRunSliceWalletRelayBatch = async <
  Operation extends DryRunOperation
>({
  beneficiary,
  chainId,
  client,
  operations,
  price,
  readDataFee = async () => 0n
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
  /** The chain's fee for a transaction of these call data. */
  readDataFee?: (data: Hex) => Promise<bigint>
}): Promise<{
  data: Hex | null
  dropped: { operation: Operation; refusal: SliceWalletRelayBatchRefusal }[]
  gasUsed: bigint
  kept: { event: SliceWalletUserOperationEvent; operation: Operation }[]
  worth: SliceWalletRelayWorth | null
}> => {
  const dropped: {
    operation: Operation
    refusal: SliceWalletRelayBatchRefusal
  }[] = []
  let current = [...operations]
  for (let run = 0; run <= operations.length; run += 1) {
    if (current.length === 0) break
    const simulated = await simulateSliceWalletRelayBatch({
      beneficiary,
      chainId,
      client,
      userOperations: current.map(({ userOperation }) => userOperation)
    })
    if (!simulated.ok) {
      const offender =
        simulated.failure === null
          ? undefined
          : current[simulated.failure.index]
      if (offender === undefined || simulated.failure === null)
        throw new Error(`Chain ${chainId} reverted the batch as a whole.`)
      dropped.push({
        operation: offender,
        refusal: { code: simulated.failure.code, reason: "validation_failed" }
      })
      current = current.filter((operation) => operation !== offender)
      continue
    }
    const kept = current.map((operation) => {
      const hash = getSliceWalletReplayableEntryPointHash({
        chainId,
        userOperation: operation.userOperation
      }).toLowerCase()
      const event = simulated.events.find(
        ({ userOperationHash }) => userOperationHash.toLowerCase() === hash
      )
      if (event === undefined)
        throw new Error(`Chain ${chainId} ran an operation without its event.`)
      return { event, operation }
    })
    const reverted = kept.filter(({ event }) => !event.success)
    if (reverted.length > 0) {
      for (const { operation } of reverted)
        dropped.push({ operation, refusal: { reason: "calls_reverted" } })
      current = current.filter((operation) =>
        reverted.every((entry) => entry.operation !== operation)
      )
      continue
    }
    if (price === undefined || !current.every(({ repaid }) => repaid))
      return {
        data: simulated.data,
        dropped,
        gasUsed: simulated.gasUsed,
        kept,
        worth: null
      }
    const worth = getSliceWalletRelayWorth({
      baseFeePerGas: price.baseFeePerGas,
      dataFeeWei: await readDataFee(simulated.data),
      operations: kept.map(({ event, operation }) => ({
        actualGasUsed: event.actualGasUsed,
        maxFeePerGas: operation.userOperation.maxFeePerGas,
        maxPriorityFeePerGas: operation.userOperation.maxPriorityFeePerGas
      })),
      transaction: { gasUsed: simulated.gasUsed, ...price }
    })
    if (worth.covered)
      return {
        data: simulated.data,
        dropped,
        gasUsed: simulated.gasUsed,
        kept,
        worth
      }
    // The operation repaying least for each gas unit it was charged; the
    // later one on a tie.
    let lowest = 0
    for (const [index, { event }] of kept.entries()) {
      const best = kept[lowest]
      if (best === undefined) break
      const repaid = worth.repaidWei[index] ?? 0n
      const least = worth.repaidWei[lowest] ?? 0n
      if (
        repaid * best.event.actualGasUsed <=
        least * (event.actualGasUsed === 0n ? 1n : event.actualGasUsed)
      )
        lowest = index
    }
    const leaving = kept[lowest]?.operation
    if (leaving === undefined) break
    dropped.push({ operation: leaving, refusal: { reason: "fee_below_cost" } })
    current = current.filter((operation) => operation !== leaving)
  }
  return { data: null, dropped, gasUsed: 0n, kept: [], worth: null }
}
