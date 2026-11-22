import { describe, expect, test } from "bun:test"
import {
  type Address,
  createClient,
  custom,
  decodeFunctionData,
  encodeAbiParameters,
  encodeErrorResult,
  encodeEventTopics,
  type Hex,
  isAddressEqual,
  toHex
} from "viem"
import { entryPoint09Abi, entryPoint09Address } from "viem/account-abstraction"
import { getSliceWalletReplayableEntryPointHash } from "../rotation/operation"
import type { SliceWalletReplayableUserOperation } from "../types/rotation"
import {
  dryRunSliceWalletRelayBatch,
  getSliceWalletRelayBatchGasLimit
} from "./dryRun"

const chainId = 8453
const beneficiary = "0x23618e81E3f5cdF7f54C3d65f7FBc0aBf5B21E8f" as Address

const operationOf = (
  index: number,
  given: Partial<SliceWalletReplayableUserOperation> = {}
): SliceWalletReplayableUserOperation => ({
  callData: toHex(index, { size: 4 }),
  callGasLimit: 400_000n,
  maxFeePerGas: 3_000n,
  maxPriorityFeePerGas: 500n,
  nonce: BigInt(index),
  preVerificationGas: 60_000n,
  sender: `0x${(0x7100 + index).toString(16).padStart(40, "0")}` as Address,
  signature: toHex(index + 1, { size: 65 }),
  verificationGasLimit: 200_000n,
  ...given
})

type Outcome =
  | {
      failed: { code: string; index: number }
      /** Its bytes in the call's error, as Anvil and geth answer them. */
      inError?: boolean
    }
  | { revert: Hex }
  | {
      /** By sender: whether its calls ran, and the gas it was charged. */
      ran: (sender: Address) => { actualGasUsed: bigint; success: boolean }
      transactionGas: bigint
    }

/**
 * A node answering `eth_simulateV1` of one `handleOps` from `answer`, given
 * the senders of the operations it carries. Each run is kept.
 */
const nodeOf = (
  operations: readonly SliceWalletReplayableUserOperation[],
  answer: (senders: readonly Address[]) => Outcome,
  onChain = chainId
) => {
  const runs: { from: Address; gas: Hex; senders: Address[]; to: Address }[] =
    []
  const client = createClient({
    transport: custom({
      request: async ({ method, params }) => {
        if (method !== "eth_simulateV1")
          throw new Error(`Unexpected request: ${method}`)
        const [{ blockStateCalls, validation }] = params as [
          {
            blockStateCalls: [
              { calls: [{ data: Hex; from: Address; gas: Hex; to: Address }] }
            ]
            validation: boolean
          }
        ]
        expect(validation).toBe(false)
        const [call] = blockStateCalls[0].calls
        const decoded = decodeFunctionData({
          abi: entryPoint09Abi,
          data: call.data
        })
        if (decoded.functionName !== "handleOps")
          throw new Error("Not a batch.")
        const [packed, repaid] = decoded.args
        expect(repaid).toBe(beneficiary)
        const senders = packed.map(({ sender }) => sender)
        runs.push({ from: call.from, gas: call.gas, senders, to: call.to })
        const outcome = answer(senders)
        if ("failed" in outcome) {
          const revert = encodeErrorResult({
            abi: entryPoint09Abi,
            args: [
              BigInt(outcome.failed.index),
              `${outcome.failed.code} refused`
            ],
            errorName: "FailedOp"
          })
          return [
            {
              calls: [
                outcome.inError === true
                  ? {
                      error: {
                        code: 3,
                        data: revert,
                        message: "execution reverted"
                      },
                      returnData: "0x",
                      status: "0x0"
                    }
                  : { returnData: revert, status: "0x0" }
              ]
            }
          ]
        }
        if ("revert" in outcome)
          return [{ calls: [{ returnData: outcome.revert, status: "0x0" }] }]
        return [
          {
            calls: [
              {
                gasUsed: toHex(outcome.transactionGas),
                logs: senders.map((sender) => {
                  const operation = operations.find((candidate) =>
                    isAddressEqual(candidate.sender, sender)
                  )
                  if (operation === undefined) throw new Error("Unknown op.")
                  const { actualGasUsed, success } = outcome.ran(sender)
                  return {
                    address: entryPoint09Address,
                    data: encodeAbiParameters(
                      [
                        { type: "uint256" },
                        { type: "bool" },
                        { type: "uint256" },
                        { type: "uint256" }
                      ],
                      [operation.nonce, success, 0n, actualGasUsed]
                    ),
                    topics: encodeEventTopics({
                      abi: entryPoint09Abi,
                      args: {
                        paymaster: "0x0000000000000000000000000000000000000000",
                        sender,
                        userOpHash: getSliceWalletReplayableEntryPointHash({
                          chainId: onChain,
                          userOperation: operation
                        })
                      },
                      eventName: "UserOperationEvent"
                    })
                  }
                }),
                returnData: "0x",
                status: "0x1"
              }
            ]
          }
        ]
      }
    })
  })
  return { client, runs }
}

const ran =
  (failing: readonly Address[] = [], actualGasUsed = 300_000n) =>
  (sender: Address) => ({
    actualGasUsed,
    success: !failing.some((address) => isAddressEqual(address, sender))
  })

const repaidBy = (operations: readonly SliceWalletReplayableUserOperation[]) =>
  operations.map((userOperation) => ({ repaid: true, userOperation }))

describe("a batch's dry run", () => {
  test("is one handleOps from the relayer at latest, with the gas it executes with, and is sent with it", async () => {
    const operations = [operationOf(1), operationOf(2)]
    const { client, runs } = nodeOf(operations, () => ({
      ran: ran(),
      transactionGas: 700_000n
    }))
    const run = await dryRunSliceWalletRelayBatch({
      beneficiary,
      chainId,
      client,
      operations: repaidBy(operations)
    })
    // Each operation's verification and call gas, and EntryPoint's 200,000.
    const gas = 2n * (200_000n + 400_000n + 200_000n)
    expect(
      getSliceWalletRelayBatchGasLimit({
        l1Gas: 0n,
        userOperations: operations
      })
    ).toBe(gas)
    expect(runs).toEqual([
      {
        from: beneficiary,
        gas: toHex(gas),
        senders: operations.map(({ sender }) => sender),
        to: entryPoint09Address
      }
    ])
    expect(run.gasUsed).toBe(700_000n)
    expect(run.gasLimit).toBe(gas)
    expect(run.kept.map(({ event }) => event.sender)).toEqual(
      operations.map(({ sender }) => sender)
    )
  })

  test("reads the operation EntryPoint refused from the call's error where its return data is empty", async () => {
    const operations = [operationOf(1), operationOf(2)]
    const { client } = nodeOf(operations, (senders) =>
      senders.length === 2
        ? { failed: { code: "AA21", index: 1 }, inError: true }
        : { ran: ran(), transactionGas: 300_000n }
    )
    const run = await dryRunSliceWalletRelayBatch({
      beneficiary,
      chainId,
      client,
      operations: repaidBy(operations)
    })
    expect(run.dropped).toEqual([
      {
        operation: { repaid: true, userOperation: operations[1] },
        refusal: { code: "AA21", reason: "validation_failed" }
      }
    ])
    expect(run.kept).toHaveLength(1)
  })

  test("leaves an operation refused behind one of its account for the next batch, failing nothing, with those behind it", async () => {
    const first = operationOf(1)
    // Signed by a passkey `first` adds: it validates only once that ran.
    const second = operationOf(2, { sender: first.sender })
    const third = operationOf(3, { sender: first.sender })
    const other = operationOf(4)
    const operations = [first, second, third, other]
    const { client, runs } = nodeOf(operations, (senders) =>
      senders.length === 4
        ? { failed: { code: "AA24", index: 1 }, inError: true }
        : { ran: ran(), transactionGas: 400_000n }
    )
    const run = await dryRunSliceWalletRelayBatch({
      beneficiary,
      chainId,
      client,
      operations: repaidBy(operations)
    })
    expect(run.dropped).toEqual([])
    expect(run.kept.map(({ operation }) => operation.userOperation)).toEqual([
      first,
      other
    ])
    expect(runs.map(({ senders }) => senders.length)).toEqual([4, 2])
  })

  test("takes the operations of its account behind one that fails out with it, for the next batch", async () => {
    const first = operationOf(1)
    const second = operationOf(2, { sender: first.sender })
    const other = operationOf(3)
    const operations = [first, second, other]
    const { client } = nodeOf(operations, (senders) =>
      senders.length === 3
        ? { failed: { code: "AA23", index: 0 }, inError: true }
        : { ran: ran(), transactionGas: 300_000n }
    )
    const run = await dryRunSliceWalletRelayBatch({
      beneficiary,
      chainId,
      client,
      operations: repaidBy(operations)
    })
    // The second is neither: the relayer fails it once the first failed.
    expect(run.dropped).toEqual([
      {
        operation: { repaid: true, userOperation: first },
        refusal: { code: "AA23", reason: "validation_failed" }
      }
    ])
    expect(run.kept.map(({ operation }) => operation.userOperation)).toEqual([
      other
    ])
  })

  test("is sent on Arbitrum with the gas the chain takes for its data, and a quarter more, beside what it executes", async () => {
    const arbitrum = 42_161
    const operations = [operationOf(1), operationOf(2)]
    const { client, runs } = nodeOf(
      operations,
      () => ({ ran: ran(), transactionGas: 650_000n }),
      arbitrum
    )
    const reads: Hex[] = []
    const readDataFee = async (data: Hex) => {
      reads.push(data)
      return { feeWei: 100_000n * 1_000n, l1Gas: 100_000n }
    }
    const gas = 2n * (200_000n + 400_000n + 200_000n)
    // Slice pays for these: no worth is checked, and the gas is read.
    const sponsored = await dryRunSliceWalletRelayBatch({
      beneficiary,
      chainId: arbitrum,
      client,
      operations: operations.map((userOperation) => ({
        repaid: false,
        userOperation
      })),
      readDataFee
    })
    expect(sponsored.gasLimit).toBe(gas + 125_000n)
    expect(sponsored.worth).toBeNull()
    expect(sponsored.data).not.toBeNull()
    expect(reads).toEqual([sponsored.data ?? "0x"])
    // It runs with what it executes with once mined: the data's gas is
    // taken before it runs, and a simulation takes none.
    expect(runs.map(({ gas }) => gas)).toEqual([toHex(gas)])
    // The accounts pay for these: the same read prices the data's fee, once.
    const paid = await dryRunSliceWalletRelayBatch({
      beneficiary,
      chainId: arbitrum,
      client,
      operations: repaidBy(operations),
      price: {
        baseFeePerGas: 1_000n,
        maxFeePerGas: 2_100n,
        maxPriorityFeePerGas: 100n
      },
      readDataFee
    })
    expect(paid.gasLimit).toBe(gas + 125_000n)
    // 650,000 × 1,100 + 100,000,000; the batch gas counts nothing of the
    // data's twice.
    expect(paid.worth?.costWei).toBe(650_000n * 1_100n + 100_000_000n)
    expect(reads).toHaveLength(2)
    expect(
      getSliceWalletRelayBatchGasLimit({
        l1Gas: 3n,
        userOperations: operations
      })
    ).toBe(gas + 4n)
  })

  test("drops the operation EntryPoint refuses, with its AA code, and runs the rest again", async () => {
    const operations = [operationOf(1), operationOf(2), operationOf(3)]
    const offender = operations[1]?.sender
    const { client, runs } = nodeOf(operations, (senders) => {
      const index = senders.findIndex(
        (sender) => offender !== undefined && isAddressEqual(sender, offender)
      )
      return index === -1
        ? { ran: ran(), transactionGas: 500_000n }
        : { failed: { code: "AA25", index } }
    })
    const run = await dryRunSliceWalletRelayBatch({
      beneficiary,
      chainId,
      client,
      operations: operations.map((userOperation) => ({
        repaid: true,
        userOperation
      }))
    })
    expect(run.dropped).toEqual([
      {
        operation: { repaid: true, userOperation: operations[1] },
        refusal: { code: "AA25", reason: "validation_failed" }
      }
    ])
    expect(
      run.kept.map(({ operation }) => operation.userOperation.sender)
    ).toEqual([operations[0]?.sender, operations[2]?.sender])
    expect(run.gasUsed).toBe(500_000n)
    expect(runs).toHaveLength(2)
    expect(run.worth).toBeNull()
  })

  test("drops an operation whose calls revert: the account would pay for nothing", async () => {
    const operations = [operationOf(1), operationOf(2)]
    const reverting = operations[0]?.sender ?? beneficiary
    const { client, runs } = nodeOf(operations, () => ({
      ran: ran([reverting]),
      transactionGas: 500_000n
    }))
    const run = await dryRunSliceWalletRelayBatch({
      beneficiary,
      chainId,
      client,
      operations: operations.map((userOperation) => ({
        repaid: true,
        userOperation
      }))
    })
    expect(run.dropped.map(({ refusal }) => refusal)).toEqual([
      { reason: "calls_reverted" }
    ])
    expect(run.kept).toHaveLength(1)
    expect(runs.map(({ senders }) => senders.length)).toEqual([2, 1])
  })

  test("keeps a batch the accounts pay for only while its repayments cover its cost", async () => {
    // Operation 1 is charged 1,600 a gas (1,000 + 600), operation 2 only
    // 1,100. The relayer pays 1,100 a gas, and the data fee besides.
    const operations = [
      operationOf(1, { maxPriorityFeePerGas: 600n }),
      operationOf(2, { maxPriorityFeePerGas: 100n })
    ]
    const { client, runs } = nodeOf(operations, (senders) => ({
      ran: ran(),
      transactionGas: senders.length === 2 ? 650_000n : 330_000n
    }))
    const fees: Hex[] = []
    const run = await dryRunSliceWalletRelayBatch({
      beneficiary,
      chainId,
      client,
      operations: operations.map((userOperation) => ({
        repaid: true,
        userOperation
      })),
      price: {
        baseFeePerGas: 1_000n,
        maxFeePerGas: 2_100n,
        maxPriorityFeePerGas: 100n
      },
      readDataFee: async (data) => {
        fees.push(data)
        return { feeWei: 20_000_000n, l1Gas: 0n }
      }
    })
    // Together: 300,000 × 1,600 + 300,000 × 1,100 = 810,000,000 repaid,
    // against 650,000 × 1,100 + 20,000,000 = 735,000,000: covered.
    expect(run.dropped).toEqual([])
    expect(run.worth).toEqual({
      costWei: 735_000_000n,
      covered: true,
      marginWei: 75_000_000n,
      repaidWei: [480_000_000n, 330_000_000n]
    })
    expect(fees).toHaveLength(1)
    expect(runs).toHaveLength(1)

    // At a higher data fee they don't: the one repaying least for each gas
    // unit leaves, and the other alone covers its own cost.
    const second = nodeOf(operations, (senders) => ({
      ran: ran(),
      transactionGas: senders.length === 2 ? 650_000n : 330_000n
    }))
    const short = await dryRunSliceWalletRelayBatch({
      beneficiary,
      chainId,
      client: second.client,
      operations: operations.map((userOperation) => ({
        repaid: true,
        userOperation
      })),
      price: {
        baseFeePerGas: 1_000n,
        maxFeePerGas: 2_100n,
        maxPriorityFeePerGas: 100n
      },
      readDataFee: async () => ({ feeWei: 100_000_000n, l1Gas: 0n })
    })
    expect(
      short.dropped.map(({ operation, refusal }) => [
        operation.userOperation.sender,
        refusal
      ])
    ).toEqual([[operations[1]?.sender, { reason: "fee_below_cost" }]])
    expect(short.worth?.covered).toBe(true)
    expect(second.runs.map(({ senders }) => senders.length)).toEqual([2, 1])
  })

  test("checks no worth for operations Slice pays for", async () => {
    const operations = [
      operationOf(1, { maxFeePerGas: 0n, maxPriorityFeePerGas: 0n })
    ]
    const { client } = nodeOf(operations, () => ({
      ran: ran(),
      transactionGas: 400_000n
    }))
    const run = await dryRunSliceWalletRelayBatch({
      beneficiary,
      chainId,
      client,
      operations: operations.map((userOperation) => ({
        repaid: false,
        userOperation
      })),
      price: {
        baseFeePerGas: 1_000n,
        maxFeePerGas: 2_100n,
        maxPriorityFeePerGas: 100n
      },
      readDataFee: async () => {
        throw new Error("No data fee is read for it.")
      }
    })
    expect(run.kept).toHaveLength(1)
    expect(run.worth).toBeNull()
  })

  test("runs a batch that reverts naming no operation by its head alone, and fails a head that reverts alone", async () => {
    const reentrancy = encodeErrorResult({
      abi: entryPoint09Abi,
      errorName: "Reentrancy"
    })
    const operations = [operationOf(1), operationOf(2), operationOf(3)]
    const head = operations[0]
    if (head === undefined) throw new Error("No head.")
    // The batch reverts as a whole; the head runs alone.
    const { client, runs } = nodeOf(operations, (senders) =>
      senders.length > 1
        ? { revert: reentrancy }
        : {
            ran: () => ({ actualGasUsed: 100_000n, success: true }),
            transactionGas: 150_000n
          }
    )
    const run = await dryRunSliceWalletRelayBatch({
      beneficiary,
      chainId,
      client,
      operations: operations.map((userOperation) => ({
        repaid: false,
        userOperation
      }))
    })
    // The head is kept; the rest are neither kept nor dropped: they wait.
    expect(run.kept.map(({ operation }) => operation.userOperation)).toEqual([
      head
    ])
    expect(run.dropped).toEqual([])
    expect(runs.map(({ senders }) => senders.length)).toEqual([3, 1])
    // A head that reverts alone fails, and nothing is kept.
    const alone = nodeOf([head], () => ({ revert: reentrancy }))
    const failed = await dryRunSliceWalletRelayBatch({
      beneficiary,
      chainId,
      client: alone.client,
      operations: [{ repaid: true, userOperation: head }]
    })
    expect(failed.kept).toEqual([])
    expect(failed.dropped.map(({ refusal }) => refusal)).toEqual([
      { code: "reverted", reason: "validation_failed" }
    ])
  })

  test("runs at most once for each operation", async () => {
    const operations = [operationOf(1), operationOf(2), operationOf(3)]
    const { client, runs } = nodeOf(operations, () => ({
      failed: { code: "AA24", index: 0 }
    }))
    const run = await dryRunSliceWalletRelayBatch({
      beneficiary,
      chainId,
      client,
      operations: operations.map((userOperation) => ({
        repaid: true,
        userOperation
      }))
    })
    expect(run).toMatchObject({
      data: null,
      gasLimit: 0n,
      gasUsed: 0n,
      kept: [],
      worth: null
    })
    expect(run.dropped).toHaveLength(3)
    // Each run drops the head: one run for each operation, and no more.
    expect(runs).toHaveLength(operations.length)
    // A batch reverting naming none, then a head that fails alone: each run
    // leaves the batch shorter.
    const naming = nodeOf(operations, (senders) =>
      senders.length === 3
        ? { failed: { code: "AA24", index: 2 } }
        : { revert: "0x" }
    )
    const shorter = await dryRunSliceWalletRelayBatch({
      beneficiary,
      chainId,
      client: naming.client,
      operations: repaidBy(operations)
    })
    expect(shorter.dropped).toHaveLength(2)
    expect(naming.runs.map(({ senders }) => senders.length)).toEqual([3, 2, 1])
  })
})
