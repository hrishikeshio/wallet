import { describe, expect, test } from "bun:test"
import {
  type Address,
  concat,
  decodeFunctionData,
  encodeAbiParameters,
  encodeErrorResult,
  encodeEventTopics,
  encodeFunctionData,
  type Hex,
  size,
  toHex
} from "viem"
import {
  entryPoint09Abi,
  entryPoint09Address,
  toPackedUserOperation
} from "viem/account-abstraction"
import { getSliceWalletExecutionSafetyEnvelope } from "../executionSafety"
import type { SliceWalletAccountTargetUserOperation } from "../protocol/index"
import { toSliceWalletReplayableViemUserOperation } from "../rotation/operation"
import type { SliceWalletRelayQueued } from "../types/relay"
import type { SliceWalletReplayableUserOperation } from "../types/rotation"
import {
  cutSliceWalletRelayBatch,
  encodeSliceWalletHandleOps,
  getSliceWalletRelayOperationBatchGas,
  getSliceWalletRelayOperationHash,
  getSliceWalletRelayOperationSize,
  getSliceWalletRelayWorth,
  readSliceWalletHandleOpsFailure,
  readSliceWalletUserOperationEvents
} from "./batch"
import { sliceWalletRelayLimits } from "./limits"
import { account } from "./test/relayFixtures"

const beneficiary = "0x23618e81E3f5cdF7f54C3d65f7FBc0aBf5B21E8f" as Address
const accountOf = (index: number) =>
  `0x${(0x7100 + index).toString(16).padStart(40, "0")}` as Address

const operationOf = (
  index: number,
  given: Partial<SliceWalletAccountTargetUserOperation> = {}
): SliceWalletAccountTargetUserOperation => ({
  callData: toHex(index, { size: 4 + index }),
  callGasLimit: 400_000n,
  maxFeePerGas: 2_000_000n,
  maxPriorityFeePerGas: 1_000_000n,
  nonce: BigInt(index),
  preVerificationGas: 60_000n,
  sender: accountOf(index),
  signature: toHex(index + 1, { size: 65 + index }),
  verificationGasLimit: 200_000n,
  ...given
})

const decodeBatch = (data: Hex) => {
  const decoded = decodeFunctionData({ abi: entryPoint09Abi, data })
  if (decoded.functionName !== "handleOps") throw new Error("No handleOps.")
  return decoded.args
}

describe("a batch's handleOps", () => {
  test("carries one to eight operations, in order, repaying the beneficiary", () => {
    const operations = Array.from({ length: 8 }, (_, index) =>
      operationOf(index)
    )
    const [packed, repaid] = decodeBatch(
      encodeSliceWalletHandleOps({
        beneficiary,
        userOperations: operations
      })
    )
    expect(repaid).toBe(beneficiary)
    expect(packed.map(({ sender }) => sender)).toEqual(
      operations.map(({ sender }) => sender)
    )
    expect(packed.map(({ callData }) => callData)).toEqual(
      operations.map(({ callData }) => callData)
    )
    for (const userOperations of [[], operations.concat(operationOf(8))])
      expect(() =>
        encodeSliceWalletHandleOps({
          beneficiary,
          userOperations
        })
      ).toThrow("one to eight")
  })

  test("packs an operation's deployment and paymaster as signed, and hashes them", () => {
    const factory = "0x6A050D4D492735F8CDec62fdB118FDbeA59daAff" as Address
    const paymaster = "0x0000000000000000000000000000000000000Fee" as Address
    const deploying = operationOf(1, {
      factory,
      factoryData: "0xabcdef",
      paymaster,
      paymasterData: "0x1234",
      paymasterPostOpGasLimit: 30_000n,
      paymasterVerificationGasLimit: 70_000n
    })
    const [[packed]] = decodeBatch(
      encodeSliceWalletHandleOps({ beneficiary, userOperations: [deploying] })
    )
    expect(packed?.initCode).toBe(
      concat([factory.toLowerCase() as Hex, "0xabcdef"])
    )
    expect(packed?.paymasterAndData).toBe(
      concat([
        paymaster.toLowerCase() as Hex,
        toHex(70_000n, { size: 16 }),
        toHex(30_000n, { size: 16 }),
        "0x1234"
      ])
    )
    expect(packed?.signature).toBe(deploying.signature)
    // Its bytes count both, padded: 23 of init code, 54 of paymaster.
    expect(getSliceWalletRelayOperationSize(deploying)).toBe(
      getSliceWalletRelayOperationSize(operationOf(1)) + 32 + 64
    )
    const encoded = (userOperation: typeof deploying) =>
      size(
        encodeSliceWalletHandleOps({
          beneficiary,
          userOperations: [userOperation]
        })
      )
    expect(encoded(deploying) - encoded(operationOf(1))).toBe(32 + 64)
    // Its hash counts both; its gas, the paymaster's limits.
    expect(
      getSliceWalletRelayOperationHash({
        chainId: 31_337,
        userOperation: deploying
      })
    ).not.toBe(
      getSliceWalletRelayOperationHash({
        chainId: 31_337,
        userOperation: operationOf(1)
      })
    )
    expect(getSliceWalletRelayOperationBatchGas(deploying)).toBe(
      200_000n +
        400_000n +
        70_000n +
        30_000n +
        sliceWalletRelayLimits.operationOverheadGas
    )
  })

  test("prices each operation by its share of the call's bytes", () => {
    const [first, second] = [operationOf(1), operationOf(5)]
    if (first === undefined || second === undefined) throw new Error("No ops.")
    const encoded = (userOperations: SliceWalletReplayableUserOperation[]) =>
      size(
        encodeFunctionData({
          abi: entryPoint09Abi,
          args: [
            userOperations.map((userOperation) =>
              toPackedUserOperation(
                toSliceWalletReplayableViemUserOperation(userOperation)
              )
            ),
            beneficiary
          ],
          functionName: "handleOps"
        })
      )
    expect(encoded([first, second]) - encoded([first])).toBe(
      getSliceWalletRelayOperationSize(second)
    )
    expect(encoded([second, first]) - encoded([second])).toBe(
      getSliceWalletRelayOperationSize(first)
    )
  })

  test("asks for each operation's verification and call gas and EntryPoint's overhead", () => {
    expect(getSliceWalletRelayOperationBatchGas(operationOf(0))).toBe(
      200_000n + 400_000n + sliceWalletRelayLimits.operationOverheadGas
    )
  })
})

const eventLog = ({
  actualGasCost = 7n,
  actualGasUsed = 300_000n,
  address = entryPoint09Address,
  hash = `0x${"11".repeat(32)}` as Hex,
  success = true
}: {
  actualGasCost?: bigint
  actualGasUsed?: bigint
  address?: Address
  hash?: Hex
  success?: boolean
} = {}) => ({
  address,
  data: encodeAbiParameters(
    [
      { type: "uint256" },
      { type: "bool" },
      { type: "uint256" },
      { type: "uint256" }
    ],
    [3n, success, actualGasCost, actualGasUsed]
  ),
  topics: encodeEventTopics({
    abi: entryPoint09Abi,
    args: {
      paymaster: "0x0000000000000000000000000000000000000000",
      sender: account,
      userOpHash: hash
    },
    eventName: "UserOperationEvent"
  }) as Hex[]
})

describe("a transaction's operation events", () => {
  test("are EntryPoint's UserOperationEvents, and nothing else", () => {
    const deposited = {
      address: entryPoint09Address,
      data: encodeAbiParameters([{ type: "uint256" }], [5n]),
      topics: encodeEventTopics({
        abi: entryPoint09Abi,
        args: { account },
        eventName: "Deposited"
      }) as Hex[]
    }
    expect(
      readSliceWalletUserOperationEvents([
        eventLog({ actualGasCost: 21n, actualGasUsed: 123n, success: false }),
        // The same event from another contract is no operation's.
        eventLog({ address: accountOf(9) }),
        deposited,
        { address: entryPoint09Address, data: "0x", topics: [] }
      ])
    ).toEqual([
      {
        actualGasCost: 21n,
        actualGasUsed: 123n,
        nonce: 3n,
        sender: account,
        success: false,
        userOperationHash: `0x${"11".repeat(32)}`
      }
    ])
  })
})

describe("a handleOps revert", () => {
  test("names the operation EntryPoint refused, and its AA code", () => {
    expect(
      readSliceWalletHandleOpsFailure(
        encodeErrorResult({
          abi: entryPoint09Abi,
          args: [2n, "AA25 invalid account nonce"],
          errorName: "FailedOp"
        })
      )
    ).toEqual({ code: "AA25", index: 2 })
    expect(
      readSliceWalletHandleOpsFailure(
        encodeErrorResult({
          abi: entryPoint09Abi,
          args: [0n, "AA23 reverted", "0x1234"],
          errorName: "FailedOpWithRevert"
        })
      )
    ).toEqual({ code: "AA23", index: 0 })
  })

  test("names none for any other revert", () => {
    expect(
      readSliceWalletHandleOpsFailure(
        encodeErrorResult({ abi: entryPoint09Abi, errorName: "Reentrancy" })
      )
    ).toBeNull()
    expect(readSliceWalletHandleOpsFailure("0x")).toBeNull()
    expect(readSliceWalletHandleOpsFailure("0x12345678")).toBeNull()
  })
})

const queued = (
  index: number,
  given: Partial<SliceWalletRelayQueued> = {}
): SliceWalletRelayQueued => ({
  account: accountOf(index),
  gas: 800_000n,
  hash: toHex(index, { size: 32 }),
  ready: true,
  repaid: true,
  ...given
})
const cut = (
  queue: readonly SliceWalletRelayQueued[],
  maxFeePerGas = 1_000_000_000n,
  chainId = 8453
) => cutSliceWalletRelayBatch({ chainId, maxFeePerGas, queue })

describe("the next batch", () => {
  test("is the queue's ready operations, first queued first, an account's in their order", () => {
    expect(
      cut([
        queued(1),
        queued(2, { ready: false }),
        queued(3, { account: accountOf(1) }),
        queued(4)
      ])
    ).toEqual([queued(1).hash, queued(3).hash, queued(4).hash])
    // One left out, not ready or past the batch's gas, holds its account's
    // behind it: they go only after it.
    expect(
      cut([
        queued(1, { ready: false }),
        queued(2),
        queued(3, { account: accountOf(1) })
      ])
    ).toEqual([queued(2).hash])
    expect(
      cut([
        queued(1, { gas: 7_900_000n }),
        queued(2, { gas: 7_900_000n }),
        queued(3, { account: accountOf(2), gas: 100_000n }),
        queued(4, { gas: 100_000n })
      ])
    ).toEqual([queued(1).hash, queued(4).hash])
  })

  test("never mixes operations that repay the relayer with ones that don't", () => {
    expect(
      cut([
        queued(1, { repaid: false }),
        queued(2),
        queued(3, { repaid: false })
      ])
    ).toEqual([queued(1).hash, queued(3).hash])
    expect(
      cut([queued(1, { ready: false, repaid: false }), queued(2), queued(3)])
    ).toEqual([queued(2).hash, queued(3).hash])
  })

  test("holds at most eight operations and 8,000,000 gas", () => {
    const many = Array.from({ length: 10 }, (_, index) =>
      queued(index, { gas: 100_000n })
    )
    expect(cut(many)).toEqual(many.slice(0, 8).map(({ hash }) => hash))
    const heavy = Array.from({ length: 6 }, (_, index) =>
      queued(index, { gas: 1_900_000n })
    )
    // Four fit 7,600,000; a fifth would pass 8,000,000. A lighter one after
    // them still fits.
    expect(cut([...heavy, queued(9, { gas: 400_000n })])).toEqual([
      ...heavy.slice(0, 4).map(({ hash }) => hash),
      queued(9).hash
    ])
  })

  test("costs at most the chain's ceiling at the relayer's price", () => {
    const { maxNativeCostWei } = getSliceWalletExecutionSafetyEnvelope(8453)
    const maxFeePerGas = maxNativeCostWei / 2_000_000n
    expect(
      cut(
        [queued(1, { gas: 1_500_000n }), queued(2, { gas: 1_000_000n })],
        maxFeePerGas
      )
    ).toEqual([queued(1).hash])
    expect(cut([queued(1, { gas: 3_000_000n })], maxFeePerGas)).toEqual([])
  })

  test("sends an operation a batch already carried alone: first in line it is the batch, behind it waits", () => {
    expect(cut([queued(1, { carried: true }), queued(2), queued(3)])).toEqual([
      queued(1).hash
    ])
    expect(cut([queued(1), queued(2, { carried: true }), queued(3)])).toEqual([
      queued(1).hash,
      queued(3).hash
    ])
    // Alone, it still fits the chain's ceiling or is never cut.
    const { maxNativeCostWei } = getSliceWalletExecutionSafetyEnvelope(8453)
    expect(
      cut(
        [queued(1, { carried: true, gas: 3_000_000n }), queued(2)],
        maxNativeCostWei / 2_000_000n
      )
    ).toEqual([])
  })

  test("is nothing while nothing is ready", () => {
    expect(cut([])).toEqual([])
    expect(cut([queued(1, { ready: false })])).toEqual([])
  })
})

describe("a batch's worth", () => {
  const transaction = {
    gasUsed: 400_000n,
    maxFeePerGas: 2_100n,
    maxPriorityFeePerGas: 100n
  }
  const operation = {
    actualGasUsed: 450_000n,
    maxFeePerGas: 2_300n,
    maxPriorityFeePerGas: 250n
  }

  test("repays each operation's gas at its charged price, against the transaction's gas at the relayer's", () => {
    expect(
      getSliceWalletRelayWorth({
        baseFeePerGas: 1_000n,
        dataFeeWei: 0n,
        operations: [operation],
        transaction
      })
    ).toEqual({
      costWei: 400_000n * 1_100n,
      covered: true,
      marginWei: 450_000n * 1_250n - 400_000n * 1_100n,
      repaidWei: [450_000n * 1_250n]
    })
  })

  test("adds the chain's data fee to the cost", () => {
    const worth = getSliceWalletRelayWorth({
      baseFeePerGas: 1_000n,
      dataFeeWei: 150_000_000n,
      operations: [operation],
      transaction
    })
    expect(worth.costWei).toBe(400_000n * 1_100n + 150_000_000n)
    expect(worth.covered).toBe(false)
  })

  test("caps each price at its most when the base fee jumps", () => {
    const worth = getSliceWalletRelayWorth({
      baseFeePerGas: 2_050n,
      dataFeeWei: 0n,
      operations: [operation, { ...operation, actualGasUsed: 100_000n }],
      transaction
    })
    // The operations pay their most, 2,300; the relayer its, 2,100.
    expect(worth.repaidWei).toEqual([450_000n * 2_300n, 100_000n * 2_300n])
    expect(worth.costWei).toBe(400_000n * 2_100n)
    expect(worth.covered).toBe(true)
  })
})
