import { describe, expect, it } from "bun:test"
import {
  type Address,
  encodeAbiParameters,
  encodeEventTopics,
  encodeFunctionData,
  erc20Abi,
  getAddress,
  type Hex,
  maxUint256
} from "viem"
import {
  getUserOperationHash,
  type UserOperation,
  type UserOperationReceipt
} from "viem/account-abstraction"
import { encodeKernelCalls } from "./kernel/execution"
import { sliceWalletEntryPoint } from "./protocol"
import {
  createSliceWalletTransferIdentity,
  reconcileSliceWalletTransferReceipt
} from "./transfer"

const account = getAddress("0x1000000000000000000000000000000000000001")
const recipient = getAddress("0x2000000000000000000000000000000000000002")
const transactionHash = `0x${"ab".repeat(32)}` as Hex

const operation = (
  overrides: Partial<UserOperation<"0.9">> = {}
): UserOperation<"0.9"> => ({
  callData: encodeKernelCalls([{ data: "0x", to: recipient, value: 25n }]),
  callGasLimit: 100_000n,
  maxFeePerGas: 2_000_000_000n,
  maxPriorityFeePerGas: 1_000_000_000n,
  nonce: 0n,
  preVerificationGas: 50_000n,
  sender: account,
  signature: "0x1234",
  verificationGasLimit: 200_000n,
  ...overrides
})

describe("transfer identity", () => {
  it("binds the actual recipient, raw value, deployment, fees, and UserOperation hash", () => {
    const prepared = operation({
      factory: "0x3000000000000000000000000000000000000003",
      factoryData: "0x1234"
    })
    const identity = createSliceWalletTransferIdentity({
      account,
      amountRaw: "25",
      chainId: 31337,
      deploysAccount: true,
      expiresAt: 301_000,
      preparedAt: 1_000,
      recipient,
      userOperation: prepared
    })

    expect(identity.review).toEqual({
      account,
      amountRaw: "25",
      asset: { chainId: 31337, type: "native" },
      deploysAccount: true,
      fee: {
        gasLimitRaw: "350000",
        maxFeePerGasRaw: "2000000000",
        maxPriorityFeePerGasRaw: "1000000000",
        maximumFeeRaw: "700000000000000"
      },
      recipient
    })
    expect(identity.userOperationHash).toBe(
      getUserOperationHash({
        chainId: 31337,
        entryPointAddress: sliceWalletEntryPoint.address,
        entryPointVersion: "0.9",
        userOperation: { ...prepared, signature: "0x" }
      })
    )
    expect(identity.reviewHash).toMatch(/^0x[0-9a-f]{64}$/)
  })

  it.each([
    ["zero value", { amountRaw: "0" }],
    ["imprecise raw value", { amountRaw: "01" }],
    ["out-of-range value", { amountRaw: (maxUint256 + 1n).toString() }],
    ["different recipient", { recipient: account }],
    [
      "calldata",
      {
        userOperation: operation({
          callData: encodeKernelCalls([
            { data: "0x1234", to: recipient, value: 25n }
          ])
        })
      }
    ],
    [
      "paymaster",
      {
        userOperation: operation({
          paymaster: "0x4000000000000000000000000000000000000004",
          paymasterData: "0x",
          paymasterPostOpGasLimit: 1n,
          paymasterVerificationGasLimit: 1n
        })
      }
    ],
    [
      "deployment state",
      {
        deploysAccount: true
      }
    ]
  ])("rejects a %s mismatch", (_label, overrides) => {
    expect(() =>
      createSliceWalletTransferIdentity({
        account,
        amountRaw: "25",
        chainId: 31337,
        deploysAccount: false,
        expiresAt: 301_000,
        preparedAt: 1_000,
        recipient,
        userOperation: operation(),
        ...overrides
      })
    ).toThrow()
  })
})

describe("transfer receipt", () => {
  const identity = createSliceWalletTransferIdentity({
    account,
    amountRaw: "25",
    chainId: 31337,
    deploysAccount: false,
    expiresAt: 301_000,
    preparedAt: 1_000,
    recipient,
    userOperation: operation()
  })

  const receipt = (
    overrides: Partial<UserOperationReceipt<"0.9">> = {}
  ): UserOperationReceipt<"0.9"> => ({
    actualGasCost: 123n,
    actualGasUsed: 100n,
    entryPoint: sliceWalletEntryPoint.address,
    logs: [],
    nonce: 0n,
    receipt: {
      blockHash: `0x${"cd".repeat(32)}`,
      blockNumber: 99n,
      contractAddress: null,
      cumulativeGasUsed: 100n,
      effectiveGasPrice: 1n,
      from: account,
      gasUsed: 100n,
      logs: [],
      logsBloom: `0x${"00".repeat(256)}`,
      status: "success",
      to: account,
      transactionHash,
      transactionIndex: 0,
      type: "eip1559"
    },
    sender: account,
    success: true,
    userOpHash: identity.userOperationHash,
    ...overrides
  })

  it("returns mined transaction identity only from a matching receipt", () => {
    expect(
      reconcileSliceWalletTransferReceipt({
        identity,
        receipt: receipt()
      })
    ).toEqual({
      actualFeeRaw: "123",
      blockNumberRaw: "99",
      status: "confirmed",
      transactionHash,
      userOperationHash: identity.userOperationHash
    })
  })

  it("distinguishes a reverted operation", () => {
    expect(
      reconcileSliceWalletTransferReceipt({
        identity,
        receipt: receipt({ reason: "execution reverted", success: false })
      })
    ).toMatchObject({ status: "reverted", revertReason: "execution reverted" })
  })

  it("does not confirm a UserOperation from a reverted transaction", () => {
    expect(
      reconcileSliceWalletTransferReceipt({
        identity,
        receipt: receipt({
          receipt: { ...receipt().receipt, status: "reverted" }
        })
      })
    ).toMatchObject({ status: "reverted" })
  })

  it("rejects a receipt for another account", () => {
    expect(() =>
      reconcileSliceWalletTransferReceipt({
        identity,
        receipt: receipt({
          sender: "0x5000000000000000000000000000000000000005" as Address
        })
      })
    ).toThrow("does not match")
  })
  it("requires exact token Transfer evidence and preserves receipt-backed failures", () => {
    const token = {
      address: "0x4000000000000000000000000000000000000004" as const,
      decimals: 6,
      symbol: "TEST"
    }
    const tokenOperation = operation({
      callData: encodeKernelCalls([
        {
          to: token.address,
          value: 0n,
          data: encodeFunctionData({
            abi: erc20Abi,
            functionName: "transfer",
            args: [recipient, 25n]
          })
        }
      ])
    })
    const tokenIdentity = createSliceWalletTransferIdentity({
      account,
      amountRaw: "25",
      chainId: 31337,
      deploysAccount: false,
      expiresAt: 301_000,
      preparedAt: 1_000,
      recipient,
      token,
      userOperation: tokenOperation
    })
    const mined = receipt({
      userOpHash: tokenIdentity.userOperationHash,
      logs: [
        {
          address: token.address,
          blockHash: `0x${"cd".repeat(32)}`,
          blockNumber: 99n,
          data: encodeAbiParameters([{ type: "uint256" }], [25n]),
          topics: encodeEventTopics({
            abi: erc20Abi,
            eventName: "Transfer",
            args: { from: account, to: recipient }
          }) as [Hex, ...Hex[]],
          logIndex: 0,
          transactionHash,
          transactionIndex: 0,
          removed: false
        }
      ]
    })
    expect(
      reconcileSliceWalletTransferReceipt({
        identity: tokenIdentity,
        receipt: mined
      }).status
    ).toBe("confirmed")
    for (const changed of [
      { ...mined, logs: [] },
      {
        ...mined,
        logs: mined.logs.map((log) => ({
          ...log,
          data: encodeAbiParameters([{ type: "uint256" }], [24n])
        }))
      }
    ]) {
      expect(() =>
        reconcileSliceWalletTransferReceipt({
          identity: tokenIdentity,
          receipt: changed
        })
      ).toThrow("reviewed transfer")
    }
    expect(
      reconcileSliceWalletTransferReceipt({
        identity: tokenIdentity,
        receipt: { ...mined, success: false, logs: [] }
      }).status
    ).toBe("reverted")
    const relabelled = createSliceWalletTransferIdentity({
      account,
      amountRaw: "25",
      chainId: 31337,
      deploysAccount: false,
      expiresAt: 301_000,
      preparedAt: 1_000,
      recipient,
      token: { ...token, decimals: 18 },
      userOperation: tokenOperation
    })
    expect(relabelled.reviewHash).not.toBe(tokenIdentity.reviewHash)
    expect(relabelled.userOperationHash).toBe(tokenIdentity.userOperationHash)
  })
})
