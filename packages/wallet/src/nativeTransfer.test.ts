import { describe, expect, it } from "bun:test"
import { type Address, getAddress, type Hex, maxUint256 } from "viem"
import {
  getUserOperationHash,
  type UserOperation,
  type UserOperationReceipt
} from "viem/account-abstraction"
import { encodeKernelCalls } from "./kernel/execution"
import {
  createSliceWalletNativeTransferIdentity,
  reconcileSliceWalletNativeTransferReceipt
} from "./nativeTransfer"
import { sliceWalletEntryPoint } from "./protocol"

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

describe("native transfer identity", () => {
  it("binds the actual recipient, raw value, deployment, fees, and UserOperation hash", () => {
    const prepared = operation({
      factory: "0x3000000000000000000000000000000000000003",
      factoryData: "0x1234"
    })
    const identity = createSliceWalletNativeTransferIdentity({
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
      createSliceWalletNativeTransferIdentity({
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

describe("native transfer receipt", () => {
  const identity = createSliceWalletNativeTransferIdentity({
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
      reconcileSliceWalletNativeTransferReceipt({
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
      reconcileSliceWalletNativeTransferReceipt({
        identity,
        receipt: receipt({ reason: "execution reverted", success: false })
      })
    ).toMatchObject({ status: "reverted", revertReason: "execution reverted" })
  })

  it("does not confirm a UserOperation from a reverted transaction", () => {
    expect(
      reconcileSliceWalletNativeTransferReceipt({
        identity,
        receipt: receipt({
          receipt: { ...receipt().receipt, status: "reverted" }
        })
      })
    ).toMatchObject({ status: "reverted" })
  })

  it("rejects a receipt for another account", () => {
    expect(() =>
      reconcileSliceWalletNativeTransferReceipt({
        identity,
        receipt: receipt({
          sender: "0x5000000000000000000000000000000000000005" as Address
        })
      })
    ).toThrow("does not match")
  })
})
