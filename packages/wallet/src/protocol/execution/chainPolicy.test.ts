import { describe, expect, test } from "bun:test"
import type { UserOperation } from "viem/account-abstraction"
import { getSliceWalletChainPolicy } from "../chains"
import {
  getSliceWalletAccountPaidMaxFee,
  isSupportedSliceWalletChainId,
  validateSliceWalletExecutionGasPolicy
} from "./chainPolicy"

const validUserOperation: UserOperation<"0.9"> = {
  callData: "0x",
  callGasLimit: 1_000_000n,
  maxFeePerGas: 1_000_000_000n,
  maxPriorityFeePerGas: 100_000_000n,
  nonce: 0n,
  paymasterPostOpGasLimit: 100_000n,
  paymasterVerificationGasLimit: 100_000n,
  preVerificationGas: 100_000n,
  sender: "0x1000000000000000000000000000000000000001",
  signature: "0x",
  verificationGasLimit: 2_000_000n
}

describe("Slice wallet chain policy", () => {
  test("admits only provisioned wallet chains", () => {
    // A production chain is, once its manifest admits it: the root
    // validator the SDK installs is deployed there.
    for (const chainId of [1, 10, 8453, 42_161])
      expect(isSupportedSliceWalletChainId(chainId)).toBe(
        getSliceWalletChainPolicy(chainId).admitted
      )
    expect(isSupportedSliceWalletChainId(31_337)).toBe(true)
    expect(isSupportedSliceWalletChainId(31_338)).toBe(false)
    expect(isSupportedSliceWalletChainId(137)).toBe(false)
    expect(isSupportedSliceWalletChainId(Number.NaN)).toBe(false)
  })

  test("accepts a checkout operation within Base's absolute and relative caps", () => {
    // The development chain carries Base's caps.
    expect(
      validateSliceWalletExecutionGasPolicy({
        baseFeePerGas: 1_000_000_000n,
        chainId: 31_337,
        userOperation: validUserOperation
      })
    ).toBeNull()
  })

  test.each([
    ["callGasLimit", 3_000_001n],
    ["verificationGasLimit", 5_000_001n],
    ["preVerificationGas", 5_000_001n],
    ["paymasterVerificationGasLimit", 1_000_001n],
    ["paymasterPostOpGasLimit", 500_001n],
    ["maxPriorityFeePerGas", 2_000_000_001n]
  ] as const)("rejects %s above its Base cap", (field, value) => {
    expect(
      validateSliceWalletExecutionGasPolicy({
        baseFeePerGas: 1_000_000_000n,
        chainId: 31_337,
        userOperation: { ...validUserOperation, [field]: value }
      })
    ).toBe("gas_limits_exceeded")
  })

  test("rejects max fees above the trusted base-fee-relative ceiling", () => {
    expect(
      validateSliceWalletExecutionGasPolicy({
        baseFeePerGas: 100_000_000n,
        chainId: 31_337,
        userOperation: {
          ...validUserOperation,
          maxFeePerGas: 2_400_000_001n
        }
      })
    ).toBe("gas_limits_exceeded")
  })

  test("still applies the absolute fee ceiling when Base fees are high", () => {
    expect(
      validateSliceWalletExecutionGasPolicy({
        baseFeePerGas: 10_000_000_000n,
        chainId: 31_337,
        userOperation: {
          ...validUserOperation,
          maxFeePerGas: 20_000_000_001n
        }
      })
    ).toBe("gas_limits_exceeded")
  })

  test("rejects aggregate cost even when individual fields fit", () => {
    expect(
      validateSliceWalletExecutionGasPolicy({
        baseFeePerGas: 1_000_000_000n,
        chainId: 31_337,
        userOperation: {
          ...validUserOperation,
          callGasLimit: 3_000_000n,
          maxFeePerGas: 2_000_000_000n,
          preVerificationGas: 500_000n,
          verificationGasLimit: 5_000_000n
        }
      })
    ).toBe("gas_limits_exceeded")
  })

  test("maps local checkout chains to the Base policy", () => {
    expect(
      validateSliceWalletExecutionGasPolicy({
        baseFeePerGas: 1n,
        chainId: 31_337,
        userOperation: validUserOperation
      })
    ).toBeNull()
  })

  test("fails closed for a chain outside the checkout registry", () => {
    // Checkout runs on Base only, whichever wallet chains are admitted.
    for (const chainId of [1, 10, 42_161])
      expect(
        validateSliceWalletExecutionGasPolicy({
          baseFeePerGas: 1n,
          chainId,
          userOperation: validUserOperation
        })
      ).toBe("unsupported_checkout_chain")
  })

  test("does not grant the secondary two-chain E2E node a checkout policy", () => {
    expect(
      validateSliceWalletExecutionGasPolicy({
        baseFeePerGas: 1n,
        chainId: 31_338,
        userOperation: validUserOperation
      })
    ).toBe("unsupported_checkout_chain")
  })
})

describe("an operation's account-paid fee", () => {
  test("is its prefund when no paymaster pays, and nothing when one does", () => {
    // (1,000,000 + 2,000,000 + 100,000) gas at 1 gwei; the paymaster's
    // limits don't count without one.
    expect(getSliceWalletAccountPaidMaxFee(validUserOperation)).toBe(
      3_100_000_000_000_000n
    )
    expect(
      getSliceWalletAccountPaidMaxFee({
        ...validUserOperation,
        paymaster: "0x0000000000000000000000000000000000000000"
      })
    ).toBe(3_100_000_000_000_000n)
    expect(
      getSliceWalletAccountPaidMaxFee({
        ...validUserOperation,
        paymaster: "0x5555555555555555555555555555555555555555"
      })
    ).toBe(0n)
  })
})
