import { describe, expect, test } from "bun:test"
import { isSliceWalletRip7212Available } from "../p256"
import { maxAcceptedSliceCallsPerBatch } from "../protocol/execution/utils/sliceUserOperationLimits"
import { sliceWalletRelayLimits } from "../relay/limits"
import { getSliceWalletAccountChangeGas } from "./estimate"

describe("an account change's gas", () => {
  test("is fixed by its number of calls, one to ten", () => {
    expect(() =>
      getSliceWalletAccountChangeGas({ callCount: 0, chainId: 8453 })
    ).toThrow()
    expect(() =>
      getSliceWalletAccountChangeGas({
        callCount: maxAcceptedSliceCallsPerBatch + 1,
        chainId: 8453
      })
    ).toThrow()
    expect(() =>
      getSliceWalletAccountChangeGas({ callCount: 1.5, chainId: 8453 })
    ).toThrow()
    expect(maxAcceptedSliceCallsPerBatch).toBe(10)
    // `AccountChangeGas.t.sol` checks each covers what it measures: one
    // call, a device's install of a passkey; two, that and a burn; three or
    // more, the relay's cap, which a recovery method's install of sixteen
    // guardians and the target's markers fit.
    const callGas: bigint[] = [
      245_000n,
      270_000n,
      ...Array.from({ length: 8 }, () => 1_300_000n)
    ]
    const verification: [chainId: number, verificationGasLimit: bigint][] = [
      [8453, 170_000n],
      [31_337, 385_000n]
    ]
    for (const [chainId, verificationGasLimit] of verification) {
      const budgets: { callGasLimit: bigint; verificationGasLimit: bigint }[] =
        Array.from({ length: maxAcceptedSliceCallsPerBatch }, (_, index) =>
          getSliceWalletAccountChangeGas({ callCount: index + 1, chainId })
        )
      expect(budgets).toEqual(
        callGas.map((callGasLimit) => ({ callGasLimit, verificationGasLimit }))
      )
    }
  })

  test("checks a passkey natively where the chain can, in Solidity elsewhere", () => {
    expect(isSliceWalletRip7212Available(8453)).toBe(true)
    expect(isSliceWalletRip7212Available(31_337)).toBe(false)
    const native = getSliceWalletAccountChangeGas({
      callCount: 4,
      chainId: 8453
    })
    const solidity = getSliceWalletAccountChangeGas({
      callCount: 4,
      chainId: 31_337
    })
    expect(native.callGasLimit).toBe(solidity.callGasLimit)
    expect(native.verificationGasLimit).toBeLessThan(
      solidity.verificationGasLimit
    )
    // The same on every chain of a group.
    for (const chainId of [10, 42_161, 1])
      expect(getSliceWalletAccountChangeGas({ callCount: 4, chainId })).toEqual(
        native
      )
  })

  test("stays within what the relayer sends, at ten calls in Solidity", () => {
    const most = getSliceWalletAccountChangeGas({
      callCount: maxAcceptedSliceCallsPerBatch,
      chainId: 31_337
    })
    expect(most.callGasLimit).toBeLessThanOrEqual(
      sliceWalletRelayLimits.operation.callGasLimit
    )
    expect(most.verificationGasLimit).toBeLessThanOrEqual(
      sliceWalletRelayLimits.operation.verificationGasLimit
    )
    expect(
      most.callGasLimit +
        most.verificationGasLimit +
        sliceWalletRelayLimits.operationOverheadGas
    ).toBeLessThanOrEqual(sliceWalletRelayLimits.transactionGas)
  })
})
