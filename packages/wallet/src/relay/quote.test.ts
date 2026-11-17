import { describe, expect, test } from "bun:test"
import { getSliceWalletExecutionSafetyEnvelope } from "../executionSafety"
import { getSliceWalletRootDummySignature } from "../rootValidator"
import { getSliceWalletAccountChangeGas } from "../rotation/estimate"
import { getSliceWalletRelayOperationSize } from "./batch"
import { getSliceWalletRelayFees } from "./fees"
import { sliceWalletRelayLimits } from "./limits"
import {
  getSliceWalletRelayMargin,
  getSliceWalletRelayOperationGas,
  getSliceWalletRelayQuote
} from "./quote"

const ceilDiv = (numerator: bigint, denominator: bigint) =>
  (numerator + denominator - 1n) / denominator

/** What EntryPoint charges for each gas unit at the next block's base fee. */
const chargedPrice = (
  baseFeePerGas: bigint,
  gas: { maxFeePerGas: bigint; maxPriorityFeePerGas: bigint }
) => {
  const tipped = baseFeePerGas + gas.maxPriorityFeePerGas
  return tipped < gas.maxFeePerGas ? tipped : gas.maxFeePerGas
}

describe("a chain's quote", () => {
  test("prices the operation at the relayer's tip and 15% of its expected price", () => {
    const baseFeePerGas = 5_001_473n
    const tip = 1_000_000n
    const dataFeePerByteWei = 10_682_892n
    const quote = getSliceWalletRelayQuote({
      baseFeePerGas,
      chainId: 8453,
      dataFeePerByteWei,
      maxPriorityFeePerGas: tip
    })
    const priority = tip + ceilDiv((baseFeePerGas + tip) * 15n, 100n)
    expect(quote).toEqual({
      chainId: 8453,
      maxFeePerGas: 2n * baseFeePerGas + priority,
      maxPriorityFeePerGas: priority,
      preVerificationGas: {
        fixed: 85_000n,
        perByte:
          20n +
          ceilDiv(dataFeePerByteWei * 115n, 100n * (baseFeePerGas + priority))
      }
    })
    // The relayer itself pays the base fee and its tip.
    expect(
      getSliceWalletRelayFees({
        baseFeePerGas,
        chainId: 8453,
        maxPriorityFeePerGas: tip
      })
    ).toEqual({
      maxFeePerGas: 2n * baseFeePerGas + tip,
      maxPriorityFeePerGas: tip
    })
  })

  test("adds only calldata gas per byte where the chain charges no data fee", () => {
    const quote = getSliceWalletRelayQuote({
      baseFeePerGas: 116_701_738n,
      chainId: 1,
      dataFeePerByteWei: 0n,
      maxPriorityFeePerGas: 11_757n
    })
    expect(quote?.preVerificationGas).toEqual({ fixed: 85_000n, perByte: 20n })
  })

  test("is none where the relayer's price or the operation's is above the chain's caps", () => {
    const envelope = getSliceWalletExecutionSafetyEnvelope(1)
    // The relayer itself wouldn't send at twice this base fee.
    expect(
      getSliceWalletRelayQuote({
        baseFeePerGas: envelope.maxFeePerGas / 2n + 1n,
        chainId: 1,
        dataFeePerByteWei: 0n,
        maxPriorityFeePerGas: 0n
      })
    ).toBeNull()
    // The relayer would, and the margin gives way at the caps: the
    // operation is still priced, never above them, never below the relayer.
    const baseFeePerGas = (envelope.maxFeePerGas - 1n) / 2n
    expect(
      getSliceWalletRelayFees({
        baseFeePerGas,
        chainId: 1,
        maxPriorityFeePerGas: 0n
      })
    ).not.toBeNull()
    const capped = getSliceWalletRelayQuote({
      baseFeePerGas,
      chainId: 1,
      dataFeePerByteWei: 0n,
      maxPriorityFeePerGas: 0n
    })
    expect(capped?.maxFeePerGas).toBe(envelope.maxFeePerGas)
    const tipAtCap = getSliceWalletRelayQuote({
      baseFeePerGas: 1n,
      chainId: 1,
      dataFeePerByteWei: 0n,
      maxPriorityFeePerGas: envelope.maxPriorityFeePerGas
    })
    expect(tipAtCap?.maxPriorityFeePerGas).toBe(envelope.maxPriorityFeePerGas)
    expect(
      getSliceWalletRelayQuote({
        baseFeePerGas: 1n,
        chainId: 1,
        dataFeePerByteWei: -1n,
        maxPriorityFeePerGas: 0n
      })
    ).toBeNull()
  })

  test("keeps 15% and a minimum for each gas group", () => {
    expect(getSliceWalletRelayMargin(1)).toEqual({
      minimumWei: 10_000_000_000_000n,
      percent: 15n
    })
    for (const chainId of [10, 8453, 42161, 31337])
      expect(getSliceWalletRelayMargin(chainId)).toEqual({
        minimumWei: 3_000_000_000_000n,
        percent: 15n
      })
  })
})

/** A change of four calls, as the main passkey signs one. */
const changeOn = (
  chainId: number,
  fees: {
    baseFeePerGas: bigint
    dataFeePerByteWei: bigint
    maxPriorityFeePerGas: bigint
  }
) => {
  const quote = getSliceWalletRelayQuote({ chainId, ...fees })
  if (quote === null) throw new Error("The chain can't be priced.")
  const budget = getSliceWalletAccountChangeGas({ callCount: 4, chainId })
  const size = getSliceWalletRelayOperationSize({
    callData: `0x${"ab".repeat(1_300)}`,
    signature: getSliceWalletRootDummySignature(chainId)
  })
  const gas = getSliceWalletRelayOperationGas({
    ...budget,
    chainId,
    quote,
    size
  })
  const base =
    quote.preVerificationGas.fixed +
    quote.preVerificationGas.perByte * BigInt(size)
  // What EntryPoint charges for each gas unit, and the gas it may charge.
  const charged = chargedPrice(fees.baseFeePerGas, gas)
  const limits =
    gas.callGasLimit + gas.verificationGasLimit + gas.preVerificationGas
  return { base, budget, charged, gas, limits, quote }
}

describe("an operation's gas at a quote", () => {
  test("on Base: the shortfall below the rollups' minimum goes in preVerificationGas", () => {
    const baseFeePerGas = 5_001_473n
    const tip = 1_000_000n
    const { base, budget, charged, gas, quote } = changeOn(8453, {
      baseFeePerGas,
      dataFeePerByteWei: 10_682_892n,
      maxPriorityFeePerGas: tip
    })
    expect(gas.callGasLimit).toBe(budget.callGasLimit)
    expect(gas.verificationGasLimit).toBe(budget.verificationGasLimit)
    // The price is the quote's: what the minimum asks fits in the gas.
    expect(gas.maxFeePerGas).toBe(quote.maxFeePerGas)
    expect(gas.maxPriorityFeePerGas).toBe(quote.maxPriorityFeePerGas)
    const relayerPrice = baseFeePerGas + tip
    const marginPerGas = charged - relayerPrice
    // 15% alone falls short of 0.000003 ETH: the rest is added to
    // preVerificationGas at the charged price.
    expect(
      (base + budget.callGasLimit + budget.verificationGasLimit) * marginPerGas
    ).toBeLessThan(3_000_000_000_000n)
    expect(gas.preVerificationGas).toBeGreaterThan(base)
    expect(gas.preVerificationGas).toBeLessThanOrEqual(
      sliceWalletRelayLimits.operation.preVerificationGas
    )
    // Every gas unit charged: the margin reaches the minimum.
    const topUp = gas.preVerificationGas - base
    const margin =
      (base + budget.callGasLimit + budget.verificationGasLimit) *
        marginPerGas +
      topUp * charged
    expect(margin).toBeGreaterThanOrEqual(3_000_000_000_000n)
    // And within one gas unit's price and a wei a gas of it.
    expect(margin - 3_000_000_000_000n).toBeLessThan(
      charged +
        gas.callGasLimit +
        gas.verificationGasLimit +
        gas.preVerificationGas
    )
  })

  test("on Ethereum: 15% already reaches the minimum, and nothing is added", () => {
    const baseFeePerGas = 116_701_738n
    const tip = 11_757n
    const { base, charged, gas, limits, quote } = changeOn(1, {
      baseFeePerGas,
      dataFeePerByteWei: 0n,
      maxPriorityFeePerGas: tip
    })
    expect(gas.preVerificationGas).toBe(base)
    expect(gas.maxFeePerGas).toBe(quote.maxFeePerGas)
    expect(gas.maxPriorityFeePerGas).toBe(quote.maxPriorityFeePerGas)
    expect(limits * (charged - (baseFeePerGas + tip))).toBeGreaterThanOrEqual(
      10_000_000_000_000n
    )
  })

  test("raises the price for what the cap on preVerificationGas leaves short", () => {
    const chainId = 8453
    // A rollup at almost nothing a gas: the minimum is far above the gas.
    const quote = getSliceWalletRelayQuote({
      baseFeePerGas: 100n,
      chainId,
      dataFeePerByteWei: 0n,
      maxPriorityFeePerGas: 0n
    })
    if (quote === null) throw new Error("The chain can't be priced.")
    const callGasLimit = 200_000n
    const verificationGasLimit = 100_000n
    const gas = getSliceWalletRelayOperationGas({
      callGasLimit,
      chainId,
      quote,
      size: 1_000,
      verificationGasLimit
    })
    const cap =
      getSliceWalletExecutionSafetyEnvelope(chainId).maxPreVerificationGas <
      sliceWalletRelayLimits.operation.preVerificationGas
        ? getSliceWalletExecutionSafetyEnvelope(chainId).maxPreVerificationGas
        : sliceWalletRelayLimits.operation.preVerificationGas
    expect(gas.preVerificationGas).toBe(cap)
    const raise = gas.maxPriorityFeePerGas - quote.maxPriorityFeePerGas
    expect(raise).toBeGreaterThan(0n)
    // Both fees move together: the base fee's room stays as quoted.
    expect(gas.maxFeePerGas - quote.maxFeePerGas).toBe(raise)
    // Every gas unit charged at the raised price: the minimum is reached.
    // The relayer spends the operation's own gas at its price; the gas added
    // to preVerificationGas it never spends.
    const charged = chargedPrice(100n, gas)
    const relayer = 100n
    const base = 85_000n + 20n * 1_000n
    const topUp = gas.preVerificationGas - base
    expect(
      (callGasLimit + verificationGasLimit + base) * (charged - relayer) +
        topUp * charged
    ).toBeGreaterThanOrEqual(3_000_000_000_000n)
  })

  test("adds nothing where the margin is above the minimum", () => {
    const quote = getSliceWalletRelayQuote({
      baseFeePerGas: 20_000_000_000n,
      chainId: 1,
      dataFeePerByteWei: 0n,
      maxPriorityFeePerGas: 1_000_000_000n
    })
    if (quote === null) throw new Error("The chain can't be priced.")
    const gas = getSliceWalletRelayOperationGas({
      callGasLimit: 300_000n,
      chainId: 1,
      quote,
      size: 900,
      verificationGasLimit: 160_000n
    })
    expect(gas).toEqual({
      callGasLimit: 300_000n,
      maxFeePerGas: quote.maxFeePerGas,
      maxPriorityFeePerGas: quote.maxPriorityFeePerGas,
      preVerificationGas: 85_000n + 20n * 900n,
      verificationGasLimit: 160_000n
    })
  })
})
