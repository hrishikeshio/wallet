import { describe, expect, test } from "bun:test"
import { getSliceWalletExecutionSafetyEnvelope } from "../executionSafety"
import { getSliceWalletRootDummySignature } from "../rootValidator"
import { getSliceWalletAccountChangeGas } from "../rotation/estimate"
import { getSliceWalletRelayOperationSize } from "./batch"
import { getSliceWalletRelayFees } from "./fees"
import { sliceWalletRelayLimits } from "./limits"
import {
  getSliceWalletRelayOperationGas,
  getSliceWalletRelayQuote
} from "./quote"
import { addOwnerOf, markersOf, second, targetAt } from "./test/relayFixtures"

/** An owner's addition and the target's markers, as a change makes them. */
const addition = [addOwnerOf(second), ...markersOf(targetAt(1))]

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

  test("keeps 15% and a minimum on Ethereum and on a rollup, a local chain's a rollup's", () => {
    expect(sliceWalletRelayLimits.margin).toEqual({
      l1: { minimumWei: 10_000_000_000_000n, percent: 15n },
      rollup: { minimumWei: 3_000_000_000_000n, percent: 15n }
    })
    // At a base fee of 1 a gas the minimum is all of the margin: the local
    // chain tops up to the rollups' 0.000003 ETH, Ethereum to 0.00001.
    const topUpOn = (chainId: number) => {
      const quote = getSliceWalletRelayQuote({
        baseFeePerGas: 1n,
        chainId,
        dataFeePerByteWei: 0n,
        maxPriorityFeePerGas: 0n
      })
      if (quote === null) throw new Error("The chain can't be priced.")
      return getSliceWalletRelayOperationGas({
        callGasLimit: 30_000n,
        chainId,
        quote,
        size: 100,
        verificationGasLimit: 100_000n
      })
    }
    for (const chainId of [8453, 31_337])
      expect(topUpOn(chainId)?.maxPriorityFeePerGas).toBe(
        topUpOn(8453)?.maxPriorityFeePerGas
      )
    expect(topUpOn(1)?.maxPriorityFeePerGas).toBeGreaterThan(
      topUpOn(8453)?.maxPriorityFeePerGas ?? 0n
    )
  })
})

/** An owner's addition and the markers, as a passkey signs one. */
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
  const budget = getSliceWalletAccountChangeGas({
    calls: addition,
    chainId,
    owners: 1
  })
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
  if (gas === null) throw new Error("The operation can't be priced.")
  const base =
    quote.preVerificationGas.fixed +
    quote.preVerificationGas.perByte * BigInt(size)
  // What EntryPoint charges for each gas unit, and the gas it may charge.
  const charged = chargedPrice(fees.baseFeePerGas, gas)
  const limits =
    gas.callGasLimit + gas.verificationGasLimit + gas.preVerificationGas
  return { base, budget, charged, gas, limits, quote }
}

/**
 * The least margin an operation leaves the relayer, whatever gas it uses,
 * under EntryPoint 0.9's rule: unused verification gas costs nothing, and a
 * tenth of the call gas left unused is charged once more than 40,000 is.
 * `base` is the operation's `preVerificationGas` before Slice's top-up: what
 * it adds the relayer never spends.
 */
const leastMargin = ({
  base,
  charged,
  gas,
  relayerPrice
}: {
  base: bigint
  charged: bigint
  gas: NonNullable<ReturnType<typeof getSliceWalletRelayOperationGas>>
  relayerPrice: bigint
}) => {
  const topUp = gas.preVerificationGas - base
  const margins = [0n, gas.verificationGasLimit].flatMap((verification) =>
    [
      0n,
      gas.callGasLimit - 40_001n,
      gas.callGasLimit - 40_000n,
      gas.callGasLimit
    ].map((call) => {
      const unused = gas.callGasLimit - call
      const penalty = unused > 40_000n ? unused / 10n : 0n
      return (
        (base + verification + call + penalty) * (charged - relayerPrice) +
        topUp * charged
      )
    })
  )
  return margins.reduce((left, right) => (right < left ? right : left))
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
    // The price is at least the quote's: what preVerificationGas can't hold
    // of the minimum raises both fees alike.
    expect(gas.maxPriorityFeePerGas).toBeGreaterThanOrEqual(
      quote.maxPriorityFeePerGas
    )
    expect(gas.maxFeePerGas - quote.maxFeePerGas).toBe(
      gas.maxPriorityFeePerGas - quote.maxPriorityFeePerGas
    )
    const relayerPrice = baseFeePerGas + tip
    // What EntryPoint charges whatever the operation uses falls short of
    // 0.000003 ETH: the rest is added to preVerificationGas.
    expect(gas.preVerificationGas).toBeGreaterThan(base)
    expect(gas.preVerificationGas).toBeLessThanOrEqual(
      sliceWalletRelayLimits.operation.preVerificationGas
    )
    expect(
      leastMargin({ base, charged, gas, relayerPrice })
    ).toBeGreaterThanOrEqual(3_000_000_000_000n)
    // And never above it by more than one gas unit's price at the least.
    expect(
      leastMargin({ base, charged, gas, relayerPrice }) - 3_000_000_000_000n
    ).toBeLessThan(charged + gas.callGasLimit + gas.preVerificationGas)
  })

  test("on Ethereum: the margin reaches 0.00001 ETH whatever gas the operation uses", () => {
    const baseFeePerGas = 116_701_738n
    const tip = 11_757n
    const { base, charged, gas, quote } = changeOn(1, {
      baseFeePerGas,
      dataFeePerByteWei: 0n,
      maxPriorityFeePerGas: tip
    })
    expect(gas.maxFeePerGas).toBe(quote.maxFeePerGas)
    expect(gas.maxPriorityFeePerGas).toBe(quote.maxPriorityFeePerGas)
    expect(
      leastMargin({ base, charged, gas, relayerPrice: baseFeePerGas + tip })
    ).toBeGreaterThanOrEqual(10_000_000_000_000n)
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
    if (gas === null) throw new Error("The operation can't be priced.")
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
    expect(topUp).toBeGreaterThan(0n)
    expect(
      leastMargin({ base, charged, gas, relayerPrice: relayer })
    ).toBeGreaterThanOrEqual(3_000_000_000_000n)
  })

  test("repays what else it pays for: in preVerificationGas as the cap leaves room, the rest in its fees", () => {
    const chainId = 8453
    // A price at which its own margin is above the minimum: nothing tops it up.
    const baseFeePerGas = 2_000_000_000n
    const tip = 100_000_000n
    const quote = getSliceWalletRelayQuote({
      baseFeePerGas,
      chainId,
      dataFeePerByteWei: 0n,
      maxPriorityFeePerGas: tip
    })
    if (quote === null) throw new Error("The chain can't be priced.")
    const at = (repaysGas: bigint) => {
      const gas = getSliceWalletRelayOperationGas({
        callGasLimit: 200_000n,
        chainId,
        quote,
        repaysGas,
        size: 1_000,
        verificationGasLimit: 100_000n
      })
      if (gas === null) throw new Error("The operation can't be priced.")
      return gas
    }
    const own = at(0n)
    expect(own.preVerificationGas).toBe(85_000n + 20n * 1_000n)
    // Within the cap: every gas unit of it in preVerificationGas, charged in
    // full at whatever the base fee comes to.
    expect(at(100_000n)).toEqual({
      ...own,
      preVerificationGas: own.preVerificationGas + 100_000n
    })
    // Past it: preVerificationGas at the cap, and the rest, at the quote's
    // most per gas, raises both fees for every gas unit always charged.
    const cap = sliceWalletRelayLimits.operation.preVerificationGas
    const past = at(cap)
    expect(past.preVerificationGas).toBe(cap)
    const raise = past.maxPriorityFeePerGas - own.maxPriorityFeePerGas
    expect(past.maxFeePerGas - own.maxFeePerGas).toBe(raise)
    const alwaysCharged = cap + (200_000n * 10n) / 100n
    expect(raise).toBe(
      ceilDiv(own.preVerificationGas * quote.maxFeePerGas, alwaysCharged)
    )
    // So what it repays covers the relayer's gas for it at its own price, at
    // the next base fee and at twice it.
    for (const base of [baseFeePerGas, 2n * baseFeePerGas])
      expect(
        (past.preVerificationGas - own.preVerificationGas) *
          chargedPrice(base, past) +
          raise * alwaysCharged
      ).toBeGreaterThanOrEqual(cap * (base + tip))
  })

  test("prices nothing where its data needs more gas than preVerificationGas may carry", () => {
    // Ethereum's data fee spikes while Base costs 0.002 gwei a gas: an
    // operation of this size is quoted more preVerificationGas than the cap
    // lets it carry, and raising its fees would charge the rest again on
    // every gas unit it uses.
    const chainId = 8453
    const quote = getSliceWalletRelayQuote({
      baseFeePerGas: 2_000_000n,
      chainId,
      dataFeePerByteWei: 1_500_000_000n,
      maxPriorityFeePerGas: 1_000_000n
    })
    if (quote === null) throw new Error("The chain can't be priced.")
    const budget = getSliceWalletAccountChangeGas({
      calls: addition,
      chainId,
      owners: 1
    })
    const size = getSliceWalletRelayOperationSize({
      callData: `0x${"ab".repeat(1_300)}`,
      signature: getSliceWalletRootDummySignature(chainId)
    })
    expect(
      quote.preVerificationGas.fixed +
        quote.preVerificationGas.perByte * BigInt(size)
    ).toBeGreaterThan(sliceWalletRelayLimits.operation.preVerificationGas)
    expect(
      getSliceWalletRelayOperationGas({ ...budget, chainId, quote, size })
    ).toBeNull()
  })

  test("prices nothing where the chain's fee caps leave no room for the raise", () => {
    const chainId = 8453
    const envelope = getSliceWalletExecutionSafetyEnvelope(chainId)
    // Fees quoted at the chain's caps, and a data fee past the cap on
    // preVerificationGas: no raise fits.
    const quote = getSliceWalletRelayQuote({
      baseFeePerGas: 9_000_000_000n,
      chainId,
      dataFeePerByteWei: 20_000_000_000_000n,
      maxPriorityFeePerGas: 2_000_000_000n
    })
    if (quote === null) throw new Error("The chain can't be priced.")
    expect(quote.maxFeePerGas).toBe(envelope.maxFeePerGas)
    const size = 4_000
    expect(
      quote.preVerificationGas.fixed +
        quote.preVerificationGas.perByte * BigInt(size)
    ).toBeGreaterThan(sliceWalletRelayLimits.operation.preVerificationGas)
    expect(
      getSliceWalletRelayOperationGas({
        callGasLimit: 300_000n,
        chainId,
        quote,
        size,
        verificationGasLimit: 170_000n
      })
    ).toBeNull()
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
