import { describe, expect, test } from "bun:test"
import { getSliceWalletExecutionSafetyEnvelope } from "../executionSafety"
import {
  getSliceWalletRelayFees,
  getSliceWalletRelayReplacementFees,
  getSliceWalletRelayShortfall,
  isSliceWalletRelayCostWithinCeiling,
  isSliceWalletRelayFeeWithinCaps
} from "./fees"

const chainId = 8453
const envelope = getSliceWalletExecutionSafetyEnvelope(chainId)
const gwei = 1_000_000_000n

describe("the fees of the relayer's own transaction", () => {
  test("are the node's tip, and twice the base fee and the tip at most", () => {
    expect(
      getSliceWalletRelayFees({
        baseFeePerGas: 3n * gwei,
        chainId,
        maxPriorityFeePerGas: gwei
      })
    ).toEqual({ maxFeePerGas: 7n * gwei, maxPriorityFeePerGas: gwei })
    expect(
      getSliceWalletRelayFees({
        baseFeePerGas: 0n,
        chainId,
        maxPriorityFeePerGas: 0n
      })
    ).toEqual({ maxFeePerGas: 0n, maxPriorityFeePerGas: 0n })
  })

  test("never tip more than the chain's cap", () => {
    expect(
      getSliceWalletRelayFees({
        baseFeePerGas: gwei,
        chainId,
        maxPriorityFeePerGas: envelope.maxPriorityFeePerGas + 1n
      })
    ).toEqual({
      maxFeePerGas: 2n * gwei + envelope.maxPriorityFeePerGas,
      maxPriorityFeePerGas: envelope.maxPriorityFeePerGas
    })
  })

  test("are refused above the chain's fee cap, and taken at it", () => {
    const tip = gwei
    const atCap = (envelope.maxFeePerGas - tip) / 2n
    expect(
      getSliceWalletRelayFees({
        baseFeePerGas: atCap,
        chainId,
        maxPriorityFeePerGas: tip
      })
    ).toEqual({ maxFeePerGas: 2n * atCap + tip, maxPriorityFeePerGas: tip })
    expect(
      getSliceWalletRelayFees({
        baseFeePerGas: atCap + 1n,
        chainId,
        maxPriorityFeePerGas: tip
      })
    ).toBeNull()
    expect(
      getSliceWalletRelayFees({
        baseFeePerGas: -1n,
        chainId,
        maxPriorityFeePerGas: tip
      })
    ).toBeNull()
  })
})

describe("what signs the relayer's transactions", () => {
  test("takes fees at the chain's caps, and none past either", () => {
    const within = (maxFeePerGas: bigint, maxPriorityFeePerGas: bigint) =>
      isSliceWalletRelayFeeWithinCaps({
        chainId,
        maxFeePerGas,
        maxPriorityFeePerGas
      })
    expect(within(0n, 0n)).toBe(true)
    expect(within(3n * gwei, gwei)).toBe(true)
    expect(within(envelope.maxFeePerGas, envelope.maxPriorityFeePerGas)).toBe(
      true
    )
    expect(within(envelope.maxFeePerGas + 1n, gwei)).toBe(false)
    expect(
      within(envelope.maxFeePerGas, envelope.maxPriorityFeePerGas + 1n)
    ).toBe(false)
    // A tip is never more than the most a transaction pays, or negative.
    expect(within(gwei, gwei + 1n)).toBe(false)
    expect(within(gwei, -1n)).toBe(false)
  })
})

describe("a relay's cost", () => {
  test("is within the chain's ceiling up to it, and not past it", () => {
    expect(
      isSliceWalletRelayCostWithinCeiling({ chainId, estimatedCostWei: 0n })
    ).toBe(true)
    expect(
      isSliceWalletRelayCostWithinCeiling({
        chainId,
        estimatedCostWei: envelope.maxNativeCostWei
      })
    ).toBe(true)
    expect(
      isSliceWalletRelayCostWithinCeiling({
        chainId,
        estimatedCostWei: envelope.maxNativeCostWei + 1n
      })
    ).toBe(false)
  })
})

describe("a replacement's fees", () => {
  const current = { maxFeePerGas: 8n * gwei, maxPriorityFeePerGas: gwei }

  test("raise both fees by an eighth at least", () => {
    expect(
      getSliceWalletRelayReplacementFees({ chainId, current, suggested: null })
    ).toEqual({
      maxFeePerGas: 9n * gwei,
      maxPriorityFeePerGas: (9n * gwei) / 8n
    })
    // Rounded up: a wei short is no replacement to a node.
    expect(
      getSliceWalletRelayReplacementFees({
        chainId,
        current: { maxFeePerGas: 9n, maxPriorityFeePerGas: 1n },
        suggested: null
      })
    ).toEqual({ maxFeePerGas: 11n, maxPriorityFeePerGas: 2n })
  })

  test("follow the chain's suggestion when it asks for more", () => {
    const suggested = {
      maxFeePerGas: 15n * gwei,
      maxPriorityFeePerGas: (3n * gwei) / 2n
    }
    expect(
      getSliceWalletRelayReplacementFees({ chainId, current, suggested })
    ).toEqual(suggested)
    // Each fee on its own: the higher of the raise and the suggestion.
    expect(
      getSliceWalletRelayReplacementFees({
        chainId,
        current,
        suggested: { ...suggested, maxPriorityFeePerGas: 1n }
      })
    ).toEqual({
      maxFeePerGas: 15n * gwei,
      maxPriorityFeePerGas: (9n * gwei) / 8n
    })
    // A suggestion below the raise does not lower it.
    expect(
      getSliceWalletRelayReplacementFees({
        chainId,
        current,
        suggested: { maxFeePerGas: gwei, maxPriorityFeePerGas: 1n }
      })
    ).toEqual({
      maxFeePerGas: 9n * gwei,
      maxPriorityFeePerGas: (9n * gwei) / 8n
    })
  })

  test("stop at the chain's caps", () => {
    const atCap = {
      maxFeePerGas: (envelope.maxFeePerGas * 8n) / 9n,
      maxPriorityFeePerGas: gwei
    }
    expect(
      getSliceWalletRelayReplacementFees({
        chainId,
        current: atCap,
        suggested: null
      })?.maxFeePerGas
    ).toBeLessThanOrEqual(envelope.maxFeePerGas)
    expect(
      getSliceWalletRelayReplacementFees({
        chainId,
        current: { ...atCap, maxFeePerGas: atCap.maxFeePerGas + 1n },
        suggested: null
      })
    ).toBeNull()
    expect(
      getSliceWalletRelayReplacementFees({
        chainId,
        current: {
          maxFeePerGas: 20n * gwei,
          maxPriorityFeePerGas: envelope.maxPriorityFeePerGas
        },
        suggested: null
      })
    ).toBeNull()
  })
})

describe("what an account lacks to pay for an operation", () => {
  const gas = {
    callGasLimit: 300_000n,
    maxFeePerGas: 1_000n,
    maxPriorityFeePerGas: 100n,
    preVerificationGas: 100_000n,
    verificationGasLimit: 200_000n
  }
  // Its prefund: every gas limit at its most fee.
  const prefund = 600_000n * 1_000n

  test("is its prefund less the account's ETH and EntryPoint deposit there", () => {
    expect(
      getSliceWalletRelayShortfall({
        funds: { balance: 100_000_000n, deposit: 200_000_000n },
        gas
      })
    ).toBe(prefund - 300_000_000n)
    expect(
      getSliceWalletRelayShortfall({
        funds: { balance: prefund, deposit: 0n },
        gas
      })
    ).toBe(0n)
    // A state with no read of the account's funds holds none.
    expect(getSliceWalletRelayShortfall({ gas })).toBe(prefund)
  })

  test("is nothing for an operation that charges no fee", () => {
    expect(
      getSliceWalletRelayShortfall({
        gas: { ...gas, maxFeePerGas: 0n, maxPriorityFeePerGas: 0n }
      })
    ).toBe(0n)
  })
})
