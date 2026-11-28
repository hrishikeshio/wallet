import { describe, expect, test } from "bun:test"
import { type Chain, createClient, custom, toHex } from "viem"
import { anvil, arbitrum, base } from "viem/chains"
import type { JsonValue } from "../../types/userOperation"
import {
  createSliceWalletUserOperationFees,
  sliceBundlerGasPriceMethod
} from "./userOperationFees"

/** A client that answers each method from `answers`, and records what it was asked. */
const clientOf = (chain: Chain, answers: Record<string, () => JsonValue>) => {
  const asked: string[] = []
  const client = createClient({
    chain,
    transport: custom({
      request: async ({ method }: { method: string }) => {
        asked.push(method)
        const answer = answers[method]
        if (answer === undefined) throw new Error(`Unexpected ${method}.`)
        return answer()
      }
    })
  })
  return { asked, client }
}

const chainFees = (chain: Chain) =>
  clientOf(chain, {
    eth_getBlockByNumber: () => ({
      baseFeePerGas: toHex(5_000_000n),
      hash: `0x${"11".repeat(32)}`,
      number: "0x1",
      timestamp: "0x1",
      transactions: []
    }),
    eth_maxPriorityFeePerGas: () => toHex(1_000_000n)
  })

describe("a user operation's fees", () => {
  test("are the bundler's own suggestion, as is, with no read of the chain", async () => {
    const chain = chainFees(base)
    const bundler = clientOf(base, {
      [sliceBundlerGasPriceMethod]: () => ({
        baseFee: toHex(5_000_000n),
        priorityFee: toHex(1_000_000n),
        suggested: {
          maxFeePerGas: toHex(8_750_000n),
          maxPriorityFeePerGas: toHex(1_250_000n)
        }
      })
    })
    const fees = createSliceWalletUserOperationFees(chain.client)
    expect(
      await fees.estimateFeesPerGas({ bundlerClient: bundler.client })
    ).toEqual({ maxFeePerGas: 8_750_000n, maxPriorityFeePerGas: 1_250_000n })
    expect(bundler.asked).toEqual([sliceBundlerGasPriceMethod])
    expect(chain.asked).toEqual([])
  })

  test("uses Alto's standard tier on the local Base fork without reading the node tip", async () => {
    const chain = chainFees(anvil)
    const bundler = clientOf(anvil, {
      pimlico_getUserOperationGasPrice: () => ({
        standard: { maxFeePerGas: "0x100", maxPriorityFeePerGas: "0x2" }
      })
    })
    expect(
      await createSliceWalletUserOperationFees(chain.client).estimateFeesPerGas(
        { bundlerClient: bundler.client }
      )
    ).toEqual({ maxFeePerGas: 256n, maxPriorityFeePerGas: 2n })
    expect(bundler.asked).toEqual(["pimlico_getUserOperationGasPrice"])
    expect(chain.asked).toEqual([])
  })

  test("where the bundler can't answer, are the chain's: the base fee 50% up and the node's tip 25% up", async () => {
    const chain = chainFees(base)
    const bundler = clientOf(base, {})
    const fees = createSliceWalletUserOperationFees(chain.client)
    expect(
      await fees.estimateFeesPerGas({ bundlerClient: bundler.client })
    ).toEqual({
      // 5,000,000 × 1.5 + 1,250,000.
      maxFeePerGas: 8_750_000n,
      maxPriorityFeePerGas: 1_250_000n
    })
  })

  test("on Arbitrum, where the tip buys nothing, the node's tip as is", async () => {
    const chain = chainFees(arbitrum)
    const fees = createSliceWalletUserOperationFees(chain.client)
    expect(
      await fees.estimateFeesPerGas({
        bundlerClient: clientOf(arbitrum, {}).client
      })
    ).toEqual({ maxFeePerGas: 8_500_000n, maxPriorityFeePerGas: 1_000_000n })
  })

  test("a suggestion whose tip is above its most is no suggestion", async () => {
    const chain = chainFees(base)
    const bundler = clientOf(base, {
      [sliceBundlerGasPriceMethod]: () => ({
        suggested: {
          maxFeePerGas: toHex(1_000_000n),
          maxPriorityFeePerGas: toHex(2_000_000n)
        }
      })
    })
    const fees = createSliceWalletUserOperationFees(chain.client)
    expect(
      await fees.estimateFeesPerGas({ bundlerClient: bundler.client })
    ).toEqual({ maxFeePerGas: 8_750_000n, maxPriorityFeePerGas: 1_250_000n })
  })
})
