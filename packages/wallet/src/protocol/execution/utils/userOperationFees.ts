import type { Client } from "viem"
import { estimateMaxPriorityFeePerGas, getBlock } from "viem/actions"
import { anvil, arbitrum } from "viem/chains"
import type { JsonValue } from "../../types/userOperation"
import { isHexString, isJsonObject } from "./sliceUserOperationPolicy"

/**
 * The bundler method that answers the fees it suggests for a user operation:
 * its current requirements with the buffers it recommends (Rundler's).
 */
export const sliceBundlerGasPriceMethod = "rundler_getUserOperationGasPrice"

export const getSliceBundlerGasPriceMethod = (chainId?: number) =>
  chainId === anvil.id
    ? "pimlico_getUserOperationGasPrice"
    : sliceBundlerGasPriceMethod

/** `numerator` percent of `value`. */
const percent = (value: bigint, numerator: bigint) => (value * numerator) / 100n

/** The bundler's `suggested` fees, or null where its answer has none. */
const readSuggestedFees = (
  answer: JsonValue,
  tier: "suggested" | "standard"
) => {
  const suggested = isJsonObject(answer) ? answer[tier] : undefined
  if (!isJsonObject(suggested)) return null
  const { maxFeePerGas, maxPriorityFeePerGas } = suggested
  if (!isHexString(maxFeePerGas) || !isHexString(maxPriorityFeePerGas))
    return null
  const fees = {
    maxFeePerGas: BigInt(maxFeePerGas),
    maxPriorityFeePerGas: BigInt(maxPriorityFeePerGas)
  }
  return fees.maxFeePerGas > 0n &&
    fees.maxPriorityFeePerGas <= fees.maxFeePerGas
    ? fees
    : null
}

/**
 * The fees of a user operation a bundler sends, as viem's bundler client asks
 * them (`userOperation.estimateFeesPerGas`): the bundler's own suggestion,
 * as is. It is what that bundler includes without holding the operation
 * (one below its requirement can be accepted and never mined), and anything
 * above it pays the bundler more for nothing.
 *
 * Where the bundler can't answer (another bundler, a local chain), the
 * chain's fees with the same buffers the bundler's suggestion carries: the
 * latest base fee 50% up, for the blocks it may rise before inclusion, and
 * the node's tip 25% up, none on Arbitrum, whose tip buys nothing. The base
 * fee's buffer bounds what the operation may cost, never what it pays: an
 * operation pays the base fee of its block and its tip.
 */
export const createSliceWalletUserOperationFees = (client: Client) => ({
  estimateFeesPerGas: async ({ bundlerClient }: { bundlerClient: Client }) => {
    // The local Base fork runs Alto. Its standard tier is the price it will accept.
    const method = getSliceBundlerGasPriceMethod(client.chain?.id)
    const suggested = await bundlerClient
      .request<{
        Method: typeof method
        Parameters: []
        ReturnType: JsonValue
      }>({ method, params: [] })
      .then(
        (answer) =>
          readSuggestedFees(
            answer,
            method === sliceBundlerGasPriceMethod ? "suggested" : "standard"
          ),
        () => null
      )
    if (suggested !== null) return suggested
    const [block, tip] = await Promise.all([
      getBlock(client, { blockTag: "latest" }),
      estimateMaxPriorityFeePerGas(client)
    ])
    const baseFeePerGas = block.baseFeePerGas ?? 0n
    const maxPriorityFeePerGas =
      client.chain?.id === arbitrum.id ? tip : tip + percent(tip, 25n)
    return {
      maxFeePerGas:
        baseFeePerGas + percent(baseFeePerGas, 50n) + maxPriorityFeePerGas,
      maxPriorityFeePerGas
    }
  }
})
