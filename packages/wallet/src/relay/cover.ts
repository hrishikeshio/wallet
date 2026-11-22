import { type Hex, size } from "viem"
import type { SliceWalletRelayQuote } from "../types/relay"
import type { SliceWalletRotationGas } from "../types/rotation"
import { sliceWalletRelayLimits } from "./limits"

const ceilDiv = (numerator: bigint, denominator: bigint) =>
  denominator === 0n ? 0n : (numerator + denominator - 1n) / denominator

/**
 * What a chain's catch-up costs the relayer there, as gas at the chain's
 * price: each of `copies` as `copy` (a change's verification and call
 * budget, `getSliceWalletAccountChangeGas`, and its bytes in `handleOps`)
 * with EntryPoint's overhead, and, with `deployment` (the creation's
 * factory data), the relayer's deployment at its cap with its bytes; each
 * as a transaction of its own (`fixed`), its bytes at the quote's price
 * for one (`perByte`). What an operation sent after them repays
 * (`repaysGas`).
 */
export const getSliceWalletRelayCatchUpGas = ({
  copies,
  copy,
  deployment = null,
  quote
}: {
  copies: number
  copy: { callGasLimit: bigint; size: number; verificationGasLimit: bigint }
  deployment?: Hex | null
  quote: Pick<SliceWalletRelayQuote, "preVerificationGas">
}) => {
  const { fixed, perByte } = quote.preVerificationGas
  const each =
    copy.verificationGasLimit +
    copy.callGasLimit +
    sliceWalletRelayLimits.operationOverheadGas +
    fixed +
    perByte * BigInt(copy.size)
  return (
    BigInt(copies) * each +
    (deployment === null
      ? 0n
      : sliceWalletRelayLimits.deploymentGas +
        fixed +
        perByte * BigInt(size(deployment)))
  )
}

/**
 * The most an operation priced at its chain's quote costs whoever pays its
 * gas, in wei: every gas unit it may be charged at its most per gas.
 */
export const getSliceWalletRelayOperationCost = (gas: SliceWalletRotationGas) =>
  (gas.verificationGasLimit + gas.callGasLimit + gas.preVerificationGas) *
  gas.maxFeePerGas

/**
 * The gas at a chain's quote that repays `costWei` spent on another chain:
 * at the price the quote expects EntryPoint to charge for each gas unit
 * (the next base fee and its priority fee).
 */
export const getSliceWalletRelayCoverGas = ({
  costWei,
  quote
}: {
  costWei: bigint
  quote: Pick<SliceWalletRelayQuote, "maxFeePerGas" | "maxPriorityFeePerGas">
}) => {
  const baseFeePerGas = (quote.maxFeePerGas - quote.maxPriorityFeePerGas) / 2n
  return ceilDiv(costWei, baseFeePerGas + quote.maxPriorityFeePerGas)
}
