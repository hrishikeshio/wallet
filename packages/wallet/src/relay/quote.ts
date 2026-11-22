import { getSliceWalletExecutionSafetyEnvelope } from "../executionSafety"
import type { SliceWalletRelayQuote } from "../types/relay"
import type { SliceWalletRotationGas } from "../types/rotation"
import { getSliceWalletRelayFees } from "./fees"
import { sliceWalletRelayLimits } from "./limits"

const ceilDiv = (numerator: bigint, denominator: bigint) =>
  denominator === 0n ? 0n : (numerator + denominator - 1n) / denominator

const least = (left: bigint, right: bigint) => (left < right ? left : right)

/**
 * EntryPoint 0.9 charges this percentage of the call gas an operation
 * leaves unused once more than the threshold is (`AccountChangeGas.t.sol`).
 */
const unusedGasPenaltyPercent = 10n
const unusedGasPenaltyThreshold = 40_000n

/**
 * Slice's margin on a chain (`sliceWalletRelayLimits.margin`): Ethereum's,
 * or a rollup's, a local chain's included.
 */
const marginOf = (chainId: number) =>
  sliceWalletRelayLimits.margin[chainId === 1 ? "l1" : "rollup"]

/**
 * The price an operation the account pays for is signed at on a chain, from
 * what the relayer reads of it: the next block's base fee, the tip its node
 * suggests, and the chain's fee for a byte of a transaction's data (0 where
 * the chain has none). Null when the relayer itself wouldn't send at that
 * price (`getSliceWalletRelayFees`).
 *
 * The relayer expects to pay `baseFeePerGas + tip` for each gas unit. The
 * operation's priority fee is that tip plus `percent` of that expected price
 * (`sliceWalletRelayLimits.margin`), and its most twice the base fee plus
 * that priority fee; where that would pass the chain's caps the margin is
 * cut down to them. EntryPoint charges the account
 * `min(maxFeePerGas, baseFee + maxPriorityFeePerGas)` for each gas unit it
 * counts and repays the relayer, which paid `baseFee + tip`: the difference
 * stays with it. Arbitrum ignores a transaction's tip, and EntryPoint still
 * charges it, so the margin holds there too.
 *
 * `preVerificationGas` is `fixed + perByte × size`, `size` the operation's
 * bytes in `handleOps` (`getSliceWalletRelayOperationSize`): `fixed` the gas
 * EntryPoint doesn't measure (the transaction's 21,000 and its own
 * handling), `perByte` calldata gas and the chain's data fee for a byte
 * taken `percent` above the read and turned to gas at the operation's
 * expected price.
 */
export const getSliceWalletRelayQuote = ({
  baseFeePerGas,
  chainId,
  dataFeePerByteWei,
  maxPriorityFeePerGas
}: {
  /** The next block's base fee. */
  baseFeePerGas: bigint
  chainId: number
  /** The chain's data fee for one byte of a transaction, in wei. */
  dataFeePerByteWei: bigint
  /** The node's suggested tip (`eth_maxPriorityFeePerGas`). */
  maxPriorityFeePerGas: bigint
}): SliceWalletRelayQuote | null => {
  const relayer = getSliceWalletRelayFees({
    baseFeePerGas,
    chainId,
    maxPriorityFeePerGas
  })
  if (relayer === null || dataFeePerByteWei < 0n) return null
  const { percent } = marginOf(chainId)
  const envelope = getSliceWalletExecutionSafetyEnvelope(chainId)
  const expected = baseFeePerGas + relayer.maxPriorityFeePerGas
  // Near the chain's caps the margin gives way, never the relayer's own
  // price: what is repaid still covers what is sent (the worth check).
  const priority = least(
    relayer.maxPriorityFeePerGas + ceilDiv(expected * percent, 100n),
    least(
      envelope.maxPriorityFeePerGas,
      envelope.maxFeePerGas - 2n * baseFeePerGas
    )
  )
  // Within the chain's caps by construction: the relayer's own fees are
  // (`getSliceWalletRelayFees`), and the priority fee is cut to both.
  const quote = {
    maxFeePerGas: 2n * baseFeePerGas + priority,
    maxPriorityFeePerGas: priority
  }
  const charged = baseFeePerGas + priority
  const { fixedGas, perByteGas } = sliceWalletRelayLimits.preVerificationGas
  return {
    chainId,
    ...quote,
    preVerificationGas: {
      fixed: fixedGas,
      perByte:
        perByteGas +
        ceilDiv(dataFeePerByteWei * (100n + percent), 100n * charged)
    }
  }
}

/**
 * Every gas field of an operation the account pays for on a chain, at a
 * quote (`getSliceWalletRelayQuote`), for its `callGasLimit` and
 * `verificationGasLimit` and its `size` in bytes.
 *
 * `preVerificationGas` is at most the chain's cap on it, and Slice's
 * minimum (`sliceWalletRelayLimits.margin`) is reached on top: the margin is
 * counted on the gas EntryPoint charges whatever the operation uses, its
 * `preVerificationGas` and a tenth of its call gas (EntryPoint 0.9 charges
 * that much of what is left unused past 40,000; unused verification gas
 * costs nothing). Where that comes to less than the chain's `minimumWei`,
 * the difference is added to `preVerificationGas` at the signed price, up to
 * the cap. What the cap leaves out of the minimum raises both fees by as
 * much for each gas unit EntryPoint always charges. Null where the quoted
 * `fixed + perByte × size` (the gas and data fee preVerificationGas repays)
 * is above the cap, since a raise would charge it again on every gas unit
 * the operation uses, or where the chain's fee caps leave no room for the
 * raise: the chain is not priced, and nothing is signed for it.
 *
 * `repaysGas` is what else the operation repays the relayer, as gas at this
 * chain's price (`getSliceWalletRelayCoverGas`): the catch-up sent before
 * it, or another chain's operation it pays for. It is charged after the
 * minimum: into `preVerificationGas` as far as the cap leaves room, the
 * rest as a raise of both fees, counted at the quote's most per gas.
 */
export const getSliceWalletRelayOperationGas = ({
  callGasLimit,
  chainId,
  quote,
  repaysGas = 0n,
  size,
  verificationGasLimit
}: {
  callGasLimit: bigint
  chainId: number
  quote: Pick<
    SliceWalletRelayQuote,
    "maxFeePerGas" | "maxPriorityFeePerGas" | "preVerificationGas"
  >
  /** Gas it repays besides its own, at this chain's price. */
  repaysGas?: bigint
  /** The operation's bytes in `handleOps`, with a signature of its size. */
  size: number
  verificationGasLimit: bigint
}): SliceWalletRotationGas | null => {
  const { minimumWei, percent } = marginOf(chainId)
  const envelope = getSliceWalletExecutionSafetyEnvelope(chainId)
  const base =
    quote.preVerificationGas.fixed +
    quote.preVerificationGas.perByte * BigInt(size)
  const baseFeePerGas = (quote.maxFeePerGas - quote.maxPriorityFeePerGas) / 2n
  const charged = baseFeePerGas + quote.maxPriorityFeePerGas
  // The relayer's expected price is the charged one less the margin on it,
  // rounded up: what is counted as kept is never more than what is.
  const marginPerGas = charged - ceilDiv(charged * 100n, 100n + percent)
  // What EntryPoint charges of the call gas even when the calls use none.
  const alwaysCharged =
    callGasLimit > unusedGasPenaltyThreshold
      ? (callGasLimit * unusedGasPenaltyPercent) / 100n
      : 0n
  const cap = least(
    envelope.maxPreVerificationGas,
    sliceWalletRelayLimits.operation.preVerificationGas
  )
  if (base > cap) return null
  const kept = (alwaysCharged + base) * marginPerGas
  const shortfall = minimumWei > kept ? minimumWei - kept : 0n
  const topUp = least(ceilDiv(shortfall, charged), cap - base)
  // What else it repays, as gas EntryPoint charges in full: at whatever the
  // base fee comes to, as the relayer's spend on it is.
  const covering = least(repaysGas, cap - base - topUp)
  const preVerificationGas = base + topUp + covering
  const shortOfMinimum = shortfall - topUp * charged
  const left =
    (shortOfMinimum > 0n ? shortOfMinimum : 0n) +
    (repaysGas - covering) * quote.maxFeePerGas
  const raise =
    left > 0n ? ceilDiv(left, alwaysCharged + preVerificationGas) : 0n
  const maxPriorityFeePerGas = quote.maxPriorityFeePerGas + raise
  const maxFeePerGas = quote.maxFeePerGas + raise
  if (
    maxPriorityFeePerGas > envelope.maxPriorityFeePerGas ||
    maxFeePerGas > envelope.maxFeePerGas
  )
    return null
  return {
    callGasLimit,
    maxFeePerGas,
    maxPriorityFeePerGas,
    preVerificationGas,
    verificationGasLimit
  }
}
