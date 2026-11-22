import type { Address } from "viem"
import { getSliceWalletExecutionSafetyEnvelope } from "../executionSafety"
import { getSliceWalletReplayablePrefund } from "../rotation/operation"
import type {
  SliceWalletAccountState,
  SliceWalletRotationGas
} from "../types/rotation"

const least = (left: bigint, right: bigint) => (left < right ? left : right)
const most = (left: bigint, right: bigint) => (left > right ? left : right)

/** A replacement raises each fee by an eighth at least, as nodes ask. */
const replacementBump = { denominator: 1_000n, numerator: 1_125n } as const
const bumped = (fee: bigint) =>
  (fee * replacementBump.numerator + replacementBump.denominator - 1n) /
  replacementBump.denominator

/**
 * The fees the relayer's own transaction is sent with on a chain, from the
 * next block's base fee and the tip the node suggests: the tip, at most the
 * chain's `executionSafety.maxPriorityFeePerGas`, and twice the base fee
 * and the tip as the most it pays. Null when that is above the chain's
 * `executionSafety.maxFeePerGas`: nothing is sent at such a price, which is
 * also what keeps a transaction from being stuck below it.
 */
export const getSliceWalletRelayFees = ({
  baseFeePerGas,
  chainId,
  maxPriorityFeePerGas
}: {
  /** The base fee of the block the transaction is sent for. */
  baseFeePerGas: bigint
  chainId: number
  /** The node's suggestion (`eth_maxPriorityFeePerGas`). */
  maxPriorityFeePerGas: bigint
}) => {
  const envelope = getSliceWalletExecutionSafetyEnvelope(chainId)
  if (baseFeePerGas < 0n || maxPriorityFeePerGas < 0n) return null
  const tip = least(maxPriorityFeePerGas, envelope.maxPriorityFeePerGas)
  const maxFeePerGas = 2n * baseFeePerGas + tip
  return maxFeePerGas > envelope.maxFeePerGas
    ? null
    : { maxFeePerGas, maxPriorityFeePerGas: tip }
}

/**
 * Whether a transaction's fees are within a chain's caps
 * (`executionSafety.maxFeePerGas` and `maxPriorityFeePerGas`), the tip no
 * more than the most it pays. What signs the relayer's transactions asks
 * this of every one, whoever built it.
 */
export const isSliceWalletRelayFeeWithinCaps = ({
  chainId,
  maxFeePerGas,
  maxPriorityFeePerGas
}: {
  chainId: number
  maxFeePerGas: bigint
  maxPriorityFeePerGas: bigint
}) => {
  const envelope = getSliceWalletExecutionSafetyEnvelope(chainId)
  return (
    maxPriorityFeePerGas >= 0n &&
    maxPriorityFeePerGas <= maxFeePerGas &&
    maxFeePerGas <= envelope.maxFeePerGas &&
    maxPriorityFeePerGas <= envelope.maxPriorityFeePerGas
  )
}

/**
 * Whether a chain's relay costs at most the chain's
 * `executionSafety.maxNativeCostWei`: its transactions' gas, summed, at the
 * fee they are sent with. The gas is what a deployment's simulation used,
 * and for an operation the limit it is
 * sent with: an operation runs the account's own code, which may use all
 * of it whatever a simulation showed.
 */
export const isSliceWalletRelayCostWithinCeiling = ({
  chainId,
  estimatedCostWei
}: {
  chainId: number
  estimatedCostWei: bigint
}) =>
  estimatedCostWei >= 0n &&
  estimatedCostWei <=
    getSliceWalletExecutionSafetyEnvelope(chainId).maxNativeCostWei

/**
 * What the account lacks on a chain to pay for an operation: its prefund
 * (`getSliceWalletReplayablePrefund`, the most EntryPoint takes before it
 * runs) less the account's ETH and EntryPoint deposit there, from the state
 * read (`funds`; none read is none held). 0 when they cover it, for an
 * operation that charges no fee, and for one a paymaster pays for.
 */
export const getSliceWalletRelayShortfall = ({
  funds,
  gas
}: {
  funds?: SliceWalletAccountState["funds"]
  gas: SliceWalletRotationGas & { paymaster?: Address }
}) => {
  if (gas.paymaster != null) return 0n
  const prefund = getSliceWalletReplayablePrefund(gas)
  const held = (funds?.balance ?? 0n) + (funds?.deposit ?? 0n)
  return held < prefund ? prefund - held : 0n
}

/**
 * The fees a transaction is signed with again at its own nonce, when it has
 * not been mined: each raised by an eighth at least (a node takes no
 * replacement for less) and to what the chain asks now (`suggested`,
 * `getSliceWalletRelayFees`), at most the chain's caps. Null when neither
 * cap leaves room for the raise: the transaction stays as it is.
 */
export const getSliceWalletRelayReplacementFees = ({
  chainId,
  current,
  suggested
}: {
  chainId: number
  /** The fees it was last signed with. */
  current: { maxFeePerGas: bigint; maxPriorityFeePerGas: bigint }
  /** What the chain asks now, or null when that is unknown or above a cap. */
  suggested: { maxFeePerGas: bigint; maxPriorityFeePerGas: bigint } | null
}) => {
  const envelope = getSliceWalletExecutionSafetyEnvelope(chainId)
  const maxFeePerGas = most(
    bumped(current.maxFeePerGas),
    suggested?.maxFeePerGas ?? 0n
  )
  const maxPriorityFeePerGas = most(
    bumped(current.maxPriorityFeePerGas),
    suggested?.maxPriorityFeePerGas ?? 0n
  )
  return maxFeePerGas > envelope.maxFeePerGas ||
    maxPriorityFeePerGas > envelope.maxPriorityFeePerGas ||
    maxPriorityFeePerGas > maxFeePerGas
    ? null
    : { maxFeePerGas, maxPriorityFeePerGas }
}
