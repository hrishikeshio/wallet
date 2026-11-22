import {
  getSliceWalletRelayCoverGas,
  getSliceWalletRelayOperationCost
} from "../relay/cover"
import type { SliceWalletRelayQuote } from "../types/relay"
import type { SliceWalletAccountChangeOperation } from "../types/rotation"
import {
  isWithinSliceWalletRelayBounds,
  priceSliceWalletAccountChangeOperation
} from "./changeSponsorship"

/**
 * An account change's operations (from `prepareSliceWalletAccountChange`,
 * before their approval) with the operations of `covered` chains paid for
 * by `payer`'s, so the account pays first there, where it can:
 *
 * - each covered operation charges no fee, and needs nothing on its chain;
 *   what it costs as priced at its chain's quote (its gas at its most per
 *   gas, the catch-up before it included:
 *   `getSliceWalletRelayOperationCost`) is the payer's to repay;
 * - the payer's operation is priced again at `quote`, its chain's, with
 *   that cost on top, as gas at its price (`getSliceWalletRelayCoverGas`).
 *
 * The relayer sends a covered chain's operation only once the payer's is
 * included. Null where the payer's or a covered operation names a paymaster
 * (the account pays first, not a paymaster), or where the payer's can't be
 * priced with the cost on top or would pass its chain's envelope or the
 * relayer's gas for one operation: then nothing is covered.
 */
export const coverSliceWalletAccountChangeOperations = ({
  covered,
  operations,
  payer,
  proofLevels,
  quote
}: {
  covered: readonly number[]
  operations: readonly SliceWalletAccountChangeOperation[]
  payer: number
  /** The levels of the approval's proof the operations were priced with. */
  proofLevels: number
  /** The payer's chain's quote. */
  quote: SliceWalletRelayQuote
}): SliceWalletAccountChangeOperation[] | null => {
  const paying = operations.find(({ chainId }) => chainId === payer)
  if (
    paying === undefined ||
    covered.includes(payer) ||
    operations.some(
      ({ chainId, userOperation }) =>
        (chainId === payer || covered.includes(chainId)) &&
        userOperation.paymaster != null
    )
  )
    return null
  const costWei = operations
    .filter(({ chainId }) => covered.includes(chainId))
    .reduce(
      (sum, { userOperation }) =>
        sum + getSliceWalletRelayOperationCost(userOperation),
      0n
    )
  const repaysGas =
    (paying.repaysGas ?? 0n) + getSliceWalletRelayCoverGas({ costWei, quote })
  const gas = priceSliceWalletAccountChangeOperation({
    chainId: payer,
    limits: paying.userOperation,
    proofLevels,
    quote,
    repaysGas,
    unsigned: paying.userOperation
  })
  if (gas === null) return null
  const priced = { ...paying.userOperation, ...gas }
  if (!isWithinSliceWalletRelayBounds(payer, priced)) return null
  return operations.map((operation) => {
    if (operation.chainId === payer)
      return { chainId: payer, repaysGas, userOperation: priced }
    if (!covered.includes(operation.chainId)) return operation
    return {
      chainId: operation.chainId,
      userOperation: {
        ...operation.userOperation,
        maxFeePerGas: 0n,
        maxPriorityFeePerGas: 0n
      }
    }
  })
}
