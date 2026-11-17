import { isSliceWalletRip7212Available } from "../p256"
import { maxAcceptedSliceCallsPerBatch } from "../protocol/execution/utils/sliceUserOperationLimits"
import { sliceWalletRelayLimits } from "../relay/limits"

/**
 * The gas an account change is signed with, fixed by its shape so it needs
 * no chain and no bundler before it is signed, and is the same on every
 * chain of a group. `AccountChangeGas.t.sol` (packages/contracts/wallet)
 * finds, by bisection on Kernel v4 and EntryPoint 0.9, the least limits
 * under which a change validates and its calls run, for the root and a
 * device signer, with and without the P-256 precompile, and checks each
 * budget covers them; these are those measurements and a quarter more,
 * within the relay's caps (`sliceWalletRelayLimits.operation`).
 *
 * - `verificationGasLimit`: the passkey's signature on a change of ten
 *   calls, the most call data one signs. With the precompile
 *   (`isSliceWalletRip7212Available`) the main passkey's measured 132,891
 *   and a device's 127,205; without it, where Solady's verifier contract
 *   checks the signature and its cost varies with the signature, the most
 *   over eight signatures, 304,898 and 299,389.
 * - `callGasLimit`, by the number of calls. One: a device's own install of
 *   the passkey it adds, 193,463. Two: that and the burn of the install key
 *   it took, 212,100. Three or more may hold a recovery method's install,
 *   which outweighs every other call (547,449 with one guardian, about
 *   28,300 more for each further one, 972,073 with sixteen): they take the
 *   relay's cap, which covers turning recovery on with sixteen guardians
 *   and the target's markers (1,024,696) with room, and changing recovery
 *   from sixteen guardians to four with four burns (961,869, ten calls).
 *   A change of three or more calls with no install (a passkey's removal,
 *   about 220,000) is charged EntryPoint's penalty on what it leaves
 *   unused: the cost of sizing by count alone.
 *
 * Per shape and not one maximum: EntryPoint 0.9 charges a tenth of the call
 * gas an operation leaves unused, all of it, once more than about 40,000 is
 * unused, and the prefund grows with the limits. Verification gas left
 * unused costs nothing.
 */
export const sliceWalletAccountChangeGas = {
  /** Call gas by the number of calls: one, two, and three or more. */
  callGasLimit: {
    more: sliceWalletRelayLimits.operation.callGasLimit,
    one: 245_000n,
    two: 270_000n
  },
  verificationGasLimit: { precompile: 170_000n, solidity: 385_000n }
} as const

/** An account change's gas limits for `callCount` calls on `chainId`. */
export const getSliceWalletAccountChangeGas = ({
  callCount,
  chainId
}: {
  callCount: number
  chainId: number
}) => {
  if (
    !Number.isSafeInteger(callCount) ||
    callCount < 1 ||
    callCount > maxAcceptedSliceCallsPerBatch
  )
    throw new Error(
      `An account change makes 1 to ${maxAcceptedSliceCallsPerBatch} calls.`
    )
  const { callGasLimit, verificationGasLimit } = sliceWalletAccountChangeGas
  return {
    callGasLimit:
      callCount === 1
        ? callGasLimit.one
        : callCount === 2
          ? callGasLimit.two
          : callGasLimit.more,
    verificationGasLimit: isSliceWalletRip7212Available(chainId)
      ? verificationGasLimit.precompile
      : verificationGasLimit.solidity
  }
}
