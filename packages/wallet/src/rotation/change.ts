import { type Address, type Hex, parseGwei } from "viem"
import { estimateFeesPerGas } from "viem/actions"
import { getAction } from "viem/utils"
import type { SliceKernelCall } from "../protocol/types/kernel"
import type { SliceWalletPublicClient } from "../types/account"
import type { SliceWalletRotationGas } from "../types/rotation"
import {
  combineSliceWalletRotationGas,
  encodeSliceWalletChangeCallData,
  getSliceWalletRotationGroup,
  groupSliceWalletRotationChains,
  prepareSliceWalletReplayableOperationGroups
} from "./operation"

/**
 * A chain's fees for a replayable operation, with room for its base fee to
 * double before the operation lands. EntryPoint charges the fee in force, so
 * the room costs only prefund.
 */
export const estimateSliceWalletRotationFees = async (
  client: SliceWalletPublicClient
) => {
  const fees = await getAction(
    client,
    estimateFeesPerGas,
    "estimateFeesPerGas"
  )({ chain: client.chain })
  const maxPriorityFeePerGas = fees.maxPriorityFeePerGas ?? parseGwei("0.1")
  const maxFeePerGas = (fees.maxFeePerGas ?? parseGwei("1")) * 2n
  return {
    maxFeePerGas:
      maxFeePerGas > maxPriorityFeePerGas ? maxFeePerGas : maxPriorityFeePerGas,
    maxPriorityFeePerGas
  }
}

/**
 * The operations a new change needs, one per group of `chainIds`, at
 * `nonce`: the current nonce read on every chain of this cohort. Chains with
 * different nonces need their own signed operation. Its callData is the
 * atomic batch encoded by
 * `encodeSliceWalletChangeCallData`.
 */
export const prepareSliceWalletAccountChange = async ({
  account,
  calls,
  chainIds,
  estimateGas,
  fallbackGas,
  groupOf = getSliceWalletRotationGroup,
  nonce
}: {
  account: Address
  /** The calls the account runs atomically. */
  calls: readonly SliceKernelCall[]
  chainIds: readonly number[]
  /**
   * A chain's gas for the operation, or null when it can't estimate it yet
   * (it is behind): it takes its group's highest instead.
   */
  estimateGas: (
    chainId: number,
    operation: { callData: Hex; nonce: bigint }
  ) => Promise<SliceWalletRotationGas | null>
  /** For a group none of whose chains could estimate. */
  fallbackGas?: (chainId: number) => Promise<SliceWalletRotationGas>
  groupOf?: (chainId: number) => string
  nonce: bigint
}) => {
  const callData = encodeSliceWalletChangeCallData({ calls, nonce })
  const estimates = await Promise.all(
    chainIds.map(async (chainId) => ({
      chainId,
      gas: await estimateGas(chainId, { callData, nonce })
    }))
  )
  const chainGas: { chainId: number; gas: SliceWalletRotationGas }[] = []
  for (const { chainIds: members } of groupSliceWalletRotationChains(
    chainIds,
    groupOf
  )) {
    const known = estimates.filter(
      (
        estimate
      ): estimate is { chainId: number; gas: SliceWalletRotationGas } =>
        members.includes(estimate.chainId) && estimate.gas !== null
    )
    if (known.length > 0) {
      const gas = combineSliceWalletRotationGas(known.map(({ gas }) => gas))
      chainGas.push(...members.map((chainId) => ({ chainId, gas })))
      continue
    }
    if (fallbackGas === undefined)
      throw new Error(
        `No chain of ${members.join(", ")} could estimate the change.`
      )
    for (const chainId of members)
      chainGas.push({ chainId, gas: await fallbackGas(chainId) })
  }
  return prepareSliceWalletReplayableOperationGroups({
    account,
    callData,
    chainGas,
    groupOf,
    nonce
  })
}
