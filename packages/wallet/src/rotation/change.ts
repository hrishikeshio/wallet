import { type Address, type Hex, parseGwei } from "viem"
import { estimateFeesPerGas } from "viem/actions"
import { getAction } from "viem/utils"
import type { SliceWalletPublicClient } from "../types/account"
import type {
  SliceWalletReplayableOperationGroup,
  SliceWalletRotationAuthority,
  SliceWalletRotationGas,
  SliceWalletRotationLog
} from "../types/rotation"
import {
  appendSliceWalletRotationEntry,
  getSliceWalletRotationNextNonce
} from "./log"
import {
  createSliceWalletRotationEntry,
  getSliceWalletRotationGroup,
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
 * The operations a new change needs, one per group of `chainIds`: its nonce
 * is the next of its key in the log, whatever each chain has applied yet, so
 * a chain behind takes it after the entries it misses.
 */
export const prepareSliceWalletRotation = async ({
  account,
  authority,
  callData,
  chainIds,
  estimateGas,
  groupOf = getSliceWalletRotationGroup,
  log
}: {
  account: Address
  authority: SliceWalletRotationAuthority
  callData: Hex
  chainIds: readonly number[]
  estimateGas: (chainId: number) => Promise<SliceWalletRotationGas>
  groupOf?: (chainId: number) => string
  log: SliceWalletRotationLog
}) => {
  const nonce = getSliceWalletRotationNextNonce({
    authority,
    entries: log.entries
  })
  const chainGas = await Promise.all(
    chainIds.map(async (chainId) => ({
      chainId,
      gas: await estimateGas(chainId)
    }))
  )
  return prepareSliceWalletReplayableOperationGroups({
    account,
    callData,
    chainGas,
    groupOf,
    nonce
  })
}

/**
 * Signs each group once, one prompt after another, and appends the change
 * to the log. `sign` returns the operation's full signature, as Kernel reads
 * it, over the group's chain-agnostic `hash`.
 */
export const signSliceWalletRotation = async ({
  groups,
  log,
  sign
}: {
  groups: readonly SliceWalletReplayableOperationGroup[]
  log: SliceWalletRotationLog
  sign: (group: SliceWalletReplayableOperationGroup) => Promise<Hex>
}) => {
  const signatures = new Map<string, Hex>()
  for (const group of groups) signatures.set(group.group, await sign(group))
  return appendSliceWalletRotationEntry(
    log,
    createSliceWalletRotationEntry({ groups, signatures })
  )
}
