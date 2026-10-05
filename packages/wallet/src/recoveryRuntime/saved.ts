import { createPublicClient } from "viem"
import { getRecoveryConfig, getRecoveryState } from "../recovery"
import type {
  SliceWalletRecoveryNetwork,
  SliceWalletSavedRecovery
} from "../types/recoveryRuntime"
import { combineSliceWalletRecoveryTiming } from "./progress"
import {
  parseSliceWalletRecoverySession,
  sliceWalletRecoverySessionStorageKey
} from "./session"

/**
 * The unfinished recovery this browser saved, read back from the chains
 * without the recovery key: a later visit shows the waiting period at once
 * and asks for the key only when a step needs it. Null when there is none,
 * or when it ran on other chains than `chainIds`.
 */
export const readSliceWalletSavedRecovery = async ({
  chainIds,
  connect,
  storage
}: {
  /** The chains this host recovers on: the authorization chain first. */
  chainIds: readonly number[]
  connect: (chainId: number) => SliceWalletRecoveryNetwork
  storage: Storage
}): Promise<SliceWalletSavedRecovery | null> => {
  const session = parseSliceWalletRecoverySession(
    storage.getItem(sliceWalletRecoverySessionStorageKey)
  )
  if (session === null || session.chainIds.join(",") !== chainIds.join(","))
    return null
  const sibling = session.accounts.find(
    (candidate) =>
      candidate.phase !== "verified" && candidate.proposals.length > 0
  )
  if (sibling === undefined) return null
  const chains = await Promise.all(
    sibling.proposals.map(
      async ({ callData, chainId, nonce, permissionId }) => {
        const network = connect(chainId)
        const client = createPublicClient({
          chain: network.chain,
          transport: network.transport
        })
        const [proposal, config, block] = await Promise.all([
          getRecoveryState({
            account: sibling.account,
            callData,
            client,
            nonce: BigInt(nonce),
            permissionId
          }),
          getRecoveryConfig({ account: sibling.account, client, permissionId }),
          client.getBlock()
        ])
        return { blockTimestamp: block.timestamp, chainId, config, proposal }
      }
    )
  )
  return {
    ...combineSliceWalletRecoveryTiming(
      // A chain the recovery hasn't reached yet has no proposal to wait on.
      session.chainIds.map(
        (chainId) =>
          chains.find((chain) => chain.chainId === chainId) ?? {
            blockTimestamp: 0n,
            config: { delaySec: 0 },
            proposal: null
          }
      )
    ),
    account: sibling.account,
    accountIndex: sibling.accountIndex,
    chains: chains.map(({ blockTimestamp, chainId, proposal }) => ({
      blockTimestamp,
      chainId,
      proposal
    })),
    phase: sibling.phase,
    recoverySignerAddress: session.recoverySignerAddress,
    signer: session.signer ?? "key"
  }
}
