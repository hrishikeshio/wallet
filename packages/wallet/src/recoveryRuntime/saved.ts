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
      candidate.phase !== "verified" && candidate.requests !== undefined
  )
  if (sibling === undefined || sibling.requests === undefined) return null
  // One proposal for every chain, read on each.
  const chains = await Promise.all(
    session.chainIds.map(async (chainId) => {
      const proposal = sibling.requests?.find((request) =>
        request.chainIds.includes(chainId)
      )?.proposal
      if (proposal === undefined)
        throw new Error("The saved recovery misses a network.")
      const network = connect(chainId)
      const client = createPublicClient({
        chain: network.chain,
        transport: network.transport
      })
      const [state, config, block] = await Promise.all([
        getRecoveryState({
          account: sibling.account,
          callData: proposal.callData,
          client,
          nonce: BigInt(proposal.nonce),
          permissionId: proposal.permissionId
        }),
        getRecoveryConfig({
          account: sibling.account,
          client,
          permissionId: proposal.permissionId
        }),
        client.getBlock()
      ])
      return {
        blockTimestamp: block.timestamp,
        chainId,
        config,
        proposal: state
      }
    })
  )
  return {
    ...combineSliceWalletRecoveryTiming(
      // A chain the proposal hasn't reached yet has none to wait on.
      chains.map((chain) =>
        chain.proposal.status === "none" ? { ...chain, proposal: null } : chain
      )
    ),
    account: sibling.account,
    accountIndex: sibling.accountIndex,
    chains: chains.map(({ blockTimestamp, chainId, proposal }) => ({
      blockTimestamp,
      chainId,
      proposal
    })),
    guardianAddress: session.guardianAddress,
    phase: sibling.phase,
    signer: session.signer ?? "key"
  }
}
