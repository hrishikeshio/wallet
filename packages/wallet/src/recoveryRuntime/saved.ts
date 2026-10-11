import { createPublicClient } from "viem"
import { getKernelEntryPointNonce, splitKernelNonce } from "../protocol/kernel"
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
 * or when it ran on other chains than `chainIds`. Only the chains the
 * recovery runs on are read: one it was left out of has no proposal.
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
  // Each chain the recovery runs on, with its request's proposal and where
  // the request's own key stands there: both are direct reads of the chain.
  const requests = sibling.requests
  const chains = await Promise.all(
    session.chainIds
      .flatMap((chainId) => {
        const proposal = requests.find((request) =>
          request.chainIds.includes(chainId)
        )?.proposal
        return proposal === undefined ? [] : [{ chainId, proposal }]
      })
      .map(async ({ chainId, proposal }) => {
        const network = connect(chainId)
        const client = createPublicClient({
          chain: network.chain,
          transport: network.transport
        })
        const execution = splitKernelNonce(BigInt(proposal.nonce))
        const [state, config, block, nonce] = await Promise.all([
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
          client.getBlock(),
          getKernelEntryPointNonce({
            account: sibling.account,
            client,
            key: execution.key
          })
        ])
        // The key moved past what the request has left to run there (its
        // execution, or its proposal where none is recorded): one of the
        // account's passkeys stopped it and burned the key.
        const { sequence } = splitKernelNonce(nonce)
        const burned =
          state.status === "pending"
            ? sequence > execution.sequence
            : state.status === "none" && sequence >= execution.sequence
        return {
          blockTimestamp: block.timestamp,
          chainId,
          config,
          proposal: burned ? { ...state, status: "cancelled" as const } : state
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
    recoveryGuardians: session.recoveryGuardians ?? null,
    signer: session.signer ?? "key"
  }
}
