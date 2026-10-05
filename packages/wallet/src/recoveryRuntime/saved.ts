import { createPublicClient } from "viem"
import { getRecoveryConfig, getRecoveryState } from "../recovery"
import type {
  SliceWalletRecoveryNetwork,
  SliceWalletSavedRecovery
} from "../types/recoveryRuntime"
import {
  parseSliceWalletRecoverySession,
  sliceWalletRecoverySessionStorageKey
} from "./session"

/**
 * The unfinished recovery this browser saved, read back from the chain
 * without the recovery key: a later visit shows the waiting period at once
 * and asks for the key only when a step needs it. Null when there is none.
 */
export const readSliceWalletSavedRecovery = async ({
  allowedChainIds,
  connect,
  storage
}: {
  allowedChainIds: readonly number[]
  connect: (chainId: number) => SliceWalletRecoveryNetwork
  storage: Storage
}): Promise<SliceWalletSavedRecovery | null> => {
  const session = parseSliceWalletRecoverySession(
    storage.getItem(sliceWalletRecoverySessionStorageKey)
  )
  if (session === null || !allowedChainIds.includes(session.chainId))
    return null
  const sibling = session.accounts.find(
    (candidate) => candidate.phase !== "verified" && candidate.proposal !== null
  )
  if (sibling?.proposal === undefined || sibling.proposal === null) return null
  const { callData, nonce, permissionId } = sibling.proposal
  const network = connect(session.chainId)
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
  return {
    account: sibling.account,
    accountIndex: sibling.accountIndex,
    blockTimestamp: block.timestamp,
    chainId: session.chainId,
    config: { delaySec: config.delaySec },
    phase: sibling.phase,
    proposal,
    recoverySignerAddress: session.recoverySignerAddress,
    signer: session.signer ?? "key"
  }
}
