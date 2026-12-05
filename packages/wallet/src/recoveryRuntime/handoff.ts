import { type Address, type Hex, isAddressEqual } from "viem"
import {
  getKernelEntryPointNonce,
  getKernelReplayableRootNonceKey
} from "../protocol/kernel"
import { getSliceWalletOwnerId } from "../protocol/ownerKey"
import { isSliceWalletRootOwner } from "../protocol/weightedRoot"
import { sliceWalletRecoveryOperationGas } from "../recovery"
import {
  getSliceWalletReplayableOperationHash,
  prepareSliceWalletReplayableOperation
} from "../rotation/operation"
import {
  parseSliceWalletReplayableUserOperation,
  serializeSliceWalletReplayableUserOperation
} from "../rotation/serialization"
import type {
  SliceWalletPendingIdHandoff,
  SliceWalletRecoveryChain
} from "../types/recoveryRuntime"
import {
  type SliceWalletRecoveryIncompleteChain,
  SliceWalletRecoveryIncompleteError
} from "./errors"

/** Resume a root handover using each chain's current nonce and root authority. */
export const resumeSliceWalletRecoveryHandoff = async ({
  account,
  callData,
  chains,
  onInclusion,
  publicKey,
  recoveredPublicKey,
  rotations = [],
  save,
  sign
}: {
  account: Address
  callData: Hex
  chains: readonly Pick<
    SliceWalletRecoveryChain,
    "chain" | "chainId" | "publicClient" | "readRoot" | "payer"
  >[]
  onInclusion?: (chainId: number, blockNumber: bigint) => void
  publicKey: Hex
  recoveredPublicKey: Hex
  rotations?: SliceWalletPendingIdHandoff["rotations"]
  save: (
    rotations: NonNullable<SliceWalletPendingIdHandoff["rotations"]>
  ) => void
  /**
   * The recovered root's approval of an operation, Kernel's `hash` of it,
   * under the root's install hash.
   */
  sign: (operation: {
    hash: Hex
    installHash: Hex
    userOperation: { callData: Hex; nonce: bigint; sender: Address }
  }) => Promise<Hex>
}) => {
  const owners = [publicKey, recoveredPublicKey].map(getSliceWalletOwnerId)
  const remaining = await Promise.all(
    chains.map(async (chain) => {
      const root = await chain.readRoot(owners)
      const held = root?.owners ?? []
      if (isSliceWalletRootOwner({ owners: held, publicKey })) return null
      if (
        root === null ||
        !isSliceWalletRootOwner({ owners: held, publicKey: recoveredPublicKey })
      )
        throw new Error(`The recovered root changed on ${chain.chain.name}.`)
      const nonce = await getKernelEntryPointNonce({
        account,
        client: chain.publicClient,
        key: getKernelReplayableRootNonceKey()
      })
      return { chain, installHash: root.installHash, nonce }
    })
  )
  // Chains share an approval only at the same nonce and install hash.
  const contexts = new Map<
    string,
    { chainIds: number[]; installHash: Hex; nonce: bigint }
  >()
  for (const item of remaining) {
    if (item === null) continue
    const key = `${item.nonce}:${item.installHash.toLowerCase()}`
    const context = contexts.get(key) ?? {
      chainIds: [],
      installHash: item.installHash,
      nonce: item.nonce
    }
    context.chainIds.push(item.chain.chainId)
    contexts.set(key, context)
  }
  const ready: NonNullable<SliceWalletPendingIdHandoff["rotations"]>[number][] =
    []
  for (const { chainIds, installHash, nonce } of contexts.values()) {
    const prepared = prepareSliceWalletReplayableOperation({
      account,
      callData,
      chainIds,
      gas: sliceWalletRecoveryOperationGas,
      nonce
    })
    // Only reuse the exact canonical handover. Old nonces require a fresh
    // root signature; unrelated signed bytes never spend this payer's funds.
    const saved = rotations.find((rotation) =>
      rotation.chainIds.some((chainId) => chainIds.includes(chainId))
    )
    const operation =
      saved === undefined
        ? null
        : parseSliceWalletReplayableUserOperation(saved.userOperation)
    const reusable =
      operation !== null &&
      saved?.installHash.toLowerCase() === installHash.toLowerCase() &&
      isAddressEqual(operation.sender, account) &&
      operation.signature !== "0x" &&
      getSliceWalletReplayableOperationHash(operation) === prepared.hash
    const signed = reusable
      ? operation
      : {
          ...prepared.userOperation,
          signature: await sign({
            hash: prepared.hash,
            installHash,
            userOperation: prepared.userOperation
          })
        }
    ready.push({
      chainIds,
      installHash,
      userOperation: serializeSliceWalletReplayableUserOperation(signed)
    })
    // Retain other contexts until they too have been checked or signed.
    save([
      ...ready,
      ...rotations
        .map((rotation) => ({
          ...rotation,
          chainIds: rotation.chainIds.filter(
            (chainId) =>
              !ready.some((entry) => entry.chainIds.includes(chainId))
          )
        }))
        .filter((rotation) => rotation.chainIds.length > 0)
    ])
  }
  save(ready)
  const failures: SliceWalletRecoveryIncompleteChain[] = []
  for (const item of remaining) {
    if (item === null) continue
    const { chain } = item
    try {
      const saved = ready.find(({ chainIds }) =>
        chainIds.includes(chain.chainId)
      )
      if (saved === undefined)
        throw new Error("The handover lacks this network's authorization.")
      const operation = parseSliceWalletReplayableUserOperation(
        saved.userOperation
      )
      const nonce = await getKernelEntryPointNonce({
        account,
        client: chain.publicClient,
        key: getKernelReplayableRootNonceKey()
      })
      if (nonce !== operation.nonce)
        throw new Error(
          "The handover's nonce changed. Retry to sign a new handover."
        )
      const inclusion = await chain.payer.submit(operation)
      if (!inclusion.success) throw new Error("The handover's calls reverted.")
      if (inclusion.blockNumber !== undefined)
        onInclusion?.(chain.chainId, inclusion.blockNumber)
    } catch (error) {
      failures.push({
        chainId: chain.chainId,
        chainName: chain.chain.name,
        status: "failed",
        error: error instanceof Error ? error.message : String(error)
      })
    }
  }
  if (failures.length)
    throw new SliceWalletRecoveryIncompleteError(
      "The handover to Slice ID hasn’t reached every network.",
      failures
    )
}
