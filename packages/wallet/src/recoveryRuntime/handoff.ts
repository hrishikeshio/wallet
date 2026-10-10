import { type Address, type Hex, isAddressEqual } from "viem"
import {
  getKernelEntryPointNonce,
  getKernelReplayableRootNonceKey
} from "../protocol/kernel"
import { sliceWalletRecoveryOperationGas } from "../recovery"
import { parseSliceWalletUncompressedPublicKey } from "../rootValidator"
import {
  getSliceWalletReplayableOperationHash,
  prepareSliceWalletReplayableOperationGroups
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
    "chain" | "chainId" | "publicClient" | "readRootPublicKey" | "payer"
  >[]
  publicKey: Hex
  recoveredPublicKey: Hex
  rotations?: SliceWalletPendingIdHandoff["rotations"]
  save: (
    rotations: NonNullable<SliceWalletPendingIdHandoff["rotations"]>
  ) => void
  sign: (hash: Hex) => Promise<Hex>
}) => {
  const target = parseSliceWalletUncompressedPublicKey(publicKey)
  const previous = parseSliceWalletUncompressedPublicKey(recoveredPublicKey)
  const remaining = await Promise.all(
    chains.map(async (chain) => {
      const root = await chain.readRootPublicKey()
      if (root?.x === target.x && root.y === target.y) return null
      if (root?.x !== previous.x || root.y !== previous.y)
        throw new Error(`The recovered root changed on ${chain.chain.name}.`)
      const nonce = await getKernelEntryPointNonce({
        account,
        client: chain.publicClient,
        key: getKernelReplayableRootNonceKey()
      })
      return { chain, nonce }
    })
  )
  const contexts = new Map<bigint, number[]>()
  for (const item of remaining) {
    if (item === null) continue
    contexts.set(item.nonce, [
      ...(contexts.get(item.nonce) ?? []),
      item.chain.chainId
    ])
  }
  const ready: NonNullable<SliceWalletPendingIdHandoff["rotations"]>[number][] =
    []
  for (const [nonce, chainIds] of contexts) {
    const [group] = prepareSliceWalletReplayableOperationGroups({
      account,
      callData,
      chainGas: chainIds.map((chainId) => ({
        chainId,
        gas: sliceWalletRecoveryOperationGas
      })),
      groupOf: () => "all",
      nonce
    })
    if (group === undefined) throw new Error("The handover needs an operation.")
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
      isAddressEqual(operation.sender, account) &&
      operation.signature !== "0x" &&
      getSliceWalletReplayableOperationHash(operation) === group.hash
    const signed = reusable
      ? operation
      : { ...group.userOperation, signature: await sign(group.hash) }
    ready.push({
      chainIds,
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
