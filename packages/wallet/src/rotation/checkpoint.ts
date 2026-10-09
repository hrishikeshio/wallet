import { type Address, type Hex, hexToBigInt, isHex, toHex } from "viem"
import type {
  SliceWalletRotationCheckpoint,
  SliceWalletRotationCheckpoints
} from "../types/rotation"
import {
  parseSliceWalletReplayableUserOperation,
  serializeSliceWalletReplayableUserOperation
} from "./serialization"

const checkpointKey = (account: Address, chainId: number) =>
  `slice-wallet-rotation-checkpoint:${account.toLowerCase()}:${chainId}`

const readQuantity = (value: unknown): bigint => {
  if (typeof value !== "string" || !isHex(value, { strict: true }))
    throw new Error("A checkpoint quantity is not hex.")
  return hexToBigInt(value as Hex)
}

const parseCheckpoint = (
  value: string,
  chainId: number
): SliceWalletRotationCheckpoint => {
  const parsed = JSON.parse(value) as {
    blockNumber?: unknown
    chainId?: unknown
    operations?: unknown
  }
  if (parsed.chainId !== chainId || !Array.isArray(parsed.operations))
    throw new Error("A checkpoint is not this chain's.")
  const blockNumber = readQuantity(parsed.blockNumber)
  const operations = parsed.operations.map((operation: unknown) => {
    const { success, userOperation, ...rest } = operation as {
      blockNumber?: unknown
      success?: unknown
      userOperation?: unknown
    }
    if (typeof success !== "boolean")
      throw new Error("A checkpoint operation has no outcome.")
    const at = readQuantity(rest.blockNumber)
    if (at > blockNumber)
      throw new Error("A checkpoint operation is past its block.")
    return {
      blockNumber: at,
      success,
      userOperation: parseSliceWalletReplayableUserOperation(userOperation)
    }
  })
  return { blockNumber, chainId, operations }
}

/**
 * One account's checkpoints in `storage` (the device's own, e.g.
 * `localStorage`). A checkpoint that can't be read back is dropped, and an
 * unavailable storage keeps none: reads then scan the whole history.
 */
export const createSliceWalletRotationCheckpoints = ({
  account,
  storage
}: {
  account: Address
  storage: Pick<Storage, "getItem" | "removeItem" | "setItem">
}): SliceWalletRotationCheckpoints => ({
  discard: (chainId) => {
    try {
      storage.removeItem(checkpointKey(account, chainId))
    } catch {
      // Nothing kept.
    }
  },
  read: (chainId) => {
    try {
      const saved = storage.getItem(checkpointKey(account, chainId))
      return saved === null ? null : parseCheckpoint(saved, chainId)
    } catch {
      return null
    }
  },
  write: ({ blockNumber, chainId, operations }) => {
    try {
      storage.setItem(
        checkpointKey(account, chainId),
        JSON.stringify({
          blockNumber: toHex(blockNumber),
          chainId,
          operations: operations.map((operation) => ({
            blockNumber: toHex(operation.blockNumber),
            success: operation.success,
            userOperation: serializeSliceWalletReplayableUserOperation(
              operation.userOperation
            )
          }))
        })
      )
    } catch {
      // A full read next time.
    }
  }
})
