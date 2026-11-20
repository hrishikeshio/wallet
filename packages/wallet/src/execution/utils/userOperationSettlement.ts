import type { Address, Client, Hex } from "viem"
import { entryPoint09Abi } from "viem/account-abstraction"
import { getBlock, readContract } from "viem/actions"
import { sliceWalletEntryPoint } from "../../protocol/constants"

/** How long after a block the bundler is taken to report its receipts. */
export const sliceUserOperationReceiptVisibilityMs = 30_000

/** Reads spent looking for that block before the operation is left pending. */
const settledBlockSearchReads = 4

/**
 * A block whose timestamp is at least `sliceUserOperationReceiptVisibilityMs`
 * behind `head`'s, close to that age. The chain's block time only sets the
 * first guess, so a wrong or changed one costs a read, never a block too new.
 * Null when the chain is younger than that or the search runs out of reads.
 */
const getSettledBlock = async (
  client: Client,
  head: { number: bigint; timestamp: bigint }
) => {
  const window = BigInt(
    Math.ceil(sliceUserOperationReceiptVisibilityMs / 1_000)
  )
  const cutoff = head.timestamp - window
  let lag = BigInt(
    Math.ceil(
      sliceUserOperationReceiptVisibilityMs /
        (client.chain?.blockTime ?? 12_000)
    )
  )
  for (let read = 0; read < settledBlockSearchReads; read += 1) {
    if (head.number < lag) return null
    const block = await getBlock(client, { blockNumber: head.number - lag })
    if (block.timestamp <= cutoff) return block
    // Too new: scale the distance by how much of the window it covered.
    const elapsed = head.timestamp - block.timestamp
    lag = elapsed > 0n ? (lag * window + elapsed - 1n) / elapsed : lag * window
  }
  return null
}

/**
 * Whether an operation can no longer be included: the EntryPoint consumed its
 * nonce's sequence, or its signed validity had ended. Judged from one client
 * at one block, at least `sliceUserOperationReceiptVisibilityMs` behind the
 * latest, so a receipt in or before it is visible at the bundler and an
 * operation that ran is never mistaken for one that can't. An operation with
 * no expiry is settled only by a later one with its nonce key.
 */
export const isSliceUserOperationUnincludable = async ({
  client,
  operation
}: {
  client: Client
  operation: { nonce: bigint; sender: Address; validUntil?: number }
}) => {
  const head = await getBlock(client, { blockTag: "latest" })
  const settled = await getSettledBlock(client, head)
  if (settled === null) return false
  if (
    operation.validUntil !== undefined &&
    settled.timestamp > BigInt(operation.validUntil)
  )
    return true
  const settledNonce = await readContract(client, {
    abi: entryPoint09Abi,
    address: sliceWalletEntryPoint.address,
    args: [operation.sender, operation.nonce >> 64n],
    blockNumber: settled.number,
    functionName: "getNonce"
  })
  return settledNonce > operation.nonce
}

/**
 * What became of the operations signed at one nonce: the receipt of the one
 * that ran, `dropped` once a settled block proves none ran and none can
 * (`isUnincludable`), or `pending`. A refusal or a missing receipt alone
 * settles nothing: receipts are read again after the proof, so an inclusion
 * its block already holds is never mistaken for a drop, and without the
 * chain's answer the operations stay pending.
 */
export const resolveSliceUserOperations = async <Receipt>({
  hashes,
  isUnincludable,
  readReceipt
}: {
  hashes: readonly Hex[]
  isUnincludable: () => Promise<boolean>
  /** Null while the operation has no receipt. */
  readReceipt: (hash: Hex) => Promise<Receipt | null>
}) => {
  const readIncluded = async () => {
    for (const userOperationHash of hashes) {
      const receipt = await readReceipt(userOperationHash)
      if (receipt !== null)
        return { status: "included" as const, receipt, userOperationHash }
    }
    return null
  }
  const included = await readIncluded()
  if (included !== null) return included
  if (!(await isUnincludable().catch(() => false)))
    return { status: "pending" as const }
  return (await readIncluded()) ?? { status: "dropped" as const }
}
