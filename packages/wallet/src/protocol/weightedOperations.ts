import {
  type Address,
  concat,
  encodeAbiParameters,
  type Hex,
  hashTypedData,
  hexToBigInt,
  isHex,
  keccak256,
  numberToHex,
  size,
  slice
} from "viem"
import { getSliceWalletWeightedDomain } from "./weightedApproval"

/**
 * One approval of several operations: WeightedValidator takes a signature
 * `0xff ‖ root ‖ uint8 count ‖ count × bytes32 proof ‖ approvals`, where
 * each approval signs `WeightedUserOperations(bytes32 root)` in its
 * chain-agnostic domain and the proof leads from the operation's own leaf
 * (its final hash, `getSliceWalletRootOperationApprovalHash`) to `root`.
 * Pairs hash as `keccak256(abi.encode(min, max))`. So an owner signs once
 * for the same change on several chains, each operation with its own fees,
 * paymaster and nonce.
 */
const operationsPrefix = "0xff"

const pair = (left: Hex, right: Hex) => {
  const [low, high] =
    hexToBigInt(left) < hexToBigInt(right) ? [left, right] : [right, left]
  return keccak256(
    encodeAbiParameters([{ type: "bytes32" }, { type: "bytes32" }], [low, high])
  )
}

const isWord = (value: Hex) =>
  isHex(value, { strict: true }) && size(value) === 32

/**
 * The root of `leaves` and each leaf's proof, in the order given: a binary
 * tree built level by level, a level's last node going up unpaired when it
 * has no sibling. One leaf is its own root, with an empty proof. It throws
 * for no leaf, a leaf that is no 32-byte word, a leaf given twice, and more
 * leaves than a proof's one-byte count can lead from.
 */
export const getSliceWalletRootOperationsTree = (leaves: readonly Hex[]) => {
  if (leaves.length === 0) throw new Error("A tree needs a leaf.")
  if (leaves.length > 256) throw new Error("A tree holds at most 256 leaves.")
  const lowered = leaves.map((leaf) => {
    if (!isWord(leaf)) throw new Error("A leaf is a 32-byte hash.")
    return leaf.toLowerCase() as Hex
  })
  if (new Set(lowered).size !== lowered.length)
    throw new Error("A tree holds each leaf once.")
  const proofs = lowered.map((): Hex[] => [])
  // Each node of the current level, with the leaves beneath it.
  let level = lowered.map((node, index) => ({ leaves: [index], node }))
  while (level.length > 1) {
    const next: typeof level = []
    for (let index = 0; index < level.length; index += 2) {
      const left = level[index]
      const right = level[index + 1]
      if (left === undefined) break
      if (right === undefined) {
        next.push(left)
        continue
      }
      for (const leaf of left.leaves) proofs[leaf]?.push(right.node)
      for (const leaf of right.leaves) proofs[leaf]?.push(left.node)
      next.push({
        leaves: [...left.leaves, ...right.leaves],
        node: pair(left.node, right.node)
      })
    }
    level = next
  }
  const [top] = level
  if (top === undefined) throw new Error("A tree needs a leaf.")
  return { proofs, root: top.node }
}

/** The root a proof leads to from `leaf`. */
export const getSliceWalletRootOperationsRoot = ({
  leaf,
  proof
}: {
  leaf: Hex
  proof: readonly Hex[]
}) => proof.reduce<Hex>((node, sibling) => pair(node, sibling), leaf)

/**
 * What the root's owners sign once for several operations:
 * `WeightedUserOperations(bytes32 root)` in WeightedValidator's domain
 * without the chain.
 */
export const getSliceWalletRootOperationsApprovalHash = ({
  root,
  validator
}: {
  root: Hex
  validator: Address
}) =>
  hashTypedData({
    domain: getSliceWalletWeightedDomain({
      module: "WeightedValidator",
      verifyingContract: validator
    }),
    message: { root },
    primaryType: "WeightedUserOperations",
    types: { WeightedUserOperations: [{ name: "root", type: "bytes32" }] }
  })

/**
 * An operation's signature under one approval of several:
 * `0xff ‖ root ‖ uint8 proof.length ‖ proof ‖ approvals`, `approvals` being
 * the owners' packed approvals of `getSliceWalletRootOperationsApprovalHash`.
 */
export const encodeSliceWalletRootOperationsSignature = ({
  approvals,
  proof,
  root
}: {
  approvals: Hex
  proof: readonly Hex[]
  root: Hex
}): Hex => {
  if (!isWord(root) || !proof.every(isWord) || proof.length > 255)
    throw new Error("A proof is at most 255 32-byte hashes under a root.")
  return concat([
    operationsPrefix,
    root,
    numberToHex(proof.length, { size: 1 }),
    ...proof,
    approvals
  ])
}

/**
 * An operation's signature read as one approval of several
 * (`encodeSliceWalletRootOperationsSignature`), or null for a signature
 * without the prefix or too short for the proof it counts.
 */
export const readSliceWalletRootOperationsSignature = (signature: Hex) => {
  if (!isHex(signature, { strict: true }) || size(signature) < 34) return null
  if (slice(signature, 0, 1) !== operationsPrefix) return null
  const count = Number(hexToBigInt(slice(signature, 33, 34)))
  const approvalsAt = 34 + count * 32
  if (size(signature) <= approvalsAt) return null
  return {
    approvals: slice(signature, approvalsAt),
    proof: Array.from({ length: count }, (_, index) =>
      slice(signature, 34 + index * 32, 66 + index * 32)
    ),
    root: slice(signature, 1, 33)
  }
}
