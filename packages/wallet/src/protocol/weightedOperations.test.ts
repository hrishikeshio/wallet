import { describe, expect, test } from "bun:test"
import {
  concat,
  encodeAbiParameters,
  type Hex,
  hexToBigInt,
  keccak256,
  size,
  slice,
  toHex
} from "viem"
import {
  encodeSliceWalletRootOperationsSignature,
  getSliceWalletRootOperationsApprovalHash,
  getSliceWalletRootOperationsRoot,
  getSliceWalletRootOperationsTree,
  readSliceWalletRootOperationsSignature
} from "./weightedOperations"

const validator = "0x00000000000000000000000000000000000000ab" as const
const leaf = (label: string) => keccak256(toHex(label))

/** WeightedValidator's pair: the two nodes in ascending order, ABI-encoded. */
const pair = (left: Hex, right: Hex) => {
  const [low, high] =
    hexToBigInt(left) < hexToBigInt(right) ? [left, right] : [right, left]
  return keccak256(
    encodeAbiParameters([{ type: "bytes32" }, { type: "bytes32" }], [low, high])
  )
}

describe("one approval of several operations", () => {
  test("pairs leaves level by level, a lone last node going up unpaired", () => {
    const [a, b, c] = [leaf("Ethereum"), leaf("Base"), leaf("copy")]
    const { proofs, root } = getSliceWalletRootOperationsTree([a, b, c])
    expect(root).toBe(pair(pair(a, b), c))
    expect(proofs).toEqual([[b, c], [a, c], [pair(a, b)]])
    // Each proof leads from its own leaf, and from no other, to the root.
    for (const [index, start] of [a, b, c].entries())
      expect(
        getSliceWalletRootOperationsRoot({
          leaf: start,
          proof: proofs[index] ?? []
        })
      ).toBe(root)
    expect(
      getSliceWalletRootOperationsRoot({ leaf: leaf("other"), proof: [b, c] })
    ).not.toBe(root)
    // One leaf is its own root.
    expect(getSliceWalletRootOperationsTree([a])).toEqual({
      proofs: [[]],
      root: a
    })
    expect(() => getSliceWalletRootOperationsTree([a, a])).toThrow(
      "each leaf once"
    )
    expect(() => getSliceWalletRootOperationsTree([])).toThrow("needs a leaf")
  })

  test("the owners sign WeightedUserOperations(root) without the chain", () => {
    const root = leaf("root")
    const domain = keccak256(
      encodeAbiParameters(
        [
          { type: "bytes32" },
          { type: "bytes32" },
          { type: "bytes32" },
          { type: "address" }
        ],
        [
          keccak256(
            toHex(
              "EIP712Domain(string name,string version,address verifyingContract)"
            )
          ),
          keccak256(toHex("WeightedValidator")),
          keccak256(toHex("0.0.1")),
          validator
        ]
      )
    )
    expect(getSliceWalletRootOperationsApprovalHash({ root, validator })).toBe(
      keccak256(
        concat([
          "0x1901",
          domain,
          keccak256(
            encodeAbiParameters(
              [{ type: "bytes32" }, { type: "bytes32" }],
              [keccak256(toHex("WeightedUserOperations(bytes32 root)")), root]
            )
          )
        ])
      )
    )
  })

  test("an operation's signature is the prefix, each root with its count and proof, and the approvals", () => {
    const root = leaf("root")
    const proof = [leaf("one"), leaf("two")]
    const proposal = { proof: [leaf("three")], root: leaf("proposals") }
    const approvals = "0x0102030405" as const
    const signature = encodeSliceWalletRootOperationsSignature({
      approvals,
      proof,
      proposal,
      root
    })
    expect(signature).toBe(
      concat([
        "0xff",
        root,
        "0x02",
        ...proof,
        proposal.root,
        "0x01",
        ...proposal.proof,
        approvals
      ])
    )
    expect(size(signature)).toBe(1 + 32 + 1 + 64 + 32 + 1 + 32 + 5)
    expect(readSliceWalletRootOperationsSignature(signature)).toEqual({
      approvals,
      proof,
      proposal,
      root
    })
    // A plain approval, or one cut short of a proof, is no such signature.
    expect(readSliceWalletRootOperationsSignature(approvals)).toBeNull()
    expect(
      readSliceWalletRootOperationsSignature(slice(signature, 0, 34 + 64))
    ).toBeNull()
    expect(
      readSliceWalletRootOperationsSignature(
        slice(signature, 0, 34 + 64 + 33 + 32)
      )
    ).toBeNull()
  })
})
