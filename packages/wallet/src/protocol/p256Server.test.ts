import { describe, expect, test } from "bun:test"
import type { Address, Hex } from "viem"
import { hashSliceWalletWeightedP256Proposal } from "./p256Server"

const proposal = {
  account: "0x1111111111111111111111111111111111111111" as Address,
  callData: "0x123456" as Hex,
  chainId: 8453,
  nonce: 42n,
  permissionId: "0xdeadbeef" as Hex,
  validUntil: 2_000_000_000
}

describe("weighted P-256 proposal fingerprint", () => {
  test("matches a stable regression vector", () => {
    // The domain uses the current manifest's deterministic WeightedP256Signer.
    expect(hashSliceWalletWeightedP256Proposal(proposal)).toBe(
      "0xc0a42e1c690114dcb638d0ab28f0b622908577e256a8d829b3e15eeab48e0b69"
    )
  })

  test("changes when any authorization field changes", () => {
    const fingerprint = hashSliceWalletWeightedP256Proposal(proposal)
    const mutations = [
      {
        ...proposal,
        account: "0x2222222222222222222222222222222222222222" as Address
      },
      { ...proposal, callData: "0x123457" as Hex },
      { ...proposal, chainId: 10 },
      { ...proposal, nonce: 43n },
      { ...proposal, permissionId: "0xdeadbe00" as Hex },
      { ...proposal, validUntil: proposal.validUntil + 1 }
    ]

    for (const mutation of mutations) {
      expect(hashSliceWalletWeightedP256Proposal(mutation)).not.toBe(
        fingerprint
      )
    }
  })
})
