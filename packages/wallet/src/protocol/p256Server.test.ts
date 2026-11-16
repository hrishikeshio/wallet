import { describe, expect, test } from "bun:test"
import type { Address, Hex } from "viem"
import { hashSliceWalletCheckoutProposal } from "./p256Server"

const proposal = {
  account: "0x1111111111111111111111111111111111111111" as Address,
  callData: "0x123456" as Hex,
  chainId: 8453,
  nonce: 42n,
  permissionId: "0xdeadbeef" as Hex,
  validUntil: 2_000_000_000
}

describe("checkout proposal fingerprint", () => {
  test("matches a stable regression vector", () => {
    // The domain uses the current manifest's deterministic CosignedCheckoutSigner.
    expect(hashSliceWalletCheckoutProposal(proposal)).toBe(
      "0x63394d4fb911849eec961c2ae5744bba64c57d5f97eb754512157feec2156ffb"
    )
  })

  test("changes when any authorization field changes", () => {
    const fingerprint = hashSliceWalletCheckoutProposal(proposal)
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
      expect(hashSliceWalletCheckoutProposal(mutation)).not.toBe(fingerprint)
    }
  })
})
