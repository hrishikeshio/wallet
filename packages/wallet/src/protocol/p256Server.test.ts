import { describe, expect, test } from "bun:test"
import type { Address, Hex } from "viem"
import { hashSliceWalletSessionProposal } from "./p256Server"

const proposal = {
  account: "0x1111111111111111111111111111111111111111" as Address,
  callData: "0x123456" as Hex,
  chainId: 8453,
  nonce: 42n,
  permissionId: "0xdeadbeef" as Hex,
  validUntil: 2_000_000_000
}

describe("co-signed session proposal fingerprint", () => {
  test("matches a stable regression vector", () => {
    // The domain uses the manifest's deterministic CosignedSessionSigner
    // ("CosignedSessionSigner", "0.0.1", at 0xc1b090…496bA1 on Base); the vector
    // was cross-checked against the contract's PROPOSAL_TYPEHASH, encoded by
    // hand with `cast`.
    expect(hashSliceWalletSessionProposal(proposal)).toBe(
      "0xe4223fc99f09bf5fbc905bdd3fc61005f5deb69b4115f2a716436c32ca859636"
    )
  })

  test("changes when any authorization field changes", () => {
    const fingerprint = hashSliceWalletSessionProposal(proposal)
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
      expect(hashSliceWalletSessionProposal(mutation)).not.toBe(fingerprint)
    }
  })
})
