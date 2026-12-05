import { describe, expect, it } from "bun:test"
import { concat, type Hex, keccak256, size, slice, stringToHex } from "viem"
import { privateKeyToAccount } from "viem/accounts"
import { sliceWalletKernelAddresses } from "./constants"
import { testOwnerKey } from "./test/testOwnerKey"
import {
  encodeSliceWalletKeyApproval,
  encodeSliceWalletSecp256k1Approval,
  getSliceWalletWeightedOperationTypedData,
  getSliceWalletWeightedProposalTypedData,
  splitSliceWalletWeightedApprovals
} from "./weightedApproval"
import { encodeSliceWalletRootApproval } from "./weightedRoot"

const challenge = keccak256(stringToHex("approval"))
const toBase64Url = (hex: Hex) =>
  Buffer.from(hex.slice(2), "hex").toString("base64url")

describe("weighted approvals", () => {
  it("splits a sequence of every key type as the weighted modules delimit it", async () => {
    const key = privateKeyToAccount(`0x${"11".repeat(32)}`)
    const secp256k1 = encodeSliceWalletSecp256k1Approval(
      await key.sign({ hash: challenge })
    )
    // A browser's P-256 key: a key's approval (kind 1) under the P-256
    // verifier, its raw 64-byte signature.
    const p256 = encodeSliceWalletKeyApproval({
      signature: `0x${"33".repeat(64)}`,
      signer: concat([
        sliceWalletKernelAddresses.p256KeyVerifier,
        `0x${"22".repeat(64)}`
      ])
    })
    // An owner's: its composite key's, both of its keys' signatures.
    const passkey = encodeSliceWalletRootApproval({
      assertion: {
        authenticatorData: `0x${"44".repeat(37)}`,
        clientDataJSON: `{"type":"webauthn.get","challenge":"${toBase64Url(challenge)}","origin":"https://id.slice.so"}`,
        r: 1n,
        s: 1n
      },
      challenge,
      leanSphincsSignature: `0x${"77".repeat(7_740)}`,
      publicKey: testOwnerKey(`0x04${"55".repeat(32)}${"66".repeat(32)}`)
    })
    // A wallet's 66 bytes; a key's: kind, signer length, the verifier and
    // `x ‖ y`, signature length, `r ‖ s`.
    expect([size(secp256k1), size(p256)]).toEqual([66, 1 + 2 + 84 + 2 + 64])
    expect(
      splitSliceWalletWeightedApprovals(concat([passkey, secp256k1, p256]))
    ).toEqual([passkey, secp256k1, p256])
    // Only whole approvals: none, a cut one, an unknown type or trailing bytes.
    const malformed: Hex[] = [
      "0x",
      slice(secp256k1, 0, 65),
      concat(["0x03", slice(secp256k1, 1)]),
      concat([secp256k1, "0x00"])
    ]
    for (const approvals of malformed)
      expect(() => splitSliceWalletWeightedApprovals(approvals)).toThrow(
        "Not a sequence of packed approvals."
      )
  })

  it("leaves the chain out of a replayable operation's approvals and needs it otherwise", () => {
    const module = "0xD14ceCaE067C340E26FE689fcdeeb031D77722DC"
    const operation = {
      callData: "0x" as const,
      nonce: 1n,
      sender: "0x000000000000000000000000000000000000acc0"
    } as const
    const proposal = (replayable: boolean, chainId?: number) =>
      getSliceWalletWeightedProposalTypedData({
        ...(chainId === undefined ? {} : { chainId }),
        binding: challenge,
        id: `0x${"00".repeat(32)}`,
        module: "WeightedSigner",
        operation,
        replayable,
        verifyingContract: module
      })
    expect(proposal(true, 8453).domain).toEqual({
      name: "WeightedSigner",
      verifyingContract: module,
      version: "0.0.1"
    })
    expect(proposal(false, 8453).domain).toMatchObject({ chainId: 8453 })
    expect(() => proposal(false)).toThrow("needs its chain")
    expect(() =>
      getSliceWalletWeightedOperationTypedData({
        binding: challenge,
        module: "WeightedValidator",
        replayable: false,
        userOperationHash: challenge,
        verifyingContract: module
      })
    ).toThrow("needs its chain")
  })
})
