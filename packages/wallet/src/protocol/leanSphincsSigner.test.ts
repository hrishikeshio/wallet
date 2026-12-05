import { describe, expect, test } from "bun:test"
import { bytesToHex, type Hex, hexToBytes } from "viem"
import { verifySliceWalletLeanSphincs } from "./leanSphincs"
import {
  createSliceWalletLeanSphincsSigner,
  deriveSliceWalletLeanSphincsSeed,
  sliceWalletLeanSphincsPrfInput,
  sliceWalletRecoveryGuardianPrfInput
} from "./leanSphincsSigner"

const vectors = (await Bun.file(
  new URL(
    "../../../contracts/wallet/test/fixtures/leanSphincs.json",
    import.meta.url
  )
).json()) as {
  signer: { message: Hex; publicKey: Hex; seed: Hex; signature: Hex }
}
const signer = await createSliceWalletLeanSphincsSigner(
  await Bun.file(
    new URL("../../lean-sphincs/signer.wasm", import.meta.url)
  ).arrayBuffer()
)

describe("leanVM's leanSPHINCS signer", () => {
  test("gives EthLib's key and signature for EthLib's seed", () => {
    const { message, publicKey, seed, signature } = vectors.signer
    expect(bytesToHex(signer.publicKey(hexToBytes(seed)))).toBe(publicKey)
    expect(
      bytesToHex(
        signer.sign({
          message: hexToBytes(message),
          publicKey: hexToBytes(publicKey),
          seed: hexToBytes(seed)
        })
      )
    ).toBe(signature)
  })

  test("signs what the verifier accepts, and nothing under another key", () => {
    const seed = new Uint8Array(32).fill(7)
    const publicKey = signer.publicKey(seed)
    const message = new Uint8Array(32).fill(9)
    const signature = bytesToHex(signer.sign({ message, publicKey, seed }))
    expect(
      verifySliceWalletLeanSphincs({
        message: bytesToHex(message),
        publicKey: bytesToHex(publicKey),
        signature
      })
    ).toBe(true)
    expect(() =>
      signer.sign({ message, publicKey: new Uint8Array(32), seed })
    ).toThrow("isn't the owner's")
  })

  test("derives one seed a PRF output, the same each time", async () => {
    const output = new Uint8Array(32).fill(1)
    const first = await deriveSliceWalletLeanSphincsSeed(output)
    expect(first).toHaveLength(32)
    expect(await deriveSliceWalletLeanSphincsSeed(output)).toEqual(first)
    expect(
      await deriveSliceWalletLeanSphincsSeed(new Uint8Array(32).fill(2))
    ).not.toEqual(first)
  })

  // Every owner's and guardian's leanSPHINCS key derives from these: a change
  // to any of them gives every passkey another key.
  test("pins the PRF inputs, and the seed and key a PRF output gives", async () => {
    const decode = (input: Uint8Array) => new TextDecoder().decode(input)
    expect(decode(sliceWalletLeanSphincsPrfInput)).toBe(
      "Slice ID leanSPHINCS v1"
    )
    expect(decode(sliceWalletRecoveryGuardianPrfInput)).toBe(
      "Slice ID recovery contact: quantum-safe key"
    )
    const seed = await deriveSliceWalletLeanSphincsSeed(
      new Uint8Array(32).fill(1)
    )
    expect(bytesToHex(seed)).toBe(
      "0x18c38e4fc9826ddba9122b42e10c44d726b2eddd00d993b052cc0392e3488e68"
    )
    expect(bytesToHex(signer.publicKey(seed))).toBe(
      "0x93fe568a54378720e11cf3d3098dc846e0918acdcac1e64b8754e385ee7591da"
    )
  })
})
