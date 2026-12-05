import { describe, expect, test } from "bun:test"
import { bytesToHex, type Hex, hexToBytes } from "viem"
import { verifySliceWalletLeanSphincs } from "./leanSphincs"
import {
  createSliceWalletLeanSphincsSigner,
  deriveSliceWalletLeanSphincsSeed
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
})
