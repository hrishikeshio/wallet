import { describe, expect, test } from "bun:test"
import { bytesToHex, keccak256 } from "viem"
import { verifySliceWalletLeanSphincs } from "./leanSphincs"
import { leanSphincs } from "./leanSphincsUtils"

const { privateKey, publicKey } = await leanSphincs.generateKey()
const signature = await leanSphincs.sign(privateKey, "hello quantum")

describe("leanSPHINCS utils", () => {
  test("make a 64-byte private key holding its 32-byte public key", () => {
    expect(privateKey).toHaveLength(64)
    expect(publicKey).toHaveLength(32)
    expect(bytesToHex(privateKey.subarray(32))).toBe(bytesToHex(publicKey))
    expect(signature).toHaveLength(7740)
  })

  test("verify the signature of the data, and of nothing else", () => {
    expect(
      leanSphincs.verify(publicKey, { data: "hello quantum", signature })
    ).toBe(true)
    expect(
      leanSphincs.verify(publicKey, {
        data: new TextEncoder().encode("hello quantum"),
        signature
      })
    ).toBe(true)
    expect(
      leanSphincs.verify(publicKey, { data: "hello quantum!", signature })
    ).toBe(false)
    const other = new Uint8Array(publicKey)
    other[0] = (other[0] ?? 0) ^ 1
    expect(
      leanSphincs.verify(other, { data: "hello quantum", signature })
    ).toBe(false)
    const altered = new Uint8Array(signature)
    altered[100] = (altered[100] ?? 0) ^ 1
    expect(
      leanSphincs.verify(publicKey, {
        data: "hello quantum",
        signature: altered
      })
    ).toBe(false)
  })

  test("sign the keccak-256 hash the verifier contract is given", () => {
    expect(
      verifySliceWalletLeanSphincs({
        message: keccak256(new TextEncoder().encode("hello quantum")),
        publicKey: bytesToHex(publicKey),
        signature: bytesToHex(signature)
      })
    ).toBe(true)
  })

  test("sign with a signer compiled already, as Workers pass it", async () => {
    const wasm = await WebAssembly.compile(
      await Bun.file(
        new URL("../../lean-sphincs/signer.wasm", import.meta.url)
      ).arrayBuffer()
    )
    const keys = await leanSphincs.generateKey({ wasm })
    const signed = await leanSphincs.sign(keys.privateKey, "hello quantum", {
      wasm
    })
    expect(
      leanSphincs.verify(keys.publicKey, {
        data: "hello quantum",
        signature: signed
      })
    ).toBe(true)
  })

  test("refuse a private key that isn't a seed and its public key", async () => {
    await expect(leanSphincs.sign(publicKey, "hello quantum")).rejects.toThrow(
      "64 bytes"
    )
    const mismatched = new Uint8Array(privateKey)
    mismatched[40] = (mismatched[40] ?? 0) ^ 1
    await expect(leanSphincs.sign(mismatched, "hello quantum")).rejects.toThrow(
      "isn't the owner's"
    )
  })
})
