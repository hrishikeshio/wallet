import { describe, expect, it } from "bun:test"
import { stringToBytes } from "viem"
import { generateSliceWalletP256KeyPair, signSliceWalletP256 } from "./p256"
import {
  createSliceStoreManagementPolicyDescriptor,
  prepareSliceWalletExecutionGrant,
  verifySliceWalletExecutionP256Proof
} from "./protocol/execution"

describe("connection-owned execution keys", () => {
  it("defaults to non-exportable browser keys; persisted keys require explicit opt-in", async () => {
    const browser = await generateSliceWalletP256KeyPair()
    expect(browser.privateKey.extractable).toBe(false)
    await expect(
      crypto.subtle.exportKey("pkcs8", browser.privateKey)
    ).rejects.toThrow()
    const hosted = await generateSliceWalletP256KeyPair(crypto, {
      extractable: true
    })
    const encoded = await crypto.subtle.exportKey("pkcs8", hosted.privateKey)
    expect(encoded.byteLength).toBeGreaterThan(0)
    const imported = await crypto.subtle.importKey(
      "pkcs8",
      encoded,
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["sign"]
    )
    expect(imported.extractable).toBe(false)
    const message = stringToBytes("test-only execution-key round trip")
    expect(
      await verifySliceWalletExecutionP256Proof({
        message,
        publicKey: hosted.publicKeyHex,
        signature: await signSliceWalletP256({ key: imported, message })
      })
    ).toBe(true)
  })
  it("binds proof of possession to the connection scope without changing first-party grants", async () => {
    const account = "0x1111111111111111111111111111111111111111"
    const key = await generateSliceWalletP256KeyPair()
    const input = {
      account,
      appOrigin: "https://id.slice.so",
      chainId: 8453,
      coSignerAddress: "0x3333333333333333333333333333333333333333",
      expiresAt: 1_900_000_000,
      grantKind: "management",
      nonce: `0x${"11".repeat(32)}`,
      publicKey: key.publicKeyHex,
      policy: createSliceStoreManagementPolicyDescriptor({
        account,
        chainId: 8453,
        expiresAt: 1_900_000_000,
        operations: ["editProductMetadata"]
      })
    } as const
    const first = prepareSliceWalletExecutionGrant({
      ...input,
      connectionScope: "oauth:one:store:0"
    })
    const second = prepareSliceWalletExecutionGrant({
      ...input,
      connectionScope: "oauth:two:store:0"
    })
    const signature = await signSliceWalletP256({
      key: key.privateKey,
      message: stringToBytes(first.message)
    })
    expect(
      await verifySliceWalletExecutionP256Proof({
        message: first.message,
        publicKey: key.publicKeyHex,
        signature
      })
    ).toBe(true)
    expect(
      await verifySliceWalletExecutionP256Proof({
        message: second.message,
        publicKey: key.publicKeyHex,
        signature
      })
    ).toBe(false)
    expect(prepareSliceWalletExecutionGrant(input).message).not.toContain(
      "Connection Scope:"
    )
    expect(() =>
      prepareSliceWalletExecutionGrant({
        ...input,
        connectionScope: "oauth:one\nOrigin: evil"
      })
    ).toThrow()
  })
})
