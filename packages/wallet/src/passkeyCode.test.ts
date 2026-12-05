import { describe, expect, it } from "bun:test"
import { getSliceWalletPasskeyCode } from "./passkeyCode"

describe("getSliceWalletPasskeyCode", () => {
  // An owner's key: a passkey's, then a leanSPHINCS key.
  const publicKey =
    `0x04${"11".repeat(32)}${"22".repeat(32)}${"33".repeat(32)}` as const

  it("encodes the first 80 SHA-256 bits in Crockford base32", () => {
    // SHA-256: 0ae915630331b7cab097…; its first ten bytes encode below.
    expect(getSliceWalletPasskeyCode(publicKey)).toBe("1BMH-ARR3-66VW-NC4Q")
    expect(
      getSliceWalletPasskeyCode(publicKey.toUpperCase() as `0x${string}`)
    ).toBe("1BMH-ARR3-66VW-NC4Q")
  })

  it("gives the same key the same code and another key a different code", () => {
    expect(getSliceWalletPasskeyCode(publicKey)).toBe(
      getSliceWalletPasskeyCode(publicKey)
    )
    expect(getSliceWalletPasskeyCode(`0x04${"33".repeat(96)}`)).not.toBe(
      getSliceWalletPasskeyCode(publicKey)
    )
  })

  it("refuses a key outside the uncompressed P-256 encoding", () => {
    expect(() => getSliceWalletPasskeyCode("0x04")).toThrow(
      "Expected an uncompressed P-256 passkey public key."
    )
    expect(() => getSliceWalletPasskeyCode(`0x02${"11".repeat(64)}`)).toThrow()
  })
})
