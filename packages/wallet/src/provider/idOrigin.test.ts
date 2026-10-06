import { describe, expect, it } from "bun:test"
import {
  isSliceWalletLoopbackOrigin,
  resolveSliceWalletIdOrigin,
  sliceWalletDefaultIdOrigin
} from "./idOrigin"

describe("Slice Wallet ID origin", () => {
  it("defaults to production and accepts only official or loopback origins", () => {
    expect(resolveSliceWalletIdOrigin()).toBe(sliceWalletDefaultIdOrigin)
    // The hosted staging stack is gone, and its origin with it.
    expect(() =>
      resolveSliceWalletIdOrigin("https://staging-id.slice.so")
    ).toThrow("official Slice ID or loopback")
    expect(resolveSliceWalletIdOrigin("http://localhost:3003")).toBe(
      "http://localhost:3003"
    )
    expect(() => resolveSliceWalletIdOrigin("https://evil.example")).toThrow(
      "official Slice ID or loopback"
    )
    expect(() =>
      resolveSliceWalletIdOrigin("https://id.slice.so/path")
    ).toThrow("official Slice ID or loopback")
  })

  it.each([
    "http://localhost:3003",
    "http://127.0.0.1:3003",
    "https://localhost:3443",
    "https://127.0.0.1:3443"
  ])("accepts the exact HTTP or HTTPS loopback origin %s", (origin) => {
    expect(isSliceWalletLoopbackOrigin(origin)).toBe(true)
    expect(resolveSliceWalletIdOrigin(origin)).toBe(origin)
  })

  it.each([
    "https://localhost.evil.example:3443",
    "https://127.0.0.1.evil.example:3443",
    "https://192.168.1.10:3443",
    "https://user@localhost:3443",
    "https://localhost:3443/",
    "https://localhost:3443/checkout",
    "https://localhost:3443?redirect=evil",
    "https://localhost:3443#fragment",
    "ftp://localhost:3443"
  ])("keeps rejecting non-loopback or non-origin values %s", (origin) => {
    expect(isSliceWalletLoopbackOrigin(origin)).toBe(false)
    expect(() => resolveSliceWalletIdOrigin(origin)).toThrow(
      "official Slice ID or loopback"
    )
  })
})
