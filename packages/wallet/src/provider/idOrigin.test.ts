import { describe, expect, it } from "bun:test"
import {
  resolveSliceWalletIdOrigin,
  sliceWalletDefaultIdOrigin
} from "./idOrigin"

describe("Slice Wallet ID origin", () => {
  it("defaults to production and accepts only official or loopback origins", () => {
    expect(resolveSliceWalletIdOrigin()).toBe(sliceWalletDefaultIdOrigin)
    expect(resolveSliceWalletIdOrigin("https://staging-id.slice.so")).toBe(
      "https://staging-id.slice.so"
    )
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
})
