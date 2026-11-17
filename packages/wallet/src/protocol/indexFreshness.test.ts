import { describe, expect, it } from "bun:test"
import { getSliceIndexMaxAgeSeconds } from "./indexFreshness"

describe("getSliceIndexMaxAgeSeconds", () => {
  it("allows each chain its indexer heartbeat plus 30 minutes", () => {
    expect(getSliceIndexMaxAgeSeconds(10)).toBe(3 * 60 * 60)
    expect(getSliceIndexMaxAgeSeconds(42161)).toBe(50 * 60)
    for (const chainId of [1, 8453, 31337])
      expect(getSliceIndexMaxAgeSeconds(chainId)).toBe(30 * 60)
  })
})
