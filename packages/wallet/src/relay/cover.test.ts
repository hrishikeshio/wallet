import { describe, expect, test } from "bun:test"
import { getSliceWalletRelayCatchUpGas } from "./cover"

const quote = { preVerificationGas: { fixed: 85_000n, perByte: 20n } }
const copy = {
  callGasLimit: 200_000n,
  size: 1_000,
  verificationGasLimit: 389_000n
}
/** A creation's factory data of 100 bytes. */
const factoryData = `0x${"00".repeat(100)}` as const

describe("what a chain's catch-up charges", () => {
  test("is each copy's budget and bytes as a transaction of its own", () => {
    // 389,000 + 200,000 + 85,000 + 20 × 1,000 each.
    expect(getSliceWalletRelayCatchUpGas({ copies: 1, copy, quote })).toBe(
      694_000n
    )
    expect(getSliceWalletRelayCatchUpGas({ copies: 3, copy, quote })).toBe(
      3n * 694_000n
    )
  })

  test("charges the relayer's deployment at the creation's budget, within the gas it is sent with", () => {
    const deployed = (guardians: number) =>
      getSliceWalletRelayCatchUpGas({
        copies: 0,
        copy,
        deployment: { factoryData, guardians },
        quote
      })
    // The deployment's 400,000, its transaction's 85,000 and 20 × 100 bytes.
    expect(deployed(0)).toBe(487_000n)
    // A recovery method of one guardian installed with it: 700,000 more,
    // 30,000 for each further guardian.
    expect(deployed(1)).toBe(1_187_000n)
    expect(deployed(3)).toBe(1_247_000n)
    // Sixteen guardians' budget, 1,550,000, is past the 1,500,000 a
    // deployment is sent with at most.
    expect(deployed(16)).toBe(1_587_000n)
    // With the copies it comes before.
    expect(
      getSliceWalletRelayCatchUpGas({
        copies: 2,
        copy,
        deployment: { factoryData, guardians: 1 },
        quote
      })
    ).toBe(2n * 694_000n + 1_187_000n)
  })
})
