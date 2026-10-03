import { describe, expect, it } from "bun:test"
import type { SliceWalletProtocolValue } from "../types/frame"
import { maximumWalletAllowanceUsdMicrosDecimal } from "./allowance"
import {
  getSliceWalletCheckoutLimitWindow,
  hashSliceWalletCheckoutLimits,
  parseSliceWalletCheckoutLimits
} from "./checkoutLimits"

describe("checkout dollar limits", () => {
  it("uses real UTC calendar boundaries across midnight, leap February and December", () => {
    const second = (date: string) => Date.parse(date) / 1000
    expect(
      getSliceWalletCheckoutLimitWindow(
        "utc_day",
        second("2024-02-29T23:59:59Z")
      )
    ).toEqual({
      windowStart: second("2024-02-29T00:00:00Z"),
      windowEndExclusive: second("2024-03-01T00:00:00Z")
    })
    expect(
      getSliceWalletCheckoutLimitWindow(
        "utc_month",
        second("2024-02-29T23:59:59Z")
      )
    ).toEqual({
      windowStart: second("2024-02-01T00:00:00Z"),
      windowEndExclusive: second("2024-03-01T00:00:00Z")
    })
    expect(
      getSliceWalletCheckoutLimitWindow(
        "utc_month",
        second("2023-12-31T23:59:59Z")
      )
    ).toEqual({
      windowStart: second("2023-12-01T00:00:00Z"),
      windowEndExclusive: second("2024-01-01T00:00:00Z")
    })
    for (const timestamp of [
      -1,
      0.5,
      Number.POSITIVE_INFINITY,
      Number.MAX_SAFE_INTEGER
    ])
      expect(() =>
        getSliceWalletCheckoutLimitWindow("utc_month", timestamp)
      ).toThrow()
  })
  it("keeps either or both canonical positive windows", () => {
    expect(
      parseSliceWalletCheckoutLimits({
        dailyUsdMicros: "75000000",
        monthlyUsdMicros: "250000000"
      })
    ).toEqual({ dailyUsdMicros: "75000000", monthlyUsdMicros: "250000000" })
    expect(
      parseSliceWalletCheckoutLimits({
        monthlyUsdMicros: maximumWalletAllowanceUsdMicrosDecimal
      })
    ).toEqual({ monthlyUsdMicros: maximumWalletAllowanceUsdMicrosDecimal })
  })
  it("rejects empty, ambiguous, noncanonical, zero and overflowing limits", () => {
    const invalidValues: SliceWalletProtocolValue[] = [
      {},
      { dailyUsdMicros: "0" },
      { dailyUsdMicros: "01" },
      { monthlyUsdMicros: "340282366920938463463374607431768211456" },
      { dailyUsdMicros: 1 },
      { annualUsdMicros: "1" }
    ]
    for (const value of invalidValues)
      expect(() => parseSliceWalletCheckoutLimits(value)).toThrow()
  })
  it("commits both windows and distinguishes disabling one", () => {
    const both = hashSliceWalletCheckoutLimits({
      dailyUsdMicros: "75000000",
      monthlyUsdMicros: "250000000"
    })
    expect(both).not.toBe(
      hashSliceWalletCheckoutLimits({
        dailyUsdMicros: "75000001",
        monthlyUsdMicros: "250000000"
      })
    )
    expect(both).not.toBe(
      hashSliceWalletCheckoutLimits({
        dailyUsdMicros: "75000000",
        monthlyUsdMicros: "250000001"
      })
    )
    expect(both).not.toBe(
      hashSliceWalletCheckoutLimits({ monthlyUsdMicros: "250000000" })
    )
  })
})
