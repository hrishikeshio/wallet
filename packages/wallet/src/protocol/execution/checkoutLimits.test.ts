import { describe, expect, it } from "bun:test"
import { encodeAbiParameters, hashTypedData, keccak256 } from "viem"
import type {
  SliceWalletCheckoutGrant,
  SliceWalletFrameSession,
  SliceWalletProtocolValue
} from "../types/frame"
import { maximumWalletAllowanceUsdMicrosDecimal } from "./allowance"
import {
  createSliceWalletCheckoutTermsSalt,
  getSliceWalletCheckoutGrantTerms,
  getSliceWalletCheckoutLimitWindow,
  getSliceWalletCheckoutTermsTypedData,
  hashSliceWalletCheckoutTerms,
  normalizeSliceWalletCheckoutGrant,
  parseSliceWalletCheckoutLimits,
  parseSliceWalletCheckoutTerms,
  withSliceWalletCheckoutLimits
} from "./checkoutLimits"
import { createSliceCheckoutPolicyDescriptor } from "./commerce/policies"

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
})

describe("checkout terms", () => {
  const salt = `0x${"ab".repeat(32)}` as const
  const terms = {
    dailyUsdMicros: "75000000",
    monthlyUsdMicros: "250000000",
    salt,
    version: 3
  }
  const encode = (daily: bigint, monthly: bigint, version: bigint) =>
    keccak256(
      encodeAbiParameters(
        [
          { type: "uint128" },
          { type: "uint128" },
          { type: "uint64" },
          { type: "bytes32" }
        ],
        [daily, monthly, version, salt]
      )
    )
  it("is keccak(daily, monthly, version, salt), zero for a window without a limit", () => {
    expect(hashSliceWalletCheckoutTerms(terms)).toBe(
      encode(75_000_000n, 250_000_000n, 3n)
    )
    expect(
      hashSliceWalletCheckoutTerms({
        monthlyUsdMicros: "250000000",
        salt,
        version: 3
      })
    ).toBe(encode(0n, 250_000_000n, 3n))
    // Another version or salt of the same limits is other terms.
    expect(hashSliceWalletCheckoutTerms(terms)).not.toBe(
      hashSliceWalletCheckoutTerms({ ...terms, version: 4 })
    )
    expect(hashSliceWalletCheckoutTerms(terms)).not.toBe(
      hashSliceWalletCheckoutTerms({ ...terms, salt: `0x${"cd".repeat(32)}` })
    )
  })
  it("makes a fresh 32-byte salt for new terms", () => {
    const first = createSliceWalletCheckoutTermsSalt()
    expect(first).toMatch(/^0x[0-9a-f]{64}$/)
    expect(createSliceWalletCheckoutTermsSalt()).not.toBe(first)
  })
  it("needs a limit, a positive integer version and a 32-byte salt", () => {
    expect(parseSliceWalletCheckoutTerms(terms)).toEqual(terms)
    for (const value of [
      { ...terms, version: 0 },
      { ...terms, version: 1.5 },
      { ...terms, version: "3" },
      { ...terms, salt: `0x${"ab".repeat(31)}` },
      { ...terms, salt: `0x${"AB".repeat(32)}` },
      { dailyUsdMicros: "75000000", salt },
      { salt, version: 3 },
      { ...terms, annualUsdMicros: "1" }
    ] as SliceWalletProtocolValue[])
      expect(() => parseSliceWalletCheckoutTerms(value)).toThrow()
  })
  it("reads a grant's terms: its limits at its version and salt, none without limits", () => {
    const grant = {
      allowanceUsdMicros: "250000000",
      coSignerAddress: "0x2000000000000000000000000000000000000002" as const
    }
    expect(getSliceWalletCheckoutGrantTerms(grant)).toBeNull()
    expect(
      getSliceWalletCheckoutGrantTerms({
        ...grant,
        limits: { monthlyUsdMicros: "250000000" },
        termsSalt: salt,
        termsVersion: 2
      })
    ).toEqual({ monthlyUsdMicros: "250000000", salt, version: 2 })
    for (const partial of [{ termsVersion: 2 }, { termsSalt: salt }])
      expect(() =>
        getSliceWalletCheckoutGrantTerms({
          ...grant,
          limits: { monthlyUsdMicros: "250000000" },
          ...partial
        })
      ).toThrow("version and salt")
  })
  it("reads a grant in one of its three forms, and refuses any mix", () => {
    const coSignerAddress = "0x2000000000000000000000000000000000000002"
    const termsHash = `0x${"cd".repeat(32)}` as const
    const limits = { monthlyUsdMicros: "250000000" }
    // A connection's allowance alone; new terms beside it; the held terms'
    // version and hash with no amounts.
    const forms: SliceWalletCheckoutGrant[] = [
      { allowanceUsdMicros: "250000000", coSignerAddress },
      {
        allowanceUsdMicros: "250000000",
        coSignerAddress,
        limits,
        termsSalt: salt,
        termsVersion: 2
      },
      { coSignerAddress, termsHash, termsVersion: 2 }
    ]
    for (const grant of forms)
      expect(normalizeSliceWalletCheckoutGrant(grant)).toEqual(grant)
    const mixes: SliceWalletCheckoutGrant[] = [
      // Limits without their terms' version and salt, or with one of them.
      { allowanceUsdMicros: "250000000", coSignerAddress, limits },
      {
        allowanceUsdMicros: "250000000",
        coSignerAddress,
        limits,
        termsVersion: 2
      },
      // Terms without limits.
      {
        allowanceUsdMicros: "250000000",
        coSignerAddress,
        termsSalt: salt,
        termsVersion: 2
      },
      // New terms with no allowance.
      { coSignerAddress, limits, termsSalt: salt, termsVersion: 2 },
      // A commitment with amounts, a salt, or no version.
      {
        allowanceUsdMicros: "250000000",
        coSignerAddress,
        termsHash,
        termsVersion: 2
      },
      { coSignerAddress, limits, termsHash, termsVersion: 2 },
      { coSignerAddress, termsHash, termsSalt: salt, termsVersion: 2 },
      { coSignerAddress, termsHash },
      // An allowance that is no canonical positive amount.
      { allowanceUsdMicros: "0", coSignerAddress },
      { allowanceUsdMicros: "0250", coSignerAddress }
    ]
    for (const grant of mixes)
      expect(() => normalizeSliceWalletCheckoutGrant(grant)).toThrow()
  })
  it("rebuilds a session's limits as new terms only", () => {
    const session: SliceWalletFrameSession & {
      checkout: SliceWalletCheckoutGrant
    } = {
      account: "0x1000000000000000000000000000000000000001",
      chainId: 8453,
      checkout: {
        coSignerAddress: "0x2000000000000000000000000000000000000002",
        termsHash: `0x${"cd".repeat(32)}`,
        termsVersion: 2
      },
      expiresAt: 1,
      grantKind: "checkout",
      permissionId: "0x01020304",
      policy: createSliceCheckoutPolicyDescriptor({
        account: "0x1000000000000000000000000000000000000001",
        chainId: 8453,
        expiresAt: 1
      }),
      publicKey: "0x04",
      signerId: "0x3000000000000000000000000000000000000003"
    }
    const limits = { dailyUsdMicros: "75000000", monthlyUsdMicros: "250000000" }
    expect(
      withSliceWalletCheckoutLimits(session, limits, {
        termsSalt: salt,
        termsVersion: 3
      }).checkout
    ).toEqual({
      allowanceUsdMicros: "250000000",
      coSignerAddress: session.checkout.coSignerAddress,
      limits,
      termsSalt: salt,
      termsVersion: 3
    })
    // The held terms, known by their hash, are no new terms to commit to.
    expect(() =>
      withSliceWalletCheckoutLimits(session, limits, session.checkout)
    ).toThrow("version and salt")
  })
  it("is EIP-712 typed data bound to the account and its chain", () => {
    const account = "0x23618e81E3f5cdF7f54C3d65f7FBc0aBf5B21E8f"
    const typedData = getSliceWalletCheckoutTermsTypedData({
      account,
      chainId: 8453,
      terms
    })
    expect(typedData).toEqual({
      domain: { chainId: 8453, name: "Slice ID Faster checkout", version: "1" },
      message: {
        account,
        dailyUsdMicros: 75_000_000n,
        monthlyUsdMicros: 250_000_000n,
        version: 3n,
        salt
      },
      primaryType: "FasterCheckoutTerms",
      types: {
        FasterCheckoutTerms: [
          { name: "account", type: "address" },
          { name: "dailyUsdMicros", type: "uint128" },
          { name: "monthlyUsdMicros", type: "uint128" },
          { name: "version", type: "uint64" },
          { name: "salt", type: "bytes32" }
        ]
      }
    })
    // Another chain is another message: the account's own signature, checked
    // through ERC-1271 or ERC-6492 by the API, holds on one chain alone.
    expect(
      hashTypedData(
        getSliceWalletCheckoutTermsTypedData({ account, chainId: 1, terms })
      )
    ).not.toBe(hashTypedData(typedData))
  })
})
