import { describe, expect, it } from "bun:test"
import { encodeAbiParameters, hashTypedData, keccak256 } from "viem"
import type {
  SliceWalletCheckoutGrant,
  SliceWalletFrameSession,
  SliceWalletProtocolValue
} from "../types/frame"
import {
  createSliceWalletCheckoutTermsSalt,
  getSliceWalletCheckoutGrantTerms,
  getSliceWalletCheckoutLimitPresets,
  getSliceWalletCheckoutLimitWindow,
  getSliceWalletCheckoutTermsTypedData,
  getSliceWalletDefaultCheckoutLimits,
  hashSliceWalletCheckoutTerms,
  isSameSliceWalletCheckoutLimits,
  normalizeSliceWalletCheckoutGrant,
  parseSliceWalletCheckoutLimits,
  parseSliceWalletCheckoutLimitsProposal,
  parseSliceWalletCheckoutTerms,
  resolveSliceWalletCheckoutLimits,
  sliceWalletCheckoutCurrencies,
  sliceWalletCheckoutLimitMaximum,
  withSliceWalletCheckoutLimits
} from "./checkoutLimits"
import { createSliceCheckoutPolicyDescriptor } from "./commerce/policies"

describe("checkout limits", () => {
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
  it("keeps either or both whole-unit windows in a supported currency", () => {
    expect(
      parseSliceWalletCheckoutLimits({
        currency: "EUR",
        daily: 75,
        monthly: 250
      })
    ).toEqual({ currency: "EUR", daily: 75, monthly: 250 })
    expect(
      parseSliceWalletCheckoutLimits({
        currency: "JPY",
        monthly: sliceWalletCheckoutLimitMaximum
      })
    ).toEqual({ currency: "JPY", monthly: sliceWalletCheckoutLimitMaximum })
  })
  it("rejects empty, fractional, zero, overflowing, string and currencyless limits", () => {
    const invalidValues: SliceWalletProtocolValue[] = [
      { currency: "USD" },
      { currency: "USD", daily: 0 },
      { currency: "USD", daily: 12.5 },
      { currency: "USD", daily: -1 },
      { currency: "USD", monthly: sliceWalletCheckoutLimitMaximum + 1 },
      { currency: "USD", daily: "75" },
      { currency: "usd", daily: 75 },
      { currency: "XYZ", daily: 75 },
      { daily: 75 },
      { currency: "USD", dailyUsdMicros: "75000000" }
    ]
    for (const value of invalidValues)
      expect(() => parseSliceWalletCheckoutLimits(value)).toThrow()
  })
  it("reads a site's proposal with or without a currency, and resolves it in the person's", () => {
    expect(parseSliceWalletCheckoutLimitsProposal({ monthly: 300 })).toEqual({
      monthly: 300
    })
    expect(
      parseSliceWalletCheckoutLimitsProposal({ currency: "GBP", daily: 50 })
    ).toEqual({ currency: "GBP", daily: 50 })
    for (const value of [
      {},
      { currency: "GBP" },
      { monthly: 0 },
      { currency: "XYZ", monthly: 300 }
    ] as SliceWalletProtocolValue[])
      expect(() => parseSliceWalletCheckoutLimitsProposal(value)).toThrow()
    expect(resolveSliceWalletCheckoutLimits({ monthly: 300 }, "EUR")).toEqual({
      currency: "EUR",
      monthly: 300
    })
    expect(
      resolveSliceWalletCheckoutLimits({ currency: "GBP", daily: 50 }, "EUR")
    ).toEqual({ currency: "GBP", daily: 50 })
  })
  it("offers round presets and a monthly default in each currency", () => {
    expect(getSliceWalletCheckoutLimitPresets("USD")).toEqual([
      100, 250, 500, 1_000
    ])
    expect(getSliceWalletCheckoutLimitPresets("JPY")).toEqual([
      10_000, 25_000, 50_000, 100_000
    ])
    expect(getSliceWalletDefaultCheckoutLimits("USD")).toEqual({
      currency: "USD",
      monthly: 250
    })
    expect(getSliceWalletDefaultCheckoutLimits("ARS")).toEqual({
      currency: "ARS",
      monthly: 250_000
    })
    for (const currency of sliceWalletCheckoutCurrencies)
      expect(
        parseSliceWalletCheckoutLimits(
          getSliceWalletDefaultCheckoutLimits(currency)
        )
      ).toEqual(getSliceWalletDefaultCheckoutLimits(currency))
  })
  it("compares limits by currency and both windows", () => {
    const limits = { currency: "EUR", monthly: 250 } as const
    expect(isSameSliceWalletCheckoutLimits(limits, { ...limits })).toBe(true)
    expect(isSameSliceWalletCheckoutLimits(undefined, undefined)).toBe(true)
    expect(
      isSameSliceWalletCheckoutLimits(limits, { ...limits, currency: "USD" })
    ).toBe(false)
    expect(
      isSameSliceWalletCheckoutLimits(limits, { ...limits, daily: 50 })
    ).toBe(false)
    expect(isSameSliceWalletCheckoutLimits(limits, undefined)).toBe(false)
  })
})

describe("checkout terms", () => {
  const salt = `0x${"ab".repeat(32)}` as const
  const terms = {
    currency: "EUR",
    daily: 75,
    monthly: 250,
    salt,
    version: 3
  } as const
  const encode = (
    currency: string,
    daily: bigint,
    monthly: bigint,
    version: bigint
  ) =>
    keccak256(
      encodeAbiParameters(
        [
          { type: "string" },
          { type: "uint64" },
          { type: "uint64" },
          { type: "uint64" },
          { type: "bytes32" }
        ],
        [currency, daily, monthly, version, salt]
      )
    )
  it("is keccak(currency, daily, monthly, version, salt), zero for a window without a limit", () => {
    expect(hashSliceWalletCheckoutTerms(terms)).toBe(
      encode("EUR", 75n, 250n, 3n)
    )
    expect(
      hashSliceWalletCheckoutTerms({
        currency: "EUR",
        monthly: 250,
        salt,
        version: 3
      })
    ).toBe(encode("EUR", 0n, 250n, 3n))
    // Another currency, version or salt of the same amounts is other terms.
    expect(hashSliceWalletCheckoutTerms(terms)).not.toBe(
      hashSliceWalletCheckoutTerms({ ...terms, currency: "USD" })
    )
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
  it("needs a limit, a currency, a positive integer version and a 32-byte salt", () => {
    expect(parseSliceWalletCheckoutTerms(terms)).toEqual(terms)
    for (const value of [
      { ...terms, version: 0 },
      { ...terms, version: 1.5 },
      { ...terms, version: "3" },
      { ...terms, salt: `0x${"ab".repeat(31)}` },
      { ...terms, salt: `0x${"AB".repeat(32)}` },
      { currency: "EUR", daily: 75, salt },
      { currency: "EUR", salt, version: 3 },
      { daily: 75, salt, version: 3 },
      { ...terms, annual: 1 }
    ] as SliceWalletProtocolValue[])
      expect(() => parseSliceWalletCheckoutTerms(value)).toThrow()
  })
  it("reads a grant's terms: its limits at its version and salt, none without limits", () => {
    const coSignerAddress = "0x2000000000000000000000000000000000000002"
    const limits = { currency: "EUR", monthly: 250 } as const
    expect(
      getSliceWalletCheckoutGrantTerms({
        allowanceUsdMicros: "250000000",
        coSignerAddress
      })
    ).toBeNull()
    expect(
      getSliceWalletCheckoutGrantTerms({
        coSignerAddress,
        limits,
        termsSalt: salt,
        termsVersion: 2
      })
    ).toEqual({ ...limits, salt, version: 2 })
    for (const partial of [{ termsVersion: 2 }, { termsSalt: salt }])
      expect(() =>
        getSliceWalletCheckoutGrantTerms({
          coSignerAddress,
          limits,
          ...partial
        })
      ).toThrow("version and salt")
  })
  it("reads a grant in one of its three forms, and refuses any mix", () => {
    const coSignerAddress = "0x2000000000000000000000000000000000000002"
    const termsHash = `0x${"cd".repeat(32)}` as const
    const limits = { currency: "EUR", monthly: 250 } as const
    // A connection's allowance alone; a browser's new terms with no
    // allowance; the held terms' version and hash with no amounts.
    const forms: SliceWalletCheckoutGrant[] = [
      { allowanceUsdMicros: "250000000", coSignerAddress },
      { coSignerAddress, limits, termsSalt: salt, termsVersion: 2 },
      { coSignerAddress, termsHash, termsVersion: 2 }
    ]
    for (const grant of forms)
      expect(normalizeSliceWalletCheckoutGrant(grant)).toEqual(grant)
    const mixes: SliceWalletCheckoutGrant[] = [
      // Limits without their terms' version and salt, or with one of them.
      { coSignerAddress, limits },
      { coSignerAddress, limits, termsVersion: 2 },
      // Terms without limits.
      { coSignerAddress, termsSalt: salt, termsVersion: 2 },
      // New terms beside an allowance.
      {
        allowanceUsdMicros: "250000000",
        coSignerAddress,
        limits,
        termsSalt: salt,
        termsVersion: 2
      },
      // Nothing to spend.
      { coSignerAddress },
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
    const limits = { currency: "EUR", daily: 75, monthly: 250 } as const
    expect(
      withSliceWalletCheckoutLimits(session, limits, {
        termsSalt: salt,
        termsVersion: 3
      }).checkout
    ).toEqual({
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
        currency: "EUR",
        daily: 75n,
        monthly: 250n,
        version: 3n,
        salt
      },
      primaryType: "FasterCheckoutTerms",
      types: {
        FasterCheckoutTerms: [
          { name: "account", type: "address" },
          { name: "currency", type: "string" },
          { name: "daily", type: "uint64" },
          { name: "monthly", type: "uint64" },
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
