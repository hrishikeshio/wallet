import { describe, expect, test } from "bun:test"
import {
  aggregateWalletPortfolio,
  loadWalletPortfolio,
  portfolioSchema,
  type WalletPortfolioHolding
} from "./index"

const account = "0x1111111111111111111111111111111111111111"
const updatedAt = "2026-09-20T12:00:00.000Z"
const asset = (
  patch: Partial<WalletPortfolioHolding> = {}
): WalletPortfolioHolding => ({
  chainId: 1,
  address: account,
  currencyId: "usdc",
  name: "USDC",
  symbol: "USDC",
  rawBalance: "1250000",
  decimals: 6,
  priceUsd: "0.999",
  priceUpdatedAt: updatedAt,
  ...patch
})
const build = (holdings: WalletPortfolioHolding[]) =>
  aggregateWalletPortfolio({
    account,
    holdings,
    updatedAt,
    networks: [
      { chainId: 1, status: "complete" },
      { chainId: 8453, status: "complete" }
    ]
  })

describe("universal portfolio", () => {
  test("preserves extreme valid decimals and does not report partial empty results as zero", () => {
    const result = build([asset({ decimals: 255, rawBalance: "1" })])
    expect(portfolioSchema.safeParse(result).success).toBe(true)
    expect(result.currencies[0]?.holdings[0]?.rawBalance).toBe("1")
    expect(
      aggregateWalletPortfolio({
        account,
        holdings: [],
        networks: [{ chainId: 1, status: "partial" }]
      }).totalValueUsd
    ).toBeNull()
  })
  test("groups verified currency identities across chains and different decimals, exactly", () => {
    const result = build([
      asset(),
      asset({ chainId: 8453, decimals: 18, rawBalance: "2000000000000000001" })
    ])
    expect(result.currencies).toHaveLength(1)
    expect(result.currencies[0]?.balance).toBe("3.250000000000000001")
    expect(result.currencies[0]?.holdings[1]?.rawBalance).toBe(
      "2000000000000000001"
    )
    expect(result.totalValueUsd).toBe("3.24675")
    expect(result.status).toBe("complete")
  })
  test("does not group ticker collisions or double count repeated implementations", () => {
    const result = build([
      asset(),
      asset(),
      asset({ chainId: 8453, currencyId: "unverified:8453" })
    ])
    expect(result.currencies).toHaveLength(2)
    expect(result.totalValueUsd).toBe("2.4975")
  })
  test("retains unpriced and unknown-decimal assets rather than guessing", () => {
    const result = build([asset({ decimals: null, priceUsd: null })])
    expect(result.totalValueUsd).toBeNull()
    expect(result.currencies[0]?.balance).toBeNull()
    expect(result.currencies[0]?.holdings[0]?.rawBalance).toBe("1250000")
    expect(result.unpricedAssetCount).toBe(1)
    expect(result.status).toBe("partial")
  })
  test("distinguishes empty, partial, stale and unavailable", () => {
    expect(build([]).totalValueUsd).toBe("0")
    expect(
      build([asset({ priceUpdatedAt: "2026-09-20T11:00:00.000Z" })]).status
    ).toBe("partial")
    expect(
      aggregateWalletPortfolio({
        account,
        holdings: [],
        networks: [{ chainId: 1, status: "unavailable" }]
      }).totalValueUsd
    ).toBeNull()
    expect(
      aggregateWalletPortfolio({
        account,
        holdings: [],
        networks: [{ chainId: 1, status: "partial" }]
      }).status
    ).toBe("partial")
  })
  test("values very large raw balances with tiny prices without floating point", () => {
    const result = build([
      asset({
        rawBalance: "1000000000000000000000000000000000000",
        decimals: 18,
        priceUsd: "0.000000000000000001"
      })
    ])
    expect(result.totalValueUsd).toBe("1")
  })
  test("rejects a response for another account and preserves caller authentication", async () => {
    let url = ""
    const fetcher = Object.assign(
      async (input: Parameters<typeof fetch>[0]) => {
        url = String(input)
        return Response.json({
          ...build([]),
          account: "0x2222222222222222222222222222222222222222"
        })
      },
      { preconnect: fetch.preconnect }
    )
    await expect(
      loadWalletPortfolio({
        account,
        endpoint: "https://api.example/slice-id/v1/portfolio",
        fetch: fetcher
      })
    ).rejects.toThrow("mismatch")
    expect(url).toContain(`account=${account}`)
  })
  test("only explicitly requested refreshes bypass the server snapshot", async () => {
    const urls: URL[] = []
    const fetcher = Object.assign(
      async (input: Parameters<typeof fetch>[0]) => {
        urls.push(new URL(String(input)))
        return Response.json(build([]))
      },
      { preconnect: fetch.preconnect }
    )
    const options = {
      account,
      endpoint: "https://api.example/slice-id/v1/portfolio",
      fetch: fetcher
    }
    await loadWalletPortfolio(options)
    await loadWalletPortfolio({ ...options, refresh: true })
    expect(urls[0]?.searchParams.has("refresh")).toBe(false)
    expect(urls[1]?.searchParams.get("refresh")).toBe("1")
  })
})
