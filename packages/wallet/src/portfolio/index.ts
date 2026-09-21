import { formatUnits } from "viem"
import type {
  WalletPortfolio,
  WalletPortfolioHolding,
  WalletPortfolioNetwork
} from "../types/portfolio"
import { portfolioSchema } from "./schema"

export type {
  WalletPortfolio,
  WalletPortfolioHolding,
  WalletPortfolioNetwork
} from "../types/portfolio"
export { portfolioSchema } from "./schema"

/** USD arithmetic retains eight decimal places; token amounts remain exact. */
const usdDecimals = 8
const scaledDecimal = (value: string, decimals: number) => {
  const [whole = "0", fraction = ""] = value.split(".")
  return BigInt(whole + fraction.padEnd(decimals, "0").slice(0, decimals))
}

const holdingValue = (holding: WalletPortfolioHolding) => {
  if (holding.priceUsd === null || holding.decimals === null) return null
  const [whole = "0", fraction = ""] = holding.priceUsd.split(".")
  return (
    (BigInt(holding.rawBalance) *
      BigInt(whole + fraction) *
      10n ** BigInt(usdDecimals)) /
    10n ** BigInt(holding.decimals + fraction.length)
  )
}

export const aggregateWalletPortfolio = ({
  account,
  holdings,
  networks,
  updatedAt = new Date().toISOString()
}: {
  account: string
  holdings: WalletPortfolioHolding[]
  networks: WalletPortfolioNetwork[]
  updatedAt?: string
}): WalletPortfolio => {
  const unique = new Map<string, WalletPortfolioHolding>()
  for (const holding of holdings) {
    if (BigInt(holding.rawBalance) > 0n) {
      unique.set(`${holding.chainId}:${holding.address.toLowerCase()}`, holding)
    }
  }
  const groups = new Map<string, WalletPortfolioHolding[]>()
  for (const holding of unique.values()) {
    const group = groups.get(holding.currencyId) ?? []
    group.push(holding)
    groups.set(holding.currencyId, group)
  }
  let unpricedAssetCount = 0
  let stale = false
  const currencies = [...groups.entries()]
    .map(([id, assets]) => {
      const scale = Math.max(...assets.map((asset) => asset.decimals ?? 0))
      let amount = 0n
      let value = 0n
      let priced = false
      for (const asset of assets) {
        if (asset.decimals !== null)
          amount +=
            BigInt(asset.rawBalance) * 10n ** BigInt(scale - asset.decimals)
        const usd = holdingValue(asset)
        if (usd === null) unpricedAssetCount++
        else {
          value += usd
          priced = true
        }
        const priceTime =
          asset.priceUpdatedAt === null ? NaN : Date.parse(asset.priceUpdatedAt)
        if (
          usd !== null &&
          (asset.priceWarning !== undefined ||
            !Number.isFinite(priceTime) ||
            Date.parse(updatedAt) - priceTime > 300_000 ||
            priceTime > Date.parse(updatedAt) + 60_000 ||
            (asset.priceExpiresAt != null &&
              Date.parse(asset.priceExpiresAt) <= Date.parse(updatedAt)))
        )
          stale = true
      }
      return {
        id,
        name: assets[0]?.name,
        symbol: assets[0]?.symbol,
        balance: assets.some((asset) => asset.decimals === null)
          ? null
          : formatUnits(amount, scale),
        valueUsd: priced ? formatUnits(value, usdDecimals) : null,
        holdings: assets
      }
    })
    .sort((a, b) => {
      const left = scaledDecimal(a.valueUsd ?? "0", usdDecimals)
      const right = scaledDecimal(b.valueUsd ?? "0", usdDecimals)
      return left === right
        ? a.name.localeCompare(b.name)
        : left > right
          ? -1
          : 1
    })
  const unavailable =
    networks.length === 0 ||
    networks.every((network) => network.status === "unavailable")
  const priced = currencies.some((currency) => currency.valueUsd !== null)
  const total = currencies.reduce(
    (sum, currency) =>
      sum + scaledDecimal(currency.valueUsd ?? "0", usdDecimals),
    0n
  )
  return {
    account,
    updatedAt,
    networks,
    currencies,
    unpricedAssetCount,
    totalValueUsd:
      unavailable ||
      (!priced &&
        (currencies.length > 0 ||
          networks.some((network) => network.status !== "complete")))
        ? null
        : formatUnits(total, usdDecimals),
    status: unavailable
      ? "unavailable"
      : stale ||
          unpricedAssetCount > 0 ||
          networks.some((network) => network.status !== "complete")
        ? "partial"
        : "complete"
  }
}

/** The caller supplies its authenticated fetch when using the API directly. */
export const loadWalletPortfolio = async ({
  account,
  endpoint,
  fetch: fetcher = globalThis.fetch,
  signal,
  refresh = false
}: {
  account: string
  endpoint: string
  fetch?: typeof globalThis.fetch
  signal?: AbortSignal
  refresh?: boolean
}) => {
  if (!/^0x[0-9a-fA-F]{40}$/.test(account))
    throw new Error("Invalid account address")
  const url = new URL(endpoint)
  url.searchParams.set("account", account)
  if (refresh) url.searchParams.set("refresh", "1")
  const response = await fetcher(url, { signal })
  if (!response.ok) throw new Error("Balance is temporarily unavailable")
  const result = portfolioSchema.parse(await response.json())
  if (result.account.toLowerCase() !== account.toLowerCase())
    throw new Error("Balance account mismatch")
  return result
}
