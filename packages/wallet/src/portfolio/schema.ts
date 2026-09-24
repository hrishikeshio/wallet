import * as z from "zod"

const decimal = z
  .string()
  .max(400)
  .regex(/^\d+(\.\d+)?$/)
const address = z.string().regex(/^0x[0-9a-fA-F]{40}$/)

export const portfolioNetworkSchema = z.object({
  chainId: z.number().int().positive(),
  status: z.enum(["complete", "partial", "unavailable"])
})

export const portfolioHoldingSchema = z.object({
  chainId: z.number().int().positive(),
  address,
  // The identity is verified separately from provider-supplied ticker symbols.
  currencyId: z.string().max(160),
  name: z.string().max(160),
  symbol: z.string().max(40),
  rawBalance: z.string().max(78).regex(/^\d+$/),
  decimals: z.number().int().min(0).max(255).nullable(),
  priceUsd: decimal.nullable(),
  priceUpdatedAt: z.iso.datetime().nullable(),
  priceWarning: z.enum(["conflicting", "averaged"]).optional(),
  priceExpiresAt: z.iso.datetime().nullable().optional()
})

export const portfolioSchema = z.object({
  account: address,
  updatedAt: z.iso.datetime(),
  networks: z.array(portfolioNetworkSchema).max(4),
  currencies: z
    .array(
      z.object({
        id: z.string(),
        name: z.string(),
        symbol: z.string(),
        balance: decimal.nullable(),
        valueUsd: decimal.nullable(),
        holdings: z.array(portfolioHoldingSchema).max(10000)
      })
    )
    .max(10000),
  totalValueUsd: decimal.nullable(),
  status: z.enum(["complete", "partial", "unavailable"]),
  unpricedAssetCount: z.number().int().nonnegative()
})
