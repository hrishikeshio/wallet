import type * as z from "zod"
import type {
  portfolioHoldingSchema,
  portfolioNetworkSchema,
  portfolioSchema
} from "../portfolio/schema"

export type WalletPortfolioHolding = z.infer<typeof portfolioHoldingSchema>
export type WalletPortfolioNetwork = z.infer<typeof portfolioNetworkSchema>
export type WalletPortfolio = z.infer<typeof portfolioSchema>
