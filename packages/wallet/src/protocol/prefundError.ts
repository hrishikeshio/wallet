import type { Chain } from "viem"

/** The sender's balance and EntryPoint deposit can't cover an unsponsored fee. */
export class SliceWalletPrefundError extends Error {
  constructor(chain?: Chain, options?: ErrorOptions) {
    const currency = chain
      ? `${chain.nativeCurrency.symbol} on ${chain.name}`
      : "native currency"
    super(
      `Your Slice ID account needs more ${currency} to cover the network fee.`,
      options
    )
    this.name = "SliceWalletPrefundError"
  }
}
