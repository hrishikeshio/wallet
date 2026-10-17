/**
 * A root payment that never confirmed, which this one replaces: signed at its
 * EntryPoint nonce, so only one of the two can land, and with fees at least
 * 10% over its own, so the bundler takes it in its place.
 */
export type SliceWalletCheckoutReplacement = {
  maxFeePerGas: bigint
  maxPriorityFeePerGas: bigint
  nonce: bigint
}
