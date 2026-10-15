import type { Hex } from "viem"
import type { WalletCall } from "../protocol/index"
import type { SliceWalletFrameSession } from "../protocol/types/frame"
import type { CreateSliceWalletCeremonyRootSignerParameters } from "./ceremony"
import type { SliceWalletUnsignedUserOperation } from "./frame"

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

export type SliceWalletCheckoutRequest = {
  account: `0x${string}`
  calls: readonly WalletCall[]
  chainId: number
  expiresAt: number
  fasterCheckout?: { session: SliceWalletFrameSession; enabled?: true }
  nonce: Hex
  replaces?: SliceWalletCheckoutReplacement
  surface?: "checkout_frame"
  type: "slice-wallet:checkout-request"
  version: 1
}

export type SliceWalletCheckoutPrepared = {
  nonce: Hex
  checkoutSession?: SliceWalletFrameSession
  type: "slice-wallet:checkout-prepared"
  userOperation: SliceWalletUnsignedUserOperation
  version: 1
}

export type SliceWalletSignedCheckout = {
  checkoutSession?: SliceWalletFrameSession
  hash: Hex
  signature: Hex
  userOperation: SliceWalletUnsignedUserOperation
}

export type CreateSliceWalletCheckoutSignerParameters = Omit<
  CreateSliceWalletCeremonyRootSignerParameters,
  "prepareRequest"
> & {
  calls: readonly WalletCall[]
  expiresAt: number
  fasterCheckout?: SliceWalletCheckoutRequest["fasterCheckout"]
  replaces?: SliceWalletCheckoutReplacement
}
