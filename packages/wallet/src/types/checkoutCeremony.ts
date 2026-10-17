import type { Hex } from "viem"
import type { WalletCall } from "../protocol/index"
import type { SliceWalletFrameSession } from "../protocol/types/frame"
import type { CreateSliceWalletCeremonyRootSignerParameters } from "./ceremony"
import type { SliceWalletCheckoutReplacement } from "./checkoutPayment"
import type { SliceWalletUnsignedUserOperation } from "./frame"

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
