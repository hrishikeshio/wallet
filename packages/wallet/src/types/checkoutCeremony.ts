import type { Hex } from "viem"
import type { WalletCall } from "../protocol/index"
import type {
  SliceWalletCheckoutLimitsProposal,
  SliceWalletFrameSession
} from "../protocol/types/frame"
import type { CreateSliceWalletCeremonyRootSignerParameters } from "./ceremony"
import type {
  SliceWalletCheckoutReplacement,
  SliceWalletCheckoutUpkeep
} from "./checkoutPayment"
import type { SliceWalletUnsignedUserOperation } from "./frame"

export type SliceWalletCheckoutRequest = {
  account: `0x${string}`
  calls: readonly WalletCall[]
  chainId: number
  expiresAt: number
  /**
   * The site offers Faster checkout with this payment. Slice ID holds the
   * account's key, makes it when the person turns Faster checkout on, and
   * decides whether the passkey or the key signs. `enabled` turns it on
   * from Slice's own checkout, whose cart is where its buyer chose; any
   * other site's is the sheet's switch. `limits` are proposed for new
   * terms, in whole units of their currency, else of the person's.
   */
  fasterCheckout?: {
    enabled?: true
    limits?: SliceWalletCheckoutLimitsProposal
  }
  nonce: Hex
  replaces?: SliceWalletCheckoutReplacement
  surface?: "checkout_frame"
  type: "slice-wallet:checkout-request"
  version: 1
}

export type SliceWalletCheckoutPrepared = SliceWalletCheckoutUpkeep & {
  nonce: Hex
  /** The Faster checkout key Slice ID installs with this payment: its install follows the reviewed calls. */
  checkoutSession?: SliceWalletFrameSession
  type: "slice-wallet:checkout-prepared"
  userOperation: SliceWalletUnsignedUserOperation
  /**
   * A payment Slice ID signed with the account's Faster checkout key: its
   * co-signature's last valid second, after which it can never run.
   */
  validUntil?: number
  version: 1
}

export type SliceWalletSignedCheckout = {
  hash: Hex
  signature: Hex
  userOperation: SliceWalletUnsignedUserOperation
  /** Signed with the account's Faster checkout key: the last second it can run. */
  validUntil?: number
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
