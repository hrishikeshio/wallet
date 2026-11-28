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
  /**
   * The site asks Slice ID's paymaster for this payment's paymaster data
   * through its own session (`slice-wallet:paymaster-request`).
   */
  sponsorship?: "host"
  surface?: "checkout_frame"
  type: "slice-wallet:checkout-request"
  version: 1
}

/**
 * Slice ID asks the site for its paymaster's data for the payment it
 * prepares: `body` is the ERC-7677 `pm_getPaymasterData` request for the
 * account's operation, which the site sends through its own session.
 */
export type SliceWalletCheckoutPaymasterRequest = {
  body: string
  /** One answer each, under the same id. */
  id: Hex
  nonce: Hex
  type: "slice-wallet:paymaster-request"
  version: 1
}

/** The site's session route's answer to a paymaster request: its status and body. */
export type SliceWalletCheckoutPaymasterResponse = {
  body: string
  id: Hex
  nonce: Hex
  status: number
  type: "slice-wallet:paymaster-response"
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
  /**
   * Sends Slice ID's paymaster requests for the payment through the app's
   * same-origin session route, which signs them for the signed-in account.
   * Without it, Slice ID asks with its own sign-in alone.
   */
  fetchSponsorshipRequest?: (request: Request) => Promise<Response>
  replaces?: SliceWalletCheckoutReplacement
}
