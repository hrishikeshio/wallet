import type { Hex } from "viem"
import type { WalletCall } from "../protocol/index"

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

/**
 * How a passkey's payment Slice ID prepared is signed, beyond the reviewed
 * calls and a key's install: the account's own upkeep around them, and the
 * device passkey that signs it.
 */
export type SliceWalletCheckoutUpkeep = {
  /**
   * The account's own upkeep Slice ID folds into a payment a passkey signs,
   * around the reviewed calls and the key's install: `before`, what brings
   * the chain to the account's target and the uninstalls of Faster checkout
   * keys this browser replaces or the account removed; `after`, the
   * target's markers. Only the account's own administration
   * (`isAcceptedSliceRotationCall`, `classifySliceSmartAccountCall`).
   */
  accountCalls?: {
    after: readonly WalletCall[]
    before: readonly WalletCall[]
  }
  /**
   * The device passkey whose permission validates the payment, by its
   * credential id hash: a passkey other than the main one signs it.
   */
  devicePasskey?: Hex
}
