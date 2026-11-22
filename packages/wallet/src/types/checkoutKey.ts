import type { Address, Hex } from "viem"
import type { SliceWalletFrameSession } from "../protocol/index"

/**
 * What a checkout key's record keeps beside the key, so it moves with it
 * between the Slice ID documents that share the record: the signer frame and
 * Slice ID's own windows and dialogs.
 */
export type SliceWalletStoredCheckoutKey = {
  /** The API's row for the key, once it registered. */
  walletPermissionId?: string
  /**
   * The payment that installs the key, at its nonce, until the API
   * activates the key once that payment is final. A payment that replaced
   * another at its nonce, installing this same key, names the payments it
   * replaced (`replaced`): any of them may be the one that lands.
   */
  install?: {
    nonce: string
    replaced?: Hex[]
    userOperationHash: Hex
  }
  /**
   * The key this one renews, this browser's previous, by its signer and
   * the API's row: it ends there once this one is live, its own proof
   * signing that (the install uninstalled it on chain).
   */
  replaces?: { signerId: Address; walletPermissionId: string }
  /**
   * The key's last co-signed payment: no other is signed at its nonce or
   * below until the chain moves past it or `validUntil` passes.
   */
  payment?: { nonce: string; userOperationHash: Hex; validUntil: number }
}

/**
 * A checkout key the frame holds for the trusted checkout, as it answers
 * `getCheckoutKey`. With `install`, a passkey payment's install registered
 * and waiting for that payment to be final: the trusted checkout has the API
 * activate it with the key's own proof, ends the key it renews
 * (`replaces`) there, then commits it in the frame (`commitSession`). The
 * payment that installs it may be any of `install`'s: the last one signed,
 * or one it replaced at that nonce (`replaced`).
 */
export type SliceWalletFrameCheckoutKey = {
  install?: { replaced?: Hex[]; userOperationHash: Hex }
  replaces?: { signerId: Address; walletPermissionId: string }
  session: SliceWalletFrameSession
  walletPermissionId: string
}
