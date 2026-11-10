import type { Address } from "viem"
import type { SliceWalletProtocolValue } from "../protocol/index"
import type { SliceWalletSheetBounds } from "./ceremony"

export type SliceWalletCeremonyExtensionInput = {
  allowWalletSelection?: boolean
  appLogo?: string
  /**
   * The external wallet already connected to the app, signing in: Slice ID
   * shows the access with its address, then Continue
   * (`connected_wallet_requested`) or Use another wallet
   * (`wallet_selection_requested`). Shown only, never trusted: the app's
   * signing path checks the account again.
   */
  externalAccount?: Address
  /** Stable by reference and idempotent while a login is pending. Prewarm and
   * activation can share this preparation without creating another login. */
  prepare?: () => Promise<SliceWalletProtocolValue>
  prepared?: SliceWalletProtocolValue
  signal?: AbortSignal
  /**
   * The app's wallet list, shown in place of Slice ID's sheet when the person
   * chooses another wallet there: it opens from the sheet's `bounds` while
   * the sheet waits hidden with its request. `back` (the list's own `bounds`)
   * shows the sheet again, resizing from the list, and resolves once it
   * shows. Resolves when the list is done: unless it went `back`, the request
   * then ends as the person chose another wallet. `signal` aborts when the
   * request ends otherwise, and the list closes. Without it, or where the
   * sheet is a window, choosing another wallet ends the request at once.
   */
  walletList?: (sheet: {
    back: (bounds: SliceWalletSheetBounds) => Promise<void>
    bounds: SliceWalletSheetBounds
    signal: AbortSignal
  }) => Promise<void>
}

export type SliceWalletCeremonyExtensionRequestMessage =
  | {
      status: "none" | "preparing"
      type: "slice-wallet:ceremony-extension-request"
    }
  | {
      request: SliceWalletProtocolValue
      status: "prepared"
      type: "slice-wallet:ceremony-extension-request"
    }
  | {
      status: "preparation_failed"
      type: "slice-wallet:ceremony-extension-request"
    }

export type SliceWalletExtensionConnectResult = {
  account: Address
  extension?: SliceWalletProtocolValue
}
