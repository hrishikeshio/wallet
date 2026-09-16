import type { Address } from "viem"
import type { SliceWalletProtocolValue } from "../protocol/index"

export type SliceWalletCeremonyExtensionInput = {
  allowWalletSelection?: boolean
  appLogo?: string
  /** Stable by reference and idempotent while a login is pending. Prewarm and
   * activation can share this preparation without creating another login. */
  prepare?: () => Promise<SliceWalletProtocolValue>
  prepared?: SliceWalletProtocolValue
  signal?: AbortSignal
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
