import type { Address, Hex } from "viem"
import type { SliceWalletPermissionAuthorization } from "../protocol/index"
import type { SliceWalletSignedCheckout } from "./checkoutCeremony"
import type { SliceWalletRegistryCredential } from "./registry"

export type SliceWalletPopupRequiredReason =
  | "capability_unsupported"
  | "io_v2_unsupported"
  | "popup_blocked"
  | "user_activation_expired"
  | "viewport_too_small"
  | "visibility_unstable"
  | "webauthn_unavailable"

export type SliceWalletPendingCeremonyKind =
  | "connect"
  | "device_enroll"
  | "device_handoff"
  | "device_promote"
  | "grant"
  | "recovery"
  | "root_sign"

export type SliceWalletPendingCeremony = {
  createdAt: number
  /** Null for interactive login, which remains pending until completed or cancelled. */
  expiresAt: number | null
  kind: SliceWalletPendingCeremonyKind
  reason: SliceWalletPopupRequiredReason
}

export type SliceWalletActivePopup = {
  createdAt: number
  kind: SliceWalletPendingCeremonyKind | "checkout"
}

export type SliceWalletCeremonyContinuationResult =
  | Hex
  | SliceWalletSignedCheckout
  | SliceWalletPermissionAuthorization
  | readonly SliceWalletPermissionAuthorization[]
  | {
      account: Address
      accountIndex: number
      credentialIdHash: Hex
      nonce: Hex
      recovery?: {
        permissionId: Hex
        signerAddress: Address
      }
      type: "slice-wallet:ceremony-account"
      version: 1
    }
  | {
      account: Address
      action: "add" | "promote" | "remove"
      chainId: number
      credentialIdHash: Hex
      nonce: Hex
      permissionId: Hex
      revocationNotified?: boolean
      type: "slice-wallet:ceremony-device"
      userOperationHash: Hex | null
      version: 1
    }
  | {
      credentialId: string
      registry: SliceWalletRegistryCredential
    }

export type SliceWalletCeremonyBroker = {
  cancel: () => void
  /** Independently tracks an already open popup; deferred gesture state stays unchanged. */
  trackPopup?: (input: {
    kind: SliceWalletActivePopup["kind"]
    focus: () => boolean
    cancel: () => void
  }) => () => void
  getActivePopup?: () => SliceWalletActivePopup | null
  focusActivePopup?: () => boolean
  subscribeActivePopup?: (
    listener: (popup: SliceWalletActivePopup | null) => void
  ) => () => void
  continueInPopup: () => Promise<SliceWalletCeremonyContinuationResult>
  defer: <Result extends SliceWalletCeremonyContinuationResult>(input: {
    kind: SliceWalletPendingCeremonyKind
    reason: SliceWalletPopupRequiredReason
    resume: () => Promise<Result>
  }) => Promise<Result>
  getPending: () => SliceWalletPendingCeremony | null
  subscribe: (
    listener: (pending: SliceWalletPendingCeremony | null) => void
  ) => () => void
}
