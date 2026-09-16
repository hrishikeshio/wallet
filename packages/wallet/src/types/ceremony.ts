import type { Address, Hex, SignableMessage } from "viem"
import type {
  SliceWalletFrameSession,
  SliceWalletPermissionAuthorization,
  SliceWalletProtocolValue
} from "../protocol/index"
import type {
  CreateSliceWalletRegisteredKernelAccountParameters,
  SliceWalletRootSignatureRequest
} from "./account"
import type { SliceWalletCeremonyExtensionInput } from "./ceremonyExtension"
import type {
  SliceWalletCeremonyBroker,
  SliceWalletPopupRequiredReason
} from "./pendingCeremony"
import type { SliceWalletRegistryCredential } from "./registry"

export type SliceWalletCeremonyMode = "auto" | "iframe" | "popup"

export type SliceWalletCeremonySurface = {
  close: () => void
  readonly closed: boolean
  /** Popups may close themselves after queuing a response; host dismissal must still reject it. */
  readonly closedByHost?: boolean
  postMessage: (
    message: SliceWalletProtocolValue,
    targetOrigin: string,
    transfer: Transferable[]
  ) => void
  reveal: () => void
  source: WindowProxy
}

export type SliceWalletCeremonyChannel = {
  port: MessagePort
  surface: SliceWalletCeremonySurface
}

export type OpenSliceWalletCeremonyChannelParameters = {
  brokerAvailable?: boolean
  document?: Document
  extensionRoute?: SliceWalletExtensionRoute
  idOrigin: string
  inlineMount?: SliceWalletCeremonyInlineMount
  mode?: SliceWalletCeremonyMode
  nonce: Hex
  path: string
  popupName?: string
  readyTimeoutMs?: number
  signal?: AbortSignal
  prewarm?: boolean
  revealOnReady?: boolean
  window: Window
}

export type SliceWalletAccountOnboarding = {
  /** Return false when this attempt no longer owns the account selection. */
  retain: (input: SliceWalletCeremonyChannel & { nonce: Hex }) => boolean
  close: () => void
}

export type SliceWalletAccountSurfaceCache = {
  warm: (
    input: OpenSliceWalletCeremonyChannelParameters,
    extension?: SliceWalletCeremonyExtensionInput,
    signerReady?: Promise<void>
  ) => Promise<void>
  take: (
    input: OpenSliceWalletCeremonyChannelParameters,
    extension?: SliceWalletCeremonyExtensionInput
  ) =>
    | (SliceWalletCeremonyChannel & {
        nonce: Hex
        prepared: boolean
        ready: boolean
      })
    | undefined
  destroy: () => void
}

export type SliceWalletCeremonyInlineMount = {
  className?: string
  container: HTMLElement
  fragmentParameters?: Readonly<Record<string, string>>
  height?: number
}

export type SliceWalletCeremonyReadyMessage = {
  type: "slice-wallet:ceremony-ready"
  version: 1
}

export type SliceWalletCeremonyConnectMessage = {
  extensionRoute?: SliceWalletExtensionRoute
  nonce: Hex
  type: "slice-wallet:ceremony-connect"
  version: 1
}

export type SliceWalletCeremonyRevealMessage = {
  nonce: Hex
  type: "slice-wallet:ceremony-reveal"
  version: 1
}

export type SliceWalletCeremonyActivateMessage = {
  nonce: Hex
  type: "slice-wallet:ceremony-activate"
  version: 1
}

export type SliceWalletOnboardingDismissedMessage = {
  nonce: Hex
  type: "slice-wallet:onboarding-dismissed"
  version: 1
}

export type SliceWalletCeremonyAuthorizationMessage = {
  authorization: SliceWalletPermissionAuthorization
  nonce: Hex
  type: "slice-wallet:ceremony-authorization"
  version: 1
}

export type SliceWalletCeremonyAuthorizationsMessage = {
  authorizations: readonly SliceWalletPermissionAuthorization[]
  nonce: Hex
  type: "slice-wallet:ceremony-authorizations"
  version: 1
}

export type SliceWalletCeremonyErrorMessage = {
  code:
    | "authorization_failed"
    | "bridge_unavailable"
    | "invalid_request"
    | "user_rejected"
    | "wallet_selection_requested"
  message: string
  nonce: Hex
  type: "slice-wallet:ceremony-error"
  version: 1
}

export type SliceWalletCeremonyPopupRequiredMessage = {
  nonce: Hex
  reason: SliceWalletPopupRequiredReason
  type: "slice-wallet:popup-required"
  version: 1
}

export type SliceWalletCeremonyResponse =
  | SliceWalletCeremonyAuthorizationMessage
  | SliceWalletCeremonyAuthorizationsMessage
  | SliceWalletCeremonyErrorMessage
  | SliceWalletCeremonyPopupRequiredMessage

export type SliceWalletCeremonyAccountMessage = {
  onboarding?: boolean
  account: Address
  accountIndex: number
  credentialIdHash: Hex
  nonce: Hex
  recovery?: {
    permissionId: Hex
    signerAddress: Address
  }
  extension?: SliceWalletProtocolValue
  type: "slice-wallet:ceremony-account"
  version: 1
}

export type SliceWalletCeremonyAccountResponse =
  | SliceWalletCeremonyAccountMessage
  | SliceWalletCeremonyErrorMessage
  | SliceWalletCeremonyPopupRequiredMessage

export type SliceWalletConnectedAccount = SliceWalletRegistryCredential & {
  recovery?: {
    permissionId: Hex
    signerAddress: Address
  }
  extension?: SliceWalletProtocolValue
}

export type SliceWalletExtensionRoute = {
  channel: "chromium-extension"
  id: string
  origin: string
  version: 1
}

export type SliceWalletCeremonyRootSignRequest = {
  account: Address
  chainId: number
  extensionRoute?: SliceWalletExtensionRoute
  nonce: Hex
  request: SliceWalletRootSignatureRequest
  surface?: "checkout_frame"
  type: "slice-wallet:root-sign-request"
  version: 1
}

export type SliceWalletCeremonyRootSignatureMessage = {
  hash: Hex
  nonce: Hex
  signature: Hex
  type: "slice-wallet:root-signature"
  version: 1
}

export type SliceWalletCeremonyRootResponse =
  | SliceWalletCeremonyRootSignatureMessage
  | SliceWalletCeremonyErrorMessage
  | SliceWalletCeremonyPopupRequiredMessage

export type SliceWalletCeremonyDeviceMessage = {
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

export type SliceWalletCeremonyDeviceResponse =
  | SliceWalletCeremonyDeviceMessage
  | SliceWalletCeremonyErrorMessage
  | SliceWalletCeremonyPopupRequiredMessage

export type AuthorizeSliceWalletSessionParameters = {
  ceremonyBroker?: SliceWalletCeremonyBroker
  ceremonyMode?: SliceWalletCeremonyMode
  document?: Document
  idOrigin: string
  popupReadyTimeoutMs?: number
  session: SliceWalletFrameSession
  timeoutMs?: number
  window: Window
}

export type AuthorizeSliceWalletSessionsParameters = Omit<
  AuthorizeSliceWalletSessionParameters,
  "session"
> & {
  sessions: readonly SliceWalletFrameSession[]
}

export type ConnectSliceWalletAccountParameters = {
  /** The reviewed account UI is ready for user input, not merely its bridge. */
  onReady?: () => void
  signal?: AbortSignal
  onboarding?: SliceWalletAccountOnboarding
  surfaceCache?: SliceWalletAccountSurfaceCache
  /** Load the signer alongside the visible ceremony, before enabling approval. */
  signerReady?: Promise<void>
  allowWalletSelection?: boolean
  appLogo?: string
  ceremonyBroker?: SliceWalletCeremonyBroker
  ceremonyMode?: SliceWalletCeremonyMode
  chainId: number
  document?: Document
  fetch?: typeof fetch
  idOrigin: string
  extension?: SliceWalletCeremonyExtensionInput
  extensionRoute?: SliceWalletExtensionRoute
  timeoutMs?: number
  window: Window
}

export type RequestSliceWalletCeremonyExtensionParameters = Omit<
  ConnectSliceWalletAccountParameters,
  "extension"
> & {
  account: Address
  extension: SliceWalletCeremonyExtensionInput
}

export type CreateSliceWalletCeremonyRootSignerParameters = {
  account: Address
  ceremonyMode?: SliceWalletCeremonyMode
  ceremonyBroker?: SliceWalletCeremonyBroker
  chainId: number
  document?: Document
  idOrigin: string
  inlineMount?: SliceWalletCeremonyInlineMount
  prepareRequest?: (input: {
    chainId: number
    expectedHash: Hex
    purpose: SliceWalletRootSignatureRequest["purpose"]
    request: SliceWalletRootSignatureRequest
  }) => Promise<SliceWalletExtensionRoute | null>
  timeoutMs?: number
  window: Window
}

export type CreateSliceWalletCeremonyKernelAccountParameters = Omit<
  CreateSliceWalletRegisteredKernelAccountParameters,
  "rootSigner"
> & {
  ceremonyBroker?: SliceWalletCeremonyBroker
  ceremonyMode?: SliceWalletCeremonyMode
  document?: Document
  idOrigin: string
  prepareRootRequest?: CreateSliceWalletCeremonyRootSignerParameters["prepareRequest"]
  window: Window
}

export type ManageSliceWalletDeviceParameters = {
  account: Address
  ceremonyMode?: SliceWalletCeremonyMode
  ceremonyBroker?: SliceWalletCeremonyBroker
  chainId: number
  credentialIdHash?: Hex
  document?: Document
  idOrigin: string
  timeoutMs?: number
  window: Window
}

export type RegisterRecoveredSliceWalletCredentialParameters = {
  account: Address
  accountIndex: number
  ceremonyBroker?: SliceWalletCeremonyBroker
  ceremonyMode?: SliceWalletCeremonyMode
  chainId: number
  document?: Document
  factoryVersion: string
  idOrigin: string
  recoveryPermissionId: Hex
  recoverySignerAddress: Address
  signMessage: (message: SignableMessage) => Promise<Hex>
  timeoutMs?: number
  window: Window
}
