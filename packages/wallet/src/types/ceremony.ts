import type { Address, Hex, SignableMessage } from "viem"
import type {
  SliceWalletFrameSession,
  SliceWalletPermissionAuthorization,
  SliceWalletProtocolValue,
  SliceWalletRecoveryGuardians
} from "../protocol/index"
import type {
  CreateSliceWalletRegisteredKernelAccountParameters,
  SliceWalletRootSignatureRequest
} from "./account"
import type { SliceWalletCeremonyExtensionInput } from "./ceremonyExtension"
import type { SliceWalletGrantRevocationProof } from "./frame"
import type {
  SliceWalletActivePopup,
  SliceWalletCeremonyBroker,
  SliceWalletPopupRequiredReason
} from "./pendingCeremony"
import type { SliceWalletRegistryCredentialLookup } from "./registry"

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
  /**
   * Hides a frame's sheet at once, its document and request kept, while the
   * host shows a sheet of its own in its place; `reveal` shows it again.
   * Windows have none.
   */
  conceal?: () => void
  source: WindowProxy
  /**
   * Aborts when the document announces readiness again after its handshake:
   * it was replaced or could not claim its connection, so this channel's
   * port no longer reaches it.
   */
  readonly unbound?: AbortSignal
}

export type SliceWalletCeremonyChannel = {
  port: MessagePort
  surface: SliceWalletCeremonySurface
}

export type OpenSliceWalletCeremonyChannelParameters = {
  brokerAvailable?: boolean
  ceremonyBroker?: SliceWalletCeremonyBroker
  ceremonyKind?: SliceWalletActivePopup["kind"]
  document?: Document
  extensionRoute?: SliceWalletExtensionRoute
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

export type SliceWalletAccountSurfaceCache = {
  warm: (
    input: OpenSliceWalletCeremonyChannelParameters,
    extension?: SliceWalletCeremonyExtensionInput,
    signerReady?: Promise<void>
  ) => Promise<void>
  /**
   * Activates and shows the matching warm document if it has loaded; never
   * waits.
   */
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
  /**
   * Like `take`, but a matching warm document that is still loading is
   * adopted and awaited (bounded by its ready timeout, cancelled by the
   * input's signal) instead of discarded. `undefined` means the request
   * opens a fresh one.
   */
  claim: (
    input: OpenSliceWalletCeremonyChannelParameters,
    extension?: SliceWalletCeremonyExtensionInput
  ) => Promise<
    | (SliceWalletCeremonyChannel & {
        nonce: Hex
        prepared: boolean
        ready: boolean
      })
    | undefined
  >
  destroy: () => void
}

/** The account, chain and host a warm root ceremony document is bound to. */
export type SliceWalletRootSurfaceInput = {
  account: Address
  brokerAvailable?: boolean
  chainId: number
  document?: Document
  mode?: SliceWalletCeremonyMode
  /** Bounds the document's handshake, and a request's wait for a loading one. */
  readyTimeoutMs?: number
  window: Window
}

/**
 * At most one hidden, unactivated root ceremony document (`/dialog/root`),
 * opened before its request so the request only has to activate it.
 */
export type SliceWalletRootSurfaceCache = {
  /**
   * Opens (or keeps) the warm document for this account and chain; never
   * waits. `idle` defers it to an idle period and only while the page is
   * visible.
   */
  warm: (
    input: SliceWalletRootSurfaceInput,
    options?: { idle?: boolean }
  ) => void
  /**
   * Hands the warm document to exactly one request, after sending it
   * `ceremony-activate` and receiving its `ceremony-activated`. A document
   * that is still loading is awaited up to `readyTimeoutMs`; if it cannot
   * load here, this rejects like a fresh dialog would. A document that does
   * not acknowledge its activation in time (replaced, crashed, unbound) is
   * closed. `undefined` means the request opens a fresh one.
   */
  take: (
    input: SliceWalletRootSurfaceInput
  ) => Promise<(SliceWalletCeremonyChannel & { nonce: Hex }) | undefined>
  /** Closes the warm document and cancels a pending idle warm. */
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

/** A sheet's size, which Slice ID's sheet and the host's hand each other. */
export type SliceWalletSheetBounds = {
  height: number
  width: number
}

/**
 * The person chose another wallet in a sheet whose request lets the host
 * show its wallet list in the sheet's place (`walletList=1`): the host hides
 * the sheet, its request kept, and shows the list from the sheet's `bounds`.
 */
export type SliceWalletCeremonyWalletListMessage = {
  bounds: SliceWalletSheetBounds
  nonce: Hex
  type: "slice-wallet:ceremony-wallet-list"
  version: 1
}

/**
 * The host's wallet list went back to the sheet: it shows again as the
 * person left it, its frame moving from the list's `bounds`, and answers
 * with `slice-wallet:ceremony-reveal` once it may show.
 */
export type SliceWalletCeremonyWalletListBackMessage = {
  bounds: SliceWalletSheetBounds
  nonce: Hex
  type: "slice-wallet:ceremony-wallet-list-back"
  version: 1
}

/**
 * The ceremony holds progress that leaving the page would lose (sign-up's
 * backup step), or no longer does: while it does, the host page asks before
 * it unloads.
 */
export type SliceWalletCeremonyLeaveWarningMessage = {
  active: boolean
  nonce: Hex
  type: "slice-wallet:ceremony-leave-warning"
  version: 1
}

export type SliceWalletCeremonyActivateMessage = {
  nonce: Hex
  type: "slice-wallet:ceremony-activate"
  version: 1
}

/**
 * A warm root ceremony's answer to its activation: the document is alive and
 * reads this channel, so the host may send its request.
 */
export type SliceWalletCeremonyActivatedMessage = {
  nonce: Hex
  type: "slice-wallet:ceremony-activated"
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
    | "connected_wallet_requested"
    | "invalid_request"
    | "sign_out_requested"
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
  account: Address
  accountIndex: number
  credentialIdHash: Hex
  /**
   * The account's name as Slice ID shows it (its label there), or null when
   * it has none. Besides the address, the only thing about the user a host
   * learns without asking for more.
   */
  name: string | null
  nonce: Hex
  extension?: SliceWalletProtocolValue
  type: "slice-wallet:ceremony-account"
  version: 1
}

export type SliceWalletCeremonyAccountResponse =
  | SliceWalletCeremonyAccountMessage
  | SliceWalletCeremonyErrorMessage
  | SliceWalletCeremonyPopupRequiredMessage

export type SliceWalletConnectedAccount =
  SliceWalletRegistryCredentialLookup & {
    /** The account's name in Slice ID when it connected; null when unnamed. */
    name: string | null
    extension?: SliceWalletProtocolValue
  }

export type SliceWalletExtensionRoute = {
  channel: "chromium-extension"
  id: string
  origin: string
  version: 1
}

export type SliceWalletCeremonyRootSignRequest = {
  /** Block of the caller’s confirmed change to the account on this chain. */
  afterBlock?: number
  account: Address
  chainId: number
  extensionRoute?: SliceWalletExtensionRoute
  /**
   * For an operation that revokes app grants: each grant's proof that the
   * app holds its key. The root window refuses a revocation without one.
   */
  grantRevocationProofs?: readonly SliceWalletGrantRevocationProof[]
  /**
   * For an operation of a Slice app's store calls: the store-management key
   * the app's signer frame holds pending, by its signer id. Slice ID reads
   * the key from the frame itself and may offer to enable it with the same
   * approval, for as long as the person chooses, replying with the key's
   * authorization instead of a signature. Where the person chose another
   * end than the key's, Slice ID moves it in the frame first, which changes
   * the key's permission id but not its signer id: a request retried after
   * the move offers the same key.
   */
  managementOffer?: { signerId: Address }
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

/**
 * A passkey's addition to the account, or its removal, as the ceremony that
 * changed the account's owners answers: the passkey, and the hash of the
 * operation that applied the change on `chainId`, or null where none was
 * sent there yet.
 */
export type SliceWalletCeremonyDeviceMessage = {
  account: Address
  action: "add" | "remove"
  chainId: number
  credentialIdHash: Hex
  nonce: Hex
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
  /** The account card is visible, so the host can clear its opening indicator. */
  onReady?: () => void
  signal?: AbortSignal
  surfaceCache?: SliceWalletAccountSurfaceCache
  /** Load the signer alongside the visible ceremony, before enabling approval. */
  signerReady?: Promise<void>
  allowWalletSelection?: boolean
  /**
   * The app offers external wallets only: Slice ID shows the access and
   * Continue with wallet, never its own accounts. Slice ID may narrow a
   * ceremony this way itself; the app can never widen it.
   */
  externalOnly?: boolean
  appLogo?: string
  ceremonyBroker?: SliceWalletCeremonyBroker
  ceremonyMode?: SliceWalletCeremonyMode
  chainId: number
  document?: Document
  fetch?: typeof fetch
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
  /** Block of the caller’s confirmed change to the account on this chain. */
  afterBlock?: number
  account: Address
  ceremonyMode?: SliceWalletCeremonyMode
  ceremonyBroker?: SliceWalletCeremonyBroker
  chainId: number
  document?: Document
  inlineMount?: SliceWalletCeremonyInlineMount
  prepareRequest?: (input: {
    chainId: number
    expectedHash: Hex
    purpose: SliceWalletRootSignatureRequest["purpose"]
    request: SliceWalletRootSignatureRequest
  }) => Promise<SliceWalletExtensionRoute | null>
  /**
   * The signer frame's pending store-management key to offer with a user
   * operation, read once per request, or null to offer none. When Slice ID
   * enables it with the same approval, nothing is signed: the signer throws
   * `SliceWalletManagementOfferAcceptedError` with the key's authorization,
   * whose session is that key with the end the person chose
   * (`isSliceWalletManagementEndUpdate`). An inline checkout frame never
   * carries an offer.
   */
  readManagementOffer?: (
    request: Extract<
      SliceWalletRootSignatureRequest,
      { purpose: "user_operation" }
    >
  ) => SliceWalletFrameSession | null
  /**
   * Signs, with each grant's own session key, the proof the root window
   * takes for an operation that revokes app grants
   * (`signGrantRevocationProof` of the signer frame). Called only for such an
   * operation, before its window opens.
   */
  signGrantRevocationProofs?: (input: {
    callData: Hex
    permissionIds: readonly Hex[]
  }) => Promise<readonly SliceWalletGrantRevocationProof[]>
  /** Supplies a warm hosted dialog; popups and inline frames never use it. */
  surfaceCache?: SliceWalletRootSurfaceCache
  timeoutMs?: number
  window: Window
}

export type CreateSliceWalletCeremonyKernelAccountParameters = Omit<
  CreateSliceWalletRegisteredKernelAccountParameters,
  "rootSigner"
> & {
  afterBlock?: number
  ceremonyBroker?: SliceWalletCeremonyBroker
  ceremonyMode?: SliceWalletCeremonyMode
  document?: Document
  prepareRootRequest?: CreateSliceWalletCeremonyRootSignerParameters["prepareRequest"]
  readManagementOffer?: CreateSliceWalletCeremonyRootSignerParameters["readManagementOffer"]
  signGrantRevocationProofs?: CreateSliceWalletCeremonyRootSignerParameters["signGrantRevocationProofs"]
  surfaceCache?: SliceWalletRootSurfaceCache
  window: Window
}

export type ManageSliceWalletDeviceParameters = {
  account: Address
  ceremonyMode?: SliceWalletCeremonyMode
  ceremonyBroker?: SliceWalletCeremonyBroker
  chainId: number
  credentialIdHash?: Hex
  document?: Document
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
  recoveryGuardians: SliceWalletRecoveryGuardians
  recoveryPermissionId: Hex
  /** The salt the handover installs the new passkey's root under. */
  rootSalt: Hex
  signMessage: (message: SignableMessage) => Promise<Hex>
  timeoutMs?: number
  window: Window
}
