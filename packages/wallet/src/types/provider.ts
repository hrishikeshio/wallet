import type { Address, Hex } from "viem"
import type { SliceWalletProtocolValue } from "../protocol/index"
import type {
  CreateSliceWalletCeremonyRootSignerParameters,
  SliceWalletCeremonyMode
} from "./ceremony"
import type {
  SliceWalletCeremonyExtensionInput,
  SliceWalletExtensionConnectResult
} from "./ceremonyExtension"
import type {
  SliceWalletActivePopup,
  SliceWalletCeremonyContinuationResult,
  SliceWalletPendingCeremony
} from "./pendingCeremony"

export type SliceWalletProviderValue =
  | bigint
  | boolean
  | null
  | number
  | string
  | readonly SliceWalletProviderValue[]
  | { readonly [key: string]: SliceWalletProviderValue | undefined }

export type SliceWalletProviderRequestArguments = {
  method: string
  params?:
    | readonly SliceWalletProviderValue[]
    | { readonly [key: string]: SliceWalletProviderValue | undefined }
}

export type SliceWalletProviderRpcErrorData = {
  code: number
  message: string
}

export type SliceWalletProviderEventMap = {
  /** The account ceremony has rendered; host opening indicators may stop. */
  connectReady: null
  /** A connection changed the account's name (`accountName`). */
  accountNameChanged: string | null
  accountsChanged: readonly Address[]
  chainChanged: Hex
  connect: { chainId: Hex }
  disconnect: SliceWalletProviderRpcErrorData
  message: { data?: SliceWalletProviderValue; type: string }
}

export type SliceWalletEip1193Provider = {
  /**
   * The connected account's name as Slice ID showed it when it last
   * connected (its label there), or null when it has none or nothing is
   * connected. A rename in Slice ID arrives with the next connection through
   * Slice ID (`accountNameChanged`). Absent where the provider cannot know
   * it, as with the Chromium extension's.
   */
  readonly accountName?: string | null
  /** Best-effort hosted-dialog preparation; never requests a credential or connects. */
  prewarmConnect?: (options?: {
    chainId?: number
    extension?: SliceWalletCeremonyExtensionInput
    allowWalletSelection?: boolean
  }) => Promise<void>
  cancelPrewarm?: () => void
  cancelPendingCeremony: () => void
  continueInPopup: () => Promise<SliceWalletCeremonyContinuationResult>
  connectWithExtension: (
    extension: SliceWalletCeremonyExtensionInput
  ) => Promise<SliceWalletExtensionConnectResult>
  destroy: () => void
  readonly pendingCeremony: SliceWalletPendingCeremony | null
  readonly activePopup?: SliceWalletActivePopup | null
  showCeremonyWindow?: () => boolean
  subscribeActivePopup?: (
    listener: (popup: SliceWalletActivePopup | null) => void
  ) => () => void
  on: <Event extends keyof SliceWalletProviderEventMap>(
    event: Event,
    listener: (payload: SliceWalletProviderEventMap[Event]) => void
  ) => void
  removeListener: <Event extends keyof SliceWalletProviderEventMap>(
    event: Event,
    listener: (payload: SliceWalletProviderEventMap[Event]) => void
  ) => void
  request: (
    request: SliceWalletProviderRequestArguments
  ) => Promise<SliceWalletProviderValue | undefined>
  requestExtension: (
    extension: SliceWalletCeremonyExtensionInput
  ) => Promise<SliceWalletProtocolValue>
  subscribePendingCeremony: (
    listener: (pending: SliceWalletPendingCeremony | null) => void
  ) => () => void
  /**
   * Opens the account chooser. With the app's session request, its result
   * comes back with the chosen account, as `connectWithExtension` returns it.
   */
  switchAccount: (
    extension?: SliceWalletCeremonyExtensionInput
  ) => Promise<SliceWalletExtensionConnectResult>
}

export type SliceWalletTransportOverrides = {
  bundlerUrl?: string
  rpcUrl?: string
}

export type SliceWalletParameters = {
  /** App logo URL (absolute or relative to the app origin). Overrides discovered branding. */
  appLogo?: string
  ceremonyMode?: SliceWalletCeremonyMode
  chainIds?: readonly number[]
  defaultChainId?: number
  grantPermissions?: SliceWalletGrantPermissionsRequest & {
    optional?: boolean
  }
  idOrigin?: string
  transports?: Readonly<Record<number, SliceWalletTransportOverrides>>
}

export type SliceWalletProviderIntegrations = {
  /** Optional HTTP client shared by registry, RPC, bundler and paymaster requests. */
  fetch?: typeof fetch
  prepareRootRequest?: CreateSliceWalletCeremonyRootSignerParameters["prepareRequest"]
}

export type SliceWalletProviderEnvironment = {
  document: Document
  origin: string
  prepareRootRequest?: CreateSliceWalletCeremonyRootSignerParameters["prepareRequest"]
  signerFrameUrl: string
  storage: Storage
  window: Window
}

export type SliceWalletGenericPermissionData =
  | {
      maximumValue: Hex
      recipient: Address
      template: "native-transfer"
    }
  | {
      maximumAmount: Hex
      recipient: Address
      template: "erc20-transfer"
      token: Address
    }
  | {
      maximumAmount: Hex
      spender: Address
      template: "erc20-approve"
      token: Address
    }
  | {
      account: Address
      maximumAmount: Hex
      recipient: Address
      template: "erc20-transfer-from"
      token: Address
    }

export type SliceWalletGenericRateLimitPolicy = {
  data: {
    count: number
    intervalSec: number
  }
  type: "rate-limit"
}

export type SliceWalletGenericPermission = {
  data: SliceWalletGenericPermissionData
  policies: readonly SliceWalletGenericRateLimitPolicy[]
  required?: boolean
  type: "slice-call"
}

export type SliceWalletGenericPermissionRule = Omit<
  SliceWalletGenericPermission,
  "policies"
>

export type SliceWalletGenericRateLimit = {
  count: number
  intervalSec: number
}

export type SliceWalletGrantPermissionsRequest = {
  expiry: number
  permissions: readonly SliceWalletGenericPermission[]
}

export type SliceWalletPermissionRequestInput = {
  expiry: number
  rateLimit: SliceWalletGenericRateLimit
  rules: readonly SliceWalletGenericPermissionRule[]
}

export type SliceWalletPermissionGrant = {
  account: Address
  chainId: number
  createdAt: number
  expiresAt: number
  permissionId: Hex
  permissions: readonly SliceWalletGenericPermission[]
  version: "1"
}

export type SliceWalletPermissionCapabilities = {
  supportedTemplates: readonly [
    "native-transfer",
    "erc20-transfer",
    "erc20-approve",
    "erc20-transfer-from"
  ]
  version: "1"
}
