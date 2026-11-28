import type { Address, Hex, Transport } from "viem"
import type { UserOperationReceipt } from "viem/account-abstraction"
import type {
  SliceWalletFrameSession,
  SliceWalletPermissionAuthorization,
  SliceWalletProtocolValue,
  WalletCall
} from "../protocol/index"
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
  /**
   * Sends calls as `wallet_sendCalls` does without a paymaster of the app's
   * own, and waits for their receipt. `management`, the store-management
   * key the app's signer frame holds pending, is offered with them should
   * they go to the passkey: when Slice ID enables the key with that same
   * approval, nothing is sent and the key's authorization returns instead,
   * for the app to register and send the calls with. Its session is that key
   * with the end the person chose, which the frame now holds pending. Only
   * the SDK provider has it.
   */
  sendCallsOrAuthorizeManagement?: (input: {
    calls: readonly WalletCall[]
    chainId: number
    management?: SliceWalletFrameSession
    /** Called once the calls are approved and sent, before their receipt. */
    onSubmitted?: (userOperationHash: Hex) => void
  }) => Promise<
    | { authorization: SliceWalletPermissionAuthorization }
    | { receipt: UserOperationReceipt }
  >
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
  transports?: Readonly<Record<number, SliceWalletTransportOverrides>>
}

export type SliceWalletProviderIntegrations = {
  /**
   * The app's own transport for each chain, as wagmi holds it (the Slice ID
   * connector passes wagmi's). The wallet reads that chain through it in
   * place of the default RPC; an `rpcUrl` the app names for the chain in
   * `transports` takes precedence.
   */
  chainTransports?: Readonly<Record<number, Transport>>
  /** Optional HTTP client shared by registry, RPC, bundler and paymaster requests. */
  fetch?: typeof fetch
  /** Sends Slice ID's paymaster requests through the app's same-origin session route, which signs them for the signed-in account. */
  fetchSponsorshipRequest?: (request: Request) => Promise<Response>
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
      recipient: Address
      template: "native-transfer"
    }
  | {
      recipient: Address
      template: "erc20-transfer"
      token: Address
    }
  | {
      spender: Address
      template: "permit2-allowance"
      token: Address
    }

/**
 * What an app's key may do: send to one recipient, or let one spender take a
 * token through Permit2 while the grant lasts. How much is the grant's
 * `spendingLimits`.
 */
export type SliceWalletGenericPermission = {
  data: SliceWalletGenericPermissionData
  required?: boolean
  type: "slice-call"
}

export type SliceWalletSpendingLimitPeriod = "day" | "week"

/**
 * How much of one token a grant may move, counted across every call of every
 * operation: transfers out and allowance increases, the native currency as
 * the account's net outflow. A day resets at 00:00 UTC, a week on Thursday
 * at 00:00 UTC. `"unlimited"` lets it move any amount, which Slice ID flags.
 */
export type SliceWalletSpendingLimit = {
  /** The token, or `"native"` for the chain's native currency. */
  token: Address | "native"
} & (
  | {
      /** Base units, as a hex quantity. */
      amount: Hex
      period: SliceWalletSpendingLimitPeriod
    }
  | { amount: "unlimited" }
)

/**
 * Who pays a grant's network fees: `sponsor` alone, that paymaster on every
 * operation (the account never pays); with `amount`, the account pays what no
 * paymaster does, up to `amount` wei each `period`, and `sponsor` names the
 * app's paymaster, which pays first. The account's Slice ID setting decides
 * which: an app only names its paymaster.
 */
export type SliceWalletFeeLimit =
  | { sponsor: Address }
  | { amount: Hex; period: SliceWalletSpendingLimitPeriod; sponsor?: Address }

/**
 * A grant's limit on its UserOperations, as ZeroDev's `RateLimitPolicy`
 * enforces it. Despite the name it is a budget for the grant's whole life,
 * not a rate per period, and nothing refills it:
 *
 * - The grant runs at most `count` UserOperations in total.
 * - The first can run as soon as the grant is approved, and one more becomes
 *   available every `intervalSec` after that, counted from the grant's
 *   start, not from the operation before. One not used yet stays available,
 *   so after a pause several can run close together.
 * - One whose turn comes after the grant's `expiry` never runs: keep
 *   `(count - 1) * intervalSec` shorter than the grant's lifetime for all
 *   `count` to become available before it ends.
 *
 * `{ count: 5, intervalSec: 600 }` is five operations in all: one at once,
 * the fifth from 40 minutes on. It is never "five every 10 minutes". It
 * counts operations, never amounts.
 */
export type SliceWalletGenericRateLimit = {
  /** UserOperations the grant can ever run, 1 to 100: a total. */
  count: number
  /**
   * Seconds between one operation becoming available and the next, from 60
   * through the grant's lifetime. Not a period after which `count` resets.
   */
  intervalSec: number
}

export type SliceWalletGrantPermissionsRequest = {
  expiry: number
  /** The app's paymaster, where it pays the grant's network fees. */
  feeLimit?: { sponsor: Address }
  permissions: readonly SliceWalletGenericPermission[]
  rateLimit?: SliceWalletGenericRateLimit
  /** One for each token the permissions name, and none for another. */
  spendingLimits: readonly SliceWalletSpendingLimit[]
}

export type SliceWalletPermissionRequestInput = {
  expiry: number
  /** The app's paymaster, where it pays the grant's network fees. */
  feeLimit?: { sponsor: Address }
  /** How many operations the grant runs in total, and when each can. */
  rateLimit?: SliceWalletGenericRateLimit
  rules: readonly SliceWalletGenericPermission[]
  spendingLimits: readonly ({ token: Address | "native" } & (
    | { amount: bigint; period: SliceWalletSpendingLimitPeriod }
    | { amount: "unlimited" }
  ))[]
}

export type SliceWalletPermissionGrant = {
  account: Address
  chainId: number
  createdAt: number
  expiresAt: number
  /** Who pays the grant's network fees, as the account's setting decided. */
  feeLimit: SliceWalletFeeLimit
  permissionId: Hex
  permissions: readonly SliceWalletGenericPermission[]
  rateLimit?: SliceWalletGenericRateLimit
  spendingLimits: readonly SliceWalletSpendingLimit[]
  version: "1"
}

export type SliceWalletPermissionCapabilities = {
  supportedTemplates: readonly [
    "native-transfer",
    "erc20-transfer",
    "permit2-allowance"
  ]
  version: "1"
}
