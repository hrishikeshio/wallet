import type { Address, Chain, Hex, Transport } from "viem"
import type {
  SerializedWalletPolicyDescriptor,
  WalletCall
} from "../protocol/index"
import type { SliceWalletRequestPaymasterService } from "./bundler"
import type {
  CreateSliceWalletCeremonyRootSignerParameters,
  SliceWalletCeremonyMode
} from "./ceremony"
import type {
  SliceWalletParameters,
  SliceWalletPermissionGrant
} from "./provider"

export type SliceWalletProviderChainConfig = {
  bundlerUrl: string
  chain: Chain
  paymasterUrl?: string
  rpcUrl: string
  /** The app's own transport, read through in place of `rpcUrl`. */
  rpcTransport?: Transport
}

export type SliceWalletProviderConfig = {
  onConnectReady?: () => void
  appLogo?: string
  ceremonyMode?: SliceWalletCeremonyMode
  chains: readonly SliceWalletProviderChainConfig[]
  defaultChainId: number
  document?: Document
  fetch?: typeof fetch
  fetchSponsorshipRequest?: (request: Request) => Promise<Response>
  grantPermissions?: SliceWalletParameters["grantPermissions"]
  origin?: string
  prepareRootRequest?: CreateSliceWalletCeremonyRootSignerParameters["prepareRequest"]
  requireAdmittedChain?: boolean
  storage?: Storage
  signerFrameUrl?: string
  window?: Window
}

export type StoredGenericGrant = Pick<
  SliceWalletPermissionGrant,
  | "account"
  | "chainId"
  | "createdAt"
  | "expiresAt"
  | "permissionId"
  | "permissions"
> & {
  enableNonce: string
  enableSignature: Hex
  policy: SerializedWalletPolicyDescriptor
  publicKey: Hex
  signerId: Address
}

/**
 * Where a replacement of this browser's grant stands: the new grant is
 * authorized (it installs itself on first use), the previous one revoked,
 * the signer frame committed to the new key, and the new grant active.
 */
export type StoredGenericGrantRotationPhase =
  | "prepared"
  | "predecessor-disabled"
  | "frame-committed"
  | "active-grant-committed"

export type StoredGenericGrantRotation = {
  phase: StoredGenericGrantRotationPhase
  predecessor: StoredGenericGrant
  replacement: StoredGenericGrant
  version: 1
}

export type StoredWalletCall = {
  chainId: number
  createdAt: number
  id: string
  userOperationHash: Hex
}

export type ParsedSliceWalletSendCalls = {
  calls: readonly WalletCall[]
  chainId: number
  id?: string
  paymasterService?: SliceWalletRequestPaymasterService
}

export type ParsedSliceWalletTransaction = {
  call: WalletCall
  chainId?: number
  from: Address
}
