import type { Address, Hex } from "viem"

export type SliceWalletApiAccessActivityKind =
  | "connection"
  | "hosted_signing"
  | "wallet_permission"

export type SliceWalletApiAccessActivityStatus =
  | "active"
  | "connected"
  | "disconnected"
  | "registered"
  | "revocation_requested"
  | "revoked"
  | "stopped"

export type SliceWalletApiAccessActivityCoveredEvent =
  | "connection_granted"
  | "connection_disconnected"
  | "connection_revocation_verified"
  | "hosted_signing_stopped"
  | "wallet_permission_registered"
  | "wallet_permission_activation_verified"
  | "wallet_permission_revocation_requested"
  | "wallet_permission_revocation_verified"

export type SliceWalletApiAccessActivityExcludedEvent = "passkey" | "recovery"

type SliceWalletApiAccessActivityBase = {
  account: Address
  /** Null means that the lifecycle fact has no chain-bound authority. */
  chainId: number | null
  id: string
  observedAt: string
  /** Null when Slice only knows when an onchain fact was observed. */
  occurredAt: string | null
  recordedAt: string
  source: "slice_api_access"
}

type SliceWalletApiConnectionIdentity = {
  clientId: string
  connectionId: string
  kind: "connection"
}

export type SliceWalletApiConnectionActivity =
  SliceWalletApiAccessActivityBase &
    SliceWalletApiConnectionIdentity &
    (
      | {
          chainId: null
          evidence: "api_mutation"
          occurredAt: string
          status: "connected" | "disconnected"
        }
      | {
          chainId: number
          evidence: "onchain_observation"
          occurredAt: null
          status: "revoked"
        }
    )

export type SliceWalletApiHostedSigningActivity =
  SliceWalletApiAccessActivityBase & {
    chainId: null
    clientId: string
    connectionId: string
    evidence: "api_mutation"
    kind: "hosted_signing"
    occurredAt: string
    status: "stopped"
  }

export type SliceWalletApiReplacedPermission = {
  permissionId: Hex
  permissionRecordId: string
}

type SliceWalletApiWalletPermissionIdentity = {
  appOrigin: string
  connectionId: string | null
  grantKind: "checkout" | "management"
  kind: "wallet_permission"
  permissionId: Hex
  permissionRecordId: string
  replaces: readonly SliceWalletApiReplacedPermission[]
  signerAddress: Address
  userOperationHash: Hex | null
}

export type SliceWalletApiWalletPermissionActivity =
  SliceWalletApiAccessActivityBase &
    SliceWalletApiWalletPermissionIdentity &
    (
      | {
          chainId: number
          evidence: "api_mutation"
          occurredAt: string
          status: "registered" | "revocation_requested"
          userOperationHash: null
        }
      | {
          chainId: number
          evidence: "onchain_observation"
          occurredAt: null
          status: "active" | "revoked"
        }
    )

export type SliceWalletApiAccessActivity =
  | SliceWalletApiConnectionActivity
  | SliceWalletApiHostedSigningActivity
  | SliceWalletApiWalletPermissionActivity

export type SliceWalletApiAccessActivityListInput = {
  /** Chain-bound events are filtered to this chain; unbound connection events remain included. */
  chainId: number
  cursor?: string
  kinds?: readonly SliceWalletApiAccessActivityKind[]
  limit?: number
  statuses?: readonly SliceWalletApiAccessActivityStatus[]
}

export type SliceWalletApiAccessActivityCoverage = {
  chainId: number
  coveredEvents: readonly SliceWalletApiAccessActivityCoveredEvent[]
  excludedEvents: readonly SliceWalletApiAccessActivityExcludedEvent[]
  earlierEvents: "not_recorded"
  retainedFrom: string | null
  source: "slice_api_access"
  /** API-only connection events have chainId null and are included for every selected chain. */
  unboundEvents: "included"
}

export type SliceWalletApiAccessActivityPage = {
  coverage: SliceWalletApiAccessActivityCoverage
  cursor: string | null
  items: SliceWalletApiAccessActivity[]
  observedAt: string
}

export type SliceWalletApiAccessActivityClient = {
  list: (
    input: SliceWalletApiAccessActivityListInput
  ) => Promise<SliceWalletApiAccessActivityPage>
}

export type CreateSliceWalletApiAccessActivityClientArgs = {
  /** Supplies the established direct or first-party signed owner transport. */
  fetch: typeof fetch
  url: string
}
