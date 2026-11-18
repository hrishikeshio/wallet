import type { Hex } from "viem"
import type {
  WalletExecutionPermissionPolicy,
  WalletExecutionPermissionStatus
} from "./executionPermission"
import type {
  SliceWalletCheckoutCurrency,
  SliceWalletCheckoutLimits
} from "./frame"

export type SliceWalletOwnerListRequest = {
  action: "list_permissions"
  cursor: { createdAt: string; id: string } | null
  limit: number
  signerScheme: "p256" | null
  statuses: readonly WalletExecutionPermissionStatus[]
}

export type SliceWalletOwnerGetRequest = {
  action: "get_permission"
  walletPermissionId: string
}

export type SliceWalletOwnerSpendingUsageRequest = {
  action: "get_spending_usage"
  walletPermissionId: string
}

/**
 * One root operation revoked every listed permission: in this order, each
 * one's uninstall or the account's shared install-nonce checkpoint.
 */
export type SliceWalletOwnerFinalizeP256RevocationsRequest = {
  action: "finalize_p256_revocations"
  walletPermissionIds: readonly string[]
  expectedDisableCallHash: Hex
  userOperationHash: Hex
}

/** Activates a pending permission once its root-signed install is final. */
export type SliceWalletOwnerFinalizeP256InstallRequest = {
  action: "finalize_p256_install"
  walletPermissionId: string
  userOperationHash: Hex
}

export type SliceWalletOwnerRequest =
  | SliceWalletOwnerFinalizeP256InstallRequest
  | SliceWalletOwnerFinalizeP256RevocationsRequest
  | SliceWalletOwnerGetRequest
  | SliceWalletOwnerListRequest
  | SliceWalletOwnerSpendingUsageRequest

type SliceWalletOwnerPermissionBase = {
  appOrigin: string
  /** The OAuth connection the permission belongs to; null for first-party ones. */
  connectionScope: string | null
  chainId: number
  createdAt: string
  expiresAt: string
  id: string
  permissionId: Hex
  policy: WalletExecutionPermissionPolicy
  status: WalletExecutionPermissionStatus | "expired"
}

export type SliceWalletOwnerPermission = SliceWalletOwnerPermissionBase & {
  grantKind: "checkout" | "management"
  signerScheme: "p256"
}

export type SliceWalletOwnerSpendingUsagePeriod =
  | { kind: "lifetime" }
  | { kind: "utc_day"; resetsAt: string; startsAt: string }
  | { kind: "utc_month"; resetsAt: string; startsAt: string }

/** One budget window's totals, in micros of the usage's `currency`. */
export type SliceWalletOwnerSpendingUsageWindow = {
  allowanceMicros: string
  confirmedMicros: string
  pendingMicros: string
  period: SliceWalletOwnerSpendingUsagePeriod
  remainingMicros: string
  windowId: string
}

type SliceWalletOwnerSpendingUsageBinding = {
  chainId: number
  checkedAt: string
  walletPermissionId: string
}

export type SliceWalletOwnerSpendingUsage =
  SliceWalletOwnerSpendingUsageBinding &
    (
      | {
          availability: "available"
          /**
           * Canonical raw integer strings in micros of `currency`: the
           * terms' for a browser's key, USD for a connection's. Formatting
           * is a UI concern.
           */
          allowanceMicros: string
          confirmedMicros: string
          currency: SliceWalletCheckoutCurrency
          expiresAt: string
          pendingMicros: string
          period: SliceWalletOwnerSpendingUsagePeriod
          permissionId: Hex
          policyHash: Hex
          remainingMicros: string
          windowId: string
          limits?: SliceWalletCheckoutLimits
          windows?: readonly SliceWalletOwnerSpendingUsageWindow[]
        }
      | {
          availability: "unavailable"
          reason:
            | "accounting_unavailable"
            | "permission_inactive"
            | "policy_mismatch"
            | "unsupported_policy"
        }
    )
