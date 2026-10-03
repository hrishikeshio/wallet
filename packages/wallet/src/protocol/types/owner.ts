import type { Hex } from "viem"
import type {
  WalletExecutionPermissionPolicy,
  WalletExecutionPermissionStatus
} from "./executionPermission"
import type { SliceWalletCheckoutLimits } from "./frame"

export type SliceWalletOwnerListRequest = {
  action: "list_permissions"
  cursor: { createdAt: string; id: string } | null
  limit: number
  signerScheme: "p256" | null
  statuses: readonly WalletExecutionPermissionStatus[]
}

export type SliceWalletOwnerGetRequest = {
  action: "get_permission"
  delegationId: string
}

export type SliceWalletOwnerSpendingUsageRequest = {
  action: "get_spending_usage"
  delegationId: string
}

export type SliceWalletOwnerFinalizeP256Request = {
  action: "finalize_p256_revocation"
  delegationId: string
  expectedDisableCallHash: Hex
  userOperationHash: Hex
}

export type SliceWalletOwnerRequest =
  | SliceWalletOwnerFinalizeP256Request
  | SliceWalletOwnerGetRequest
  | SliceWalletOwnerListRequest
  | SliceWalletOwnerSpendingUsageRequest

type SliceWalletOwnerPermissionBase = {
  appOrigin: string
  /** Omitted for legacy first-party permissions. */
  connectionScope?: string | null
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
  | {
      budgetPeriodSec: 86_400
      kind: "utc_day"
      resetsAt: string
      startsAt: string
    }
  | { kind: "utc_month"; resetsAt: string; startsAt: string }

export type SliceWalletOwnerSpendingUsageWindow = {
  allowanceUsdMicros: string
  confirmedUsdMicros: string
  pendingUsdMicros: string
  period: SliceWalletOwnerSpendingUsagePeriod
  remainingUsdMicros: string
  windowId: string
}

type SliceWalletOwnerSpendingUsageBinding = {
  chainId: number
  checkedAt: string
  delegationId: string
}

export type SliceWalletOwnerSpendingUsage =
  SliceWalletOwnerSpendingUsageBinding &
    (
      | {
          availability: "available"
          /** Canonical raw micro-USD integer strings; formatting is a UI concern. */
          allowanceUsdMicros: string
          confirmedUsdMicros: string
          expiresAt: string
          pendingUsdMicros: string
          period: SliceWalletOwnerSpendingUsagePeriod
          permissionId: Hex
          policyHash: Hex
          remainingUsdMicros: string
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
            | "unsupported_period"
            | "unsupported_policy"
        }
    )
