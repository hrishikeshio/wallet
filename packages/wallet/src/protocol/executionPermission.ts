export const walletExecutionPermissionScopeValues = [
  "store_management",
  "wallet_execution"
] as const

export const walletExecutionPermissionKindValues = [
  "checkout",
  "management"
] as const

export const walletExecutionPermissionStatusValues = [
  "active",
  "pending",
  "revoked",
  "abandoned"
] as const

export const walletExecutionPermissionExecutionScope = "wallet_execution"
export const walletExecutionPermissionStoreManagementScope = "store_management"
export const sliceAllowanceExceededCode = "SLICE_ALLOWANCE_EXCEEDED"
