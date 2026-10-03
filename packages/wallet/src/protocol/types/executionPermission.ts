import type { Hex } from "viem"
import type {
  walletExecutionPermissionKindValues,
  walletExecutionPermissionScopeValues,
  walletExecutionPermissionStatusValues
} from "../executionPermission"
import type { SliceWalletCheckoutLimits } from "./frame"
import type { SerializedWalletPolicyDescriptor } from "./policy"

export type WalletExecutionPermissionKind =
  (typeof walletExecutionPermissionKindValues)[number]

export type WalletExecutionPermissionScope =
  (typeof walletExecutionPermissionScopeValues)[number]

export type WalletExecutionPermissionStatus =
  (typeof walletExecutionPermissionStatusValues)[number]

export type WalletExecutionPermissionPolicy = {
  allowanceUsdMicros?: string
  budgetPeriodSec?: number
  coSignerAddress?: string
  limits?: SliceWalletCheckoutLimits
  checkoutInstall?: { userOperationHash: Hex; grantNonce?: Hex }
  enableNonce: string
  walletPolicy?: SerializedWalletPolicyDescriptor
}
