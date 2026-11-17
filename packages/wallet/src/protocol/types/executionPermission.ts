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
  coSignerAddress?: string
  limits?: SliceWalletCheckoutLimits
  checkoutInstall?: { userOperationHash: Hex; grantNonce: Hex }
  /**
   * The account installed the permission with its own operation, a device
   * passkey's: no approval stands for it, so its key is held while the
   * permission is installed and removed once it isn't.
   */
  installedByAccount?: true
  enableNonce: string
  walletPolicy: SerializedWalletPolicyDescriptor
}
