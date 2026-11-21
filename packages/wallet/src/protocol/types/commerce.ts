import type { Address, Hex } from "viem"
import type { sliceStoreManagementOperations } from "../execution/commerce/policies"
import type { SliceWalletFrameSession } from "./frame"
import type { SerializedWalletPolicyDescriptor } from "./policy"

export type SliceCheckoutApproval = { amount: bigint; currency: Address }
export type SliceCheckoutAllowanceTotal = {
  amount: bigint
  currency: Address
}
export type SliceCheckoutPayment = {
  amount: bigint
  currency: Address
  recipient: Address
  slicerId: bigint
}
export type SliceCheckoutProductLineItem = {
  productId: number
  quantity: number
  variantId: number
}
export type SliceCheckoutPurchase = {
  buyer: Address
  currency: Address
  platform: Address
  pricingData: Hex[]
  products: SliceCheckoutProductLineItem[]
  referrer: Address
  slicerId: bigint
}
export type SliceCheckoutPermissionInstall = Pick<
  SliceWalletFrameSession,
  "permissionId" | "policy" | "publicKey" | "signerId"
> & {
  coSignerAddress: Address
  /** The terms the install commits to: `hashSliceWalletCheckoutTerms`. */
  termsHash: Hex
  /** The only tokens the key may approve; absent, it may approve any token. */
  tokenAddresses?: readonly Address[]
}

export type SliceCheckoutSpendIntent = {
  permissionInstall?: SliceCheckoutPermissionInstall
  approvals: SliceCheckoutApproval[]
  buyer: Address
  functionName: "buy" | "pay"
  nativeValue: bigint
  payments: SliceCheckoutPayment[]
  purchases: SliceCheckoutPurchase[]
}
export type SliceSmartAccountCall = {
  target: Address
  value: bigint
  data: Hex
}
export type SliceCallsBatchClassification =
  | {
      status: "rejected"
      reason: "empty" | "too_many_calls" | "invalid_call"
    }
  | SliceCallsBatchClassified
export type SliceCallsBatchClassified = {
  status: "classified"
  includesAccountAdministration: boolean
  includesSliceIntent: boolean
  unknownTargets: readonly Address[]
}

export type CreateSliceCheckoutPolicyParameters = {
  account: Address
  chainId: number
  expiresAt: number
  startsAt?: number
  /**
   * Omitted: approvals of any token to Slice Products (the co-signer prices each one in dollars).
   * A list, even empty: approvals of exactly these tokens, at most
   * `maximumSliceCheckoutTokenAddresses`; native payments stay allowed.
   */
  tokenAddresses?: readonly Address[]
}
export type CreateSliceStoreManagementPolicyParameters = {
  account: Address
  chainId: number
  expiresAt: number
  /** An explicit snapshot; omission retains the existing full management grant. */
  operations?: readonly (typeof sliceStoreManagementOperations)[number][]
  /** Use a separate permission per store; call rules do not express OR predicates. */
  store?: { address: Address; slicerId: bigint }
  startsAt?: number
}

export type SliceWalletExecutionSessionDescriptor = {
  account: Address
  chainId: number
  checkout?: SliceWalletFrameSession["checkout"]
  coSignerAddress: Address
  enableNonce: string
  expiresAt: number
  grantKind: "checkout" | "management"
  permissionId: Hex
  policy: SerializedWalletPolicyDescriptor
  publicKey: Hex
  signerId: Address
}
