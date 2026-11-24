import type { Address, Hex } from "viem"

export type WalletGrantKind = "checkout" | "generic" | "management"

export type WalletPolicyParameterCondition =
  | "equal"
  | "greater_than"
  | "less_than_or_equal"
  | "not_equal"

export type WalletPolicyParameterRule = {
  condition: WalletPolicyParameterCondition
  offset: number
  params: readonly Hex[]
}

export type WalletPolicyCallRule = {
  parameterRules: readonly WalletPolicyParameterRule[]
  selector: Hex
  target: Address
  valueLimit: bigint
}

/**
 * How much of one token a grant may move in a period, as `SpendingLimitHook`
 * counts it: transfers out of the account and allowance increases, the
 * native currency as the account's net outflow. Its windows are
 * `block.timestamp / periodSec`: a day from 00:00 UTC, a week from Thursday
 * 00:00 UTC.
 */
export type WalletPolicySpendingLimit = {
  /** In base units, more than zero. */
  allowance: bigint
  periodSec: number
  /** The token, or the zero address for the native currency. */
  token: Address
}

/**
 * Who pays a grant's network fees, as `GasPolicy` enforces it: a sponsor's
 * paymaster on every operation, or the account, up to `total` wei over the
 * grant's whole life. `GasPolicy` charges each operation's most it can cost.
 */
export type WalletPolicyFeeLimit = { sponsor: Address } | { total: bigint }

export type WalletPolicyDescriptor = {
  account: Address
  /** An app grant's fees; no other grant has one. */
  feeLimit?: WalletPolicyFeeLimit
  /**
   * `RateLimitPolicy`'s budget for the grant's whole life, not a rate per
   * period: `count` operations in total, the first from `validAfter` and
   * one more every `intervalSec` after it. Nothing refills it.
   */
  rateLimit?: {
    count: number
    intervalSec: number
  }
  calls: readonly WalletPolicyCallRule[]
  chainId: number
  grantKind: WalletGrantKind
  /**
   * An app grant's limits, one per token it limits. A token its calls name
   * without one moves without limit. No other grant has them.
   */
  spendingLimits?: readonly WalletPolicySpendingLimit[]
  validAfter: number
  validUntil: number
  version: 1
}

export type WalletCall = {
  data?: Hex
  to: Address
  value?: bigint
}

export type SerializedWalletPolicyDescriptor = Omit<
  WalletPolicyDescriptor,
  "calls" | "feeLimit" | "spendingLimits"
> & {
  feeLimit?: { sponsor: Address } | { total: string }
  spendingLimits?: {
    allowance: string
    periodSec: number
    token: Address
  }[]
  calls: {
    parameterRules: {
      condition: WalletPolicyParameterCondition
      offset: number
      params: Hex[]
    }[]
    selector: Hex
    target: Address
    valueLimit: string
  }[]
}

export type WalletPolicyJsonValue =
  | boolean
  | null
  | number
  | string
  | WalletPolicyJsonValue[]
  | { readonly [key: string]: WalletPolicyJsonValue | undefined }

/** A token an app's permission may name, with what consent shows of it. */
export type SliceWalletPermissionToken = {
  /** The zero address for the native currency. */
  address: Address
  decimals: number
  symbol: string
}
