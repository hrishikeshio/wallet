import {
  type Address,
  encodeAbiParameters,
  encodePacked,
  type Hex,
  hexToBigInt,
  isAddressEqual,
  keccak256,
  maxUint128,
  maxUint256,
  numberToHex,
  pad,
  slice,
  toFunctionSelector,
  zeroAddress
} from "viem"
import {
  getSliceWalletChainPolicy,
  sliceWalletDevelopmentChainIds,
  sliceWalletSupportedChainIds
} from "./chains"
import {
  sliceWalletKernelAddresses,
  sliceWalletPermit2Address
} from "./constants"
import { assertProductHookCall, configureHookSelector } from "./hookCalls"
import {
  gasPolicyConfigurationParameters,
  kernelCallPolicyPermissionsAbiParameter
} from "./kernel/abi"
import type {
  SliceKernelPermissionData,
  SliceKernelPolicy
} from "./types/kernel"
import type {
  SerializedWalletPolicyDescriptor,
  SliceWalletNetworkFeeSetting,
  WalletCall,
  WalletGrantKind,
  WalletPolicyCallRule,
  WalletPolicyDescriptor,
  WalletPolicyFeeLimit,
  WalletPolicyJsonValue,
  WalletPolicyParameterCondition,
  WalletPolicyParameterRule,
  WalletPolicySpendingLimit
} from "./types/policy"
import { isSliceWalletInfrastructureCall } from "./walletInfrastructure"

export type {
  SerializedWalletPolicyDescriptor,
  WalletCall,
  WalletGrantKind,
  WalletPolicyCallRule,
  WalletPolicyDescriptor,
  WalletPolicyFeeLimit,
  WalletPolicyJsonValue,
  WalletPolicyParameterCondition,
  WalletPolicyParameterRule,
  WalletPolicySpendingLimit
} from "./types/policy"

type WalletPolicyJsonRecord = {
  readonly [key: string]: WalletPolicyJsonValue | undefined
}

type SerializedWalletPolicyParameterRule =
  SerializedWalletPolicyDescriptor["calls"][number]["parameterRules"][number]

const walletPermissionActivationSkewSeconds = 300
/**
 * ScopedCallPolicy stores a call rule as its byte length and then its words,
 * in consecutive slots from one `keccak(account ‖ x)`. ERC-7562 counts 128
 * slots from there as the account's, so a rule may take 127 words: the policy
 * refuses a longer one at install, and the SDK refuses it before asking.
 */
const maximumKernelCallRuleBytes = 127 * 32

export const walletPolicyWildcardTarget = zeroAddress

export const unrestrictedNativeValueLimit = maxUint256

export const getWalletPermissionValidAfter = (nowMs = Date.now()) =>
  Math.max(0, Math.floor(nowMs / 1_000) - walletPermissionActivationSkewSeconds)

/**
 * How long before its approval a rate-limited grant may start: the SDK's own
 * backdating (`getWalletPermissionValidAfter`) and ten minutes for the
 * consent. RateLimitPolicy releases the k-th operation at start + (k - 1) ×
 * interval, so an earlier start would release at approval what the consent
 * shows spread over time.
 */
const walletPermissionStartToleranceSeconds =
  walletPermissionActivationSkewSeconds + 600

export const assertWalletPolicyStartsAtApproval = (
  policy: Pick<WalletPolicyDescriptor, "rateLimit" | "validAfter">,
  nowSeconds = Math.floor(Date.now() / 1_000)
) => {
  if (
    policy.rateLimit !== undefined &&
    policy.validAfter < nowSeconds - walletPermissionStartToleranceSeconds
  )
    throw new Error("This permission request is out of date. Ask for it again.")
}

const isWalletPolicyJsonRecord = (
  value: WalletPolicyJsonValue | undefined
): value is WalletPolicyJsonRecord =>
  typeof value === "object" && value !== null && !Array.isArray(value)

const getWalletPolicyJsonRecord = (
  value: WalletPolicyJsonValue | undefined,
  label: string
): WalletPolicyJsonRecord => {
  if (!isWalletPolicyJsonRecord(value)) {
    throw new Error(`${label} must be an object.`)
  }
  return value
}

const assertWalletPolicyJsonKeys = (
  value: WalletPolicyJsonRecord,
  required: readonly string[],
  optional: readonly string[] = []
) => {
  const keys = new Set([...required, ...optional])
  if (Object.keys(value).some((key) => !keys.has(key))) {
    throw new Error("Wallet policy contains an unknown field.")
  }
  if (required.some((key) => !(key in value))) {
    throw new Error("Wallet policy is missing a required field.")
  }
}

const getWalletPolicyJsonString = (
  value: WalletPolicyJsonValue | undefined,
  label: string
) => {
  if (typeof value !== "string") throw new Error(`${label} must be a string.`)
  return value
}

const getWalletPolicyJsonInteger = (
  value: WalletPolicyJsonValue | undefined,
  label: string
) => {
  if (typeof value !== "number" || !Number.isSafeInteger(value)) {
    throw new Error(`${label} must be a safe integer.`)
  }
  return value
}

const getWalletPolicyJsonArray = (
  value: WalletPolicyJsonValue | undefined,
  label: string
) => {
  if (!Array.isArray(value)) throw new Error(`${label} must be an array.`)
  return value
}

const getWalletPolicyJsonHex = (
  value: WalletPolicyJsonValue | undefined,
  label: string
) => {
  const parsed = getWalletPolicyJsonString(value, label)
  if (!/^0x[0-9a-fA-F]*$/.test(parsed)) {
    throw new Error(`${label} must be hex.`)
  }
  return parsed as Hex
}

const getWalletPolicyJsonAddress = (
  value: WalletPolicyJsonValue | undefined,
  label: string
) => {
  const parsed = getWalletPolicyJsonString(value, label)
  if (!/^0x[0-9a-fA-F]{40}$/.test(parsed)) {
    throw new Error(`${label} must be an address.`)
  }
  return parsed as Address
}

const parseSerializedWalletPolicyParameterRule = (
  value: WalletPolicyJsonValue
): SerializedWalletPolicyParameterRule => {
  const input = getWalletPolicyJsonRecord(value, "Wallet policy parameter rule")
  assertWalletPolicyJsonKeys(input, ["condition", "offset", "params"])
  const condition = input.condition
  if (
    condition !== "equal" &&
    condition !== "greater_than" &&
    condition !== "less_than_or_equal" &&
    condition !== "not_equal"
  ) {
    throw new Error("Wallet policy parameter condition is unsupported.")
  }
  return {
    condition,
    offset: getWalletPolicyJsonInteger(input.offset, "Wallet policy offset"),
    params: getWalletPolicyJsonArray(
      input.params,
      "Wallet policy parameter values"
    ).map((item) =>
      getWalletPolicyJsonHex(item, "Wallet policy parameter value")
    )
  }
}

const parseSerializedWalletPolicyCallRule = (value: WalletPolicyJsonValue) => {
  const input = getWalletPolicyJsonRecord(value, "Wallet policy call rule")
  assertWalletPolicyJsonKeys(input, [
    "parameterRules",
    "selector",
    "target",
    "valueLimit"
  ])
  const valueLimit = getWalletPolicyJsonString(
    input.valueLimit,
    "Wallet policy value limit"
  )
  if (!/^\d+$/.test(valueLimit)) {
    throw new Error("Wallet policy value limit must be an unsigned integer.")
  }
  return {
    parameterRules: getWalletPolicyJsonArray(
      input.parameterRules,
      "Wallet policy parameter rules"
    ).map(parseSerializedWalletPolicyParameterRule),
    selector: getWalletPolicyJsonHex(input.selector, "Wallet policy selector"),
    target: getWalletPolicyJsonAddress(input.target, "Wallet policy target"),
    valueLimit
  }
}

const getWalletPolicyJsonAmount = (
  value: WalletPolicyJsonValue | undefined,
  label: string
) => {
  const parsed = getWalletPolicyJsonString(value, label)
  if (!/^\d+$/.test(parsed)) {
    throw new Error(`${label} must be an unsigned integer.`)
  }
  return parsed
}

const parseSerializedWalletPolicyFeeLimit = (
  value: WalletPolicyJsonValue
): NonNullable<SerializedWalletPolicyDescriptor["feeLimit"]> => {
  const input = getWalletPolicyJsonRecord(value, "Wallet policy fee limit")
  const sponsor =
    input.sponsor === undefined
      ? undefined
      : getWalletPolicyJsonAddress(input.sponsor, "Wallet policy fee sponsor")
  if (!("allowance" in input)) {
    assertWalletPolicyJsonKeys(input, ["sponsor"])
    if (sponsor === undefined)
      throw new Error("Wallet policy fee limit names no payer.")
    return { sponsor }
  }
  assertWalletPolicyJsonKeys(input, ["allowance", "periodSec"], ["sponsor"])
  return {
    allowance: getWalletPolicyJsonAmount(
      input.allowance,
      "Wallet policy fee allowance"
    ),
    periodSec: getWalletPolicyJsonInteger(
      input.periodSec,
      "Wallet policy fee period"
    ),
    ...(sponsor === undefined ? {} : { sponsor })
  }
}

const parseSerializedWalletPolicySpendingLimit = (
  value: WalletPolicyJsonValue
) => {
  const input = getWalletPolicyJsonRecord(value, "Wallet policy spending limit")
  assertWalletPolicyJsonKeys(input, ["allowance", "periodSec", "token"])
  return {
    allowance: getWalletPolicyJsonAmount(
      input.allowance,
      "Wallet policy spending allowance"
    ),
    periodSec: getWalletPolicyJsonInteger(
      input.periodSec,
      "Wallet policy spending period"
    ),
    token: getWalletPolicyJsonAddress(
      input.token,
      "Wallet policy spending token"
    )
  }
}

export const parseSerializedWalletPolicyDescriptor = (
  value: WalletPolicyJsonValue
): WalletPolicyDescriptor => {
  const input = getWalletPolicyJsonRecord(value, "Wallet policy")
  assertWalletPolicyJsonKeys(
    input,
    [
      "account",
      "calls",
      "chainId",
      "grantKind",
      "validAfter",
      "validUntil",
      "version"
    ],
    ["feeLimit", "rateLimit", "spendingLimits"]
  )
  if (input.version !== 1) throw new Error("Unsupported wallet policy version.")
  if (
    input.grantKind !== "checkout" &&
    input.grantKind !== "generic" &&
    input.grantKind !== "management"
  ) {
    throw new Error("Unsupported wallet grant kind.")
  }

  let rateLimit: WalletPolicyDescriptor["rateLimit"]
  if (input.rateLimit !== undefined) {
    const value = getWalletPolicyJsonRecord(
      input.rateLimit,
      "Wallet policy rate limit"
    )
    assertWalletPolicyJsonKeys(value, ["count", "intervalSec"])
    rateLimit = {
      count: getWalletPolicyJsonInteger(
        value.count,
        "Wallet policy rate count"
      ),
      intervalSec: getWalletPolicyJsonInteger(
        value.intervalSec,
        "Wallet policy rate interval"
      )
    }
  }

  return deserializeWalletPolicyDescriptor({
    account: getWalletPolicyJsonAddress(input.account, "Wallet policy account"),
    ...(rateLimit === undefined ? {} : { rateLimit }),
    ...(input.feeLimit === undefined
      ? {}
      : { feeLimit: parseSerializedWalletPolicyFeeLimit(input.feeLimit) }),
    ...(input.spendingLimits === undefined
      ? {}
      : {
          spendingLimits: getWalletPolicyJsonArray(
            input.spendingLimits,
            "Wallet policy spending limits"
          ).map(parseSerializedWalletPolicySpendingLimit)
        }),
    calls: getWalletPolicyJsonArray(input.calls, "Wallet policy calls").map(
      parseSerializedWalletPolicyCallRule
    ),
    chainId: getWalletPolicyJsonInteger(
      input.chainId,
      "Wallet policy chain id"
    ),
    grantKind: input.grantKind,
    validAfter: getWalletPolicyJsonInteger(
      input.validAfter,
      "Wallet policy valid-after"
    ),
    validUntil: getWalletPolicyJsonInteger(
      input.validUntil,
      "Wallet policy valid-until"
    ),
    version: 1
  })
}

export const serializeWalletPolicyDescriptor = (
  descriptor: WalletPolicyDescriptor
): SerializedWalletPolicyDescriptor => {
  const { feeLimit, spendingLimits, ...normalized } =
    normalizeWalletPolicyDescriptor(descriptor)
  return {
    ...normalized,
    calls: normalized.calls.map((call) => ({
      ...call,
      parameterRules: call.parameterRules.map((rule) => ({
        ...rule,
        params: [...rule.params]
      })),
      valueLimit: call.valueLimit.toString()
    })),
    ...(feeLimit === undefined
      ? {}
      : {
          feeLimit:
            "allowance" in feeLimit
              ? { ...feeLimit, allowance: feeLimit.allowance.toString() }
              : { sponsor: feeLimit.sponsor }
        }),
    ...(spendingLimits === undefined
      ? {}
      : {
          spendingLimits: spendingLimits.map((limit) => ({
            ...limit,
            allowance: limit.allowance.toString()
          }))
        })
  }
}

const toUnsignedBigInt = (value: string, label: string) => {
  if (!/^\d+$/.test(value)) {
    throw new Error(`${label} must be an unsigned integer.`)
  }
  return BigInt(value)
}

export const deserializeWalletPolicyDescriptor = ({
  feeLimit,
  spendingLimits,
  ...descriptor
}: SerializedWalletPolicyDescriptor): WalletPolicyDescriptor =>
  normalizeWalletPolicyDescriptor({
    ...descriptor,
    calls: descriptor.calls.map((call) => ({
      ...call,
      valueLimit: toUnsignedBigInt(call.valueLimit, "Wallet policy value limit")
    })),
    ...(feeLimit === undefined
      ? {}
      : {
          feeLimit:
            "allowance" in feeLimit
              ? {
                  ...feeLimit,
                  allowance: toUnsignedBigInt(
                    feeLimit.allowance,
                    "Wallet policy fee allowance"
                  )
                }
              : { sponsor: feeLimit.sponsor }
        }),
    ...(spendingLimits === undefined
      ? {}
      : {
          spendingLimits: spendingLimits.map((limit) => ({
            ...limit,
            allowance: toUnsignedBigInt(
              limit.allowance,
              "Wallet policy spending allowance"
            )
          }))
        })
  })

const grantKindCode = {
  checkout: 0,
  generic: 1,
  management: 2
} as const satisfies Record<WalletGrantKind, number>

const conditionCode = {
  equal: 0,
  greater_than: 1,
  less_than_or_equal: 4,
  not_equal: 5
} as const satisfies Record<WalletPolicyParameterCondition, number>

const kernelCallType = "0x00" as const

const policyEncodingParameters = [
  { name: "version", type: "uint8" },
  { name: "chainId", type: "uint256" },
  { name: "account", type: "address" },
  { name: "grantKind", type: "uint8" },
  { name: "validAfter", type: "uint48" },
  { name: "validUntil", type: "uint48" },
  {
    components: [
      { name: "callType", type: "bytes1" },
      { name: "target", type: "address" },
      { name: "selector", type: "bytes4" },
      { name: "valueLimit", type: "uint256" },
      {
        components: [
          { name: "condition", type: "uint8" },
          { name: "offset", type: "uint64" },
          { name: "params", type: "bytes32[]" }
        ],
        name: "rules",
        type: "tuple[]"
      }
    ],
    name: "calls",
    type: "tuple[]"
  },
  { name: "rateInterval", type: "uint48" },
  { name: "rateCount", type: "uint48" }
] as const

/**
 * What an app grant's description adds after the common fields, so its
 * permission id covers its limits: the hook's (token, allowance, period)
 * list and `GasPolicy`'s sponsor and the account's allowance and period
 * (zero where it has none).
 */
const genericPolicyEncodingParameters = [
  ...policyEncodingParameters,
  {
    components: [
      { name: "token", type: "address" },
      { name: "allowance", type: "uint256" },
      { name: "period", type: "uint48" }
    ],
    name: "spendingLimits",
    type: "tuple[]"
  },
  { name: "feeSponsor", type: "address" },
  { name: "feeAllowance", type: "uint128" },
  { name: "feePeriod", type: "uint48" }
] as const

/** The periods an app's spending limit may reset on: a day and a week. */
export const walletSpendingLimitPeriods = [86_400, 604_800] as const

const spendingLimitAbiParameter = {
  components: [
    { name: "token", type: "address" },
    { name: "allowance", type: "uint256" },
    { name: "period", type: "uint48" }
  ],
  type: "tuple[]"
} as const

const normalizeRule = (
  rule: WalletPolicyParameterRule
): WalletPolicyParameterRule => {
  if (!Number.isSafeInteger(rule.offset) || rule.offset < 0) {
    throw new Error(
      "Policy parameter offsets must be non-negative safe integers."
    )
  }
  if (rule.params.length === 0) {
    throw new Error("Policy parameter rules require at least one value.")
  }
  if (rule.params.length !== 1) {
    throw new Error(
      "Supported policy parameter rules require exactly one value."
    )
  }
  return {
    condition: rule.condition,
    offset: rule.offset,
    params: [...rule.params].map(
      (value) => pad(value, { size: 32 }).toLowerCase() as Hex
    )
  }
}

const compareCallRules = (
  left: WalletPolicyCallRule,
  right: WalletPolicyCallRule
) => {
  const leftKey = `${left.target.toLowerCase()}:${left.selector.toLowerCase()}`
  const rightKey = `${right.target.toLowerCase()}:${right.selector.toLowerCase()}`
  return leftKey < rightKey ? -1 : leftKey > rightKey ? 1 : 0
}

const erc20TransferSelector = toFunctionSelector("transfer(address,uint256)")
const erc20ApproveSelector = toFunctionSelector("approve(address,uint256)")
const permit2ApproveSelector = toFunctionSelector(
  "approve(address,address,uint160,uint48)"
)

const isCanonicalAddressParameter = (value: Hex) =>
  /^0x0{24}[0-9a-f]{40}$/.test(value)

const isEqualAddressRule = (
  rule: WalletPolicyParameterRule | undefined,
  offset: number,
  address?: Address
): rule is WalletPolicyParameterRule =>
  rule !== undefined &&
  rule.offset === offset &&
  rule.condition === "equal" &&
  rule.params.length === 1 &&
  isCanonicalAddressParameter(rule.params[0] as Hex) &&
  (address === undefined ||
    isAddressEqual(`0x${(rule.params[0] as Hex).slice(26)}`, address))

/**
 * An app grant's rules name what they reach, never how much: a recipient for
 * the native currency, a token's recipient, or a token's spender through
 * Permit2, whose allowance ends with the grant. Approving Permit2 itself
 * grants nothing on its own. Amounts are `SpendingLimitHook`'s, per period,
 * across every call of a batch.
 */
const assertGenericCallRule = (
  call: WalletPolicyCallRule,
  validUntil: number
) => {
  if (call.selector === "0x00000000") {
    if (
      call.parameterRules.length !== 0 ||
      call.valueLimit !== unrestrictedNativeValueLimit
    ) {
      throw new Error("Generic native-transfer rule is non-canonical.")
    }
    return
  }
  if (isAddressEqual(call.target, walletPolicyWildcardTarget)) {
    throw new Error("Generic ERC-20 rules cannot use a wildcard target.")
  }
  if (call.valueLimit !== 0n) {
    throw new Error("Generic ERC-20 rules cannot transfer native value.")
  }
  const [rule, spender, expiration, ...rest] = call.parameterRules
  if (isAddressEqual(call.target, sliceWalletPermit2Address)) {
    if (
      call.selector !== permit2ApproveSelector ||
      !isEqualAddressRule(rule, 0) ||
      !isEqualAddressRule(spender, 32) ||
      expiration === undefined ||
      expiration.offset !== 96 ||
      expiration.condition !== "less_than_or_equal" ||
      expiration.params.length !== 1 ||
      hexToBigInt(expiration.params[0] as Hex) !== BigInt(validUntil) ||
      rest.length !== 0
    ) {
      throw new Error(
        "Generic Permit2 rule must name a token and spender, and end with the grant."
      )
    }
    return
  }
  // Approving Permit2 takes the largest amount alone: every Permit2 spender
  // relies on that approval, so a key may never lower it.
  const approvesPermit2 =
    call.selector === erc20ApproveSelector &&
    isEqualAddressRule(rule, 0, sliceWalletPermit2Address) &&
    spender !== undefined &&
    spender.offset === 32 &&
    spender.condition === "equal" &&
    spender.params.length === 1 &&
    hexToBigInt(spender.params[0] as Hex) === maxUint256 &&
    expiration === undefined
  if (
    !(
      approvesPermit2 ||
      (call.selector === erc20TransferSelector &&
        isEqualAddressRule(rule, 0) &&
        spender === undefined)
    )
  ) {
    throw new Error("Generic ERC-20 call rule is non-canonical.")
  }
}

/**
 * The token a generic rule moves: the zero address for native transfers, the
 * token a Permit2 allowance names, or the rule's own token.
 */
const genericRuleToken = (call: WalletPolicyCallRule) =>
  call.selector === "0x00000000"
    ? zeroAddress
    : isAddressEqual(call.target, sliceWalletPermit2Address)
      ? (`0x${(call.parameterRules[0]?.params[0] ?? "0x").slice(26)}` as Address)
      : call.target

const normalizeGenericLimits = (
  descriptor: WalletPolicyDescriptor,
  calls: readonly WalletPolicyCallRule[]
) => {
  const { feeLimit, spendingLimits } = descriptor
  if (feeLimit === undefined || spendingLimits === undefined) {
    throw new Error("An app permission requires its spending and fee limits.")
  }
  const tokens = new Set(
    calls.map((call) => genericRuleToken(call).toLowerCase())
  )
  const limits = spendingLimits
    .map(
      (limit): WalletPolicySpendingLimit => ({
        allowance: limit.allowance,
        periodSec: limit.periodSec,
        token: limit.token.toLowerCase() as Address
      })
    )
    .sort((left, right) =>
      left.token < right.token ? -1 : left.token > right.token ? 1 : 0
    )
  if (
    new Set(limits.map(({ token }) => token)).size !== limits.length ||
    limits.some(
      (limit) =>
        !tokens.has(limit.token) ||
        limit.allowance <= 0n ||
        limit.allowance > maxUint256 ||
        !walletSpendingLimitPeriods.includes(
          limit.periodSec as (typeof walletSpendingLimitPeriods)[number]
        )
    )
  ) {
    throw new Error(
      "Spending limits name each limited token of the permission once, with an amount and a day or a week."
    )
  }
  const sponsor =
    feeLimit.sponsor === undefined
      ? undefined
      : (feeLimit.sponsor.toLowerCase() as Address)
  if (sponsor !== undefined && isAddressEqual(sponsor, zeroAddress)) {
    throw new Error("A fee sponsor must be a paymaster address.")
  }
  let fee: WalletPolicyFeeLimit
  if ("allowance" in feeLimit) {
    if (
      feeLimit.allowance <= 0n ||
      feeLimit.allowance > maxUint128 ||
      !walletSpendingLimitPeriods.includes(
        feeLimit.periodSec as (typeof walletSpendingLimitPeriods)[number]
      )
    ) {
      throw new Error(
        "A fee allowance must be between 1 wei and uint128 maximum, each day or week."
      )
    }
    fee = {
      allowance: feeLimit.allowance,
      periodSec: feeLimit.periodSec,
      ...(sponsor === undefined ? {} : { sponsor })
    }
  } else {
    if (sponsor === undefined) {
      throw new Error("A grant's fees need a sponsor or an allowance.")
    }
    fee = { sponsor }
  }
  return { feeLimit: fee, spendingLimits: limits }
}

/**
 * Who pays an app grant's network fees, from the app's paymaster (`sponsor`)
 * and the account's setting (`networkFees`, null while unset):
 *
 * - the account pays what no paymaster does, up to its allowance each
 *   period, the app's paymaster, where it names one, paying first; unset,
 *   the chain's allowance a week (0.001 ETH on a rollup, 0.005 ETH on
 *   Ethereum);
 * - an allowance of zero: the app's paymaster pays every operation, or,
 *   without one, no one does, so null: the grant can't run.
 */
export const getSliceWalletGrantFeeLimit = ({
  chainId,
  networkFees,
  sponsor
}: {
  chainId: number
  networkFees: SliceWalletNetworkFeeSetting | null
  sponsor?: Address
}): WalletPolicyFeeLimit | null => {
  const allowance =
    networkFees === null
      ? getSliceWalletChainPolicy(chainId).appPermissions.defaultFeeLimitWei
      : BigInt(networkFees.allowance)
  if (allowance === 0n) return sponsor === undefined ? null : { sponsor }
  return {
    allowance,
    periodSec: networkFees?.periodSec ?? 604_800,
    ...(sponsor === undefined ? {} : { sponsor })
  }
}

/** A network fee setting's allowance over a week: a day's counts seven times. */
export const getSliceWalletWeeklyNetworkFeeAllowance = ({
  allowance,
  periodSec
}: SliceWalletNetworkFeeSetting) =>
  (BigInt(allowance) * 604_800n) / BigInt(periodSec)

/**
 * Whether a network fee setting lets each grant or Slice key spend more
 * than Slice's limit, a week's worth compared with the smallest chain's
 * allowance (0.001 ETH): only the account itself, its passkey or Slice ID's
 * own session, may set one; an app may set Slice's limit, less, or none.
 */
export const exceedsSliceWalletNetworkFeeLimit = (
  networkFees: SliceWalletNetworkFeeSetting | null
) => {
  if (networkFees === null) return false
  const limit = [
    ...sliceWalletSupportedChainIds,
    ...sliceWalletDevelopmentChainIds
  ].reduce<bigint | null>((smallest, chainId) => {
    const allowance =
      getSliceWalletChainPolicy(chainId).appPermissions.defaultFeeLimitWei
    return smallest === null || allowance < smallest ? allowance : smallest
  }, null)
  return getSliceWalletWeeklyNetworkFeeAllowance(networkFees) > (limit ?? 0n)
}

export const normalizeWalletPolicyDescriptor = (
  descriptor: WalletPolicyDescriptor
): WalletPolicyDescriptor => {
  if (descriptor.version !== 1)
    throw new Error("Unsupported wallet policy version.")
  if (!Number.isSafeInteger(descriptor.chainId) || descriptor.chainId <= 0) {
    throw new Error("Wallet policy chain id must be a positive safe integer.")
  }
  if (
    !Number.isSafeInteger(descriptor.validAfter) ||
    !Number.isSafeInteger(descriptor.validUntil) ||
    descriptor.validAfter < 0 ||
    descriptor.validUntil <= descriptor.validAfter
  ) {
    throw new Error("Wallet policy validity window is invalid.")
  }
  if (descriptor.calls.length === 0)
    throw new Error("Wallet policy requires at least one call rule.")
  if (descriptor.grantKind === "generic" && descriptor.calls.length > 16) {
    throw new Error("Generic wallet policies support at most 16 call rules.")
  }
  if (
    descriptor.rateLimit !== undefined &&
    (!Number.isSafeInteger(descriptor.rateLimit.count) ||
      descriptor.rateLimit.count < 1 ||
      descriptor.rateLimit.count > 100 ||
      !Number.isSafeInteger(descriptor.rateLimit.intervalSec) ||
      descriptor.rateLimit.intervalSec < 60 ||
      descriptor.rateLimit.intervalSec >
        descriptor.validUntil - descriptor.validAfter)
  ) {
    throw new Error("Wallet policy call-count limit is invalid.")
  }
  if (
    descriptor.grantKind !== "generic" &&
    (descriptor.feeLimit !== undefined ||
      descriptor.spendingLimits !== undefined)
  ) {
    throw new Error("Only app permissions carry spending and fee limits.")
  }

  const calls = descriptor.calls
    .map((call) => ({
      parameterRules: call.parameterRules
        .map(normalizeRule)
        .sort((left, right) => left.offset - right.offset),
      selector: pad(call.selector, { size: 4 }).toLowerCase() as Hex,
      target: call.target.toLowerCase() as Address,
      valueLimit: call.valueLimit
    }))
    .sort(compareCallRules)

  // What ScopedCallPolicy stores for a call rule is the ABI encoding of
  // (valueLimit, rules[]): three words, and six for each parameter rule, which
  // holds one bytes32 value.
  for (const call of calls) {
    if (
      (3 + 6 * call.parameterRules.length) * 32 >
      maximumKernelCallRuleBytes
    ) {
      throw new Error("Wallet call rule exceeds the associated-storage limit.")
    }
  }

  for (const call of calls) {
    if (
      isSliceWalletInfrastructureCall({
        account: descriptor.account,
        selector: call.selector,
        target: call.target,
        wildcard: walletPolicyWildcardTarget
      })
    ) {
      throw new Error(
        "Wallet policy rules cannot reach the account or its wallet contracts."
      )
    }
    if (!isAddressEqual(call.target, walletPolicyWildcardTarget)) continue
    if (call.selector === "0x00000000") {
      throw new Error(
        "Wallet policy wildcard targets cannot authorize native transfers."
      )
    }
    if (call.valueLimit !== 0n) {
      throw new Error(
        "Wallet policy wildcard targets require a zero value limit."
      )
    }
  }

  const callKeys = calls.map(
    (call) => `${call.target.toLowerCase()}:${call.selector.toLowerCase()}`
  )
  if (new Set(callKeys).size !== callKeys.length) {
    throw new Error("Wallet policy contains duplicate call rules.")
  }
  if (calls.some((call) => call.valueLimit < 0n)) {
    throw new Error("Wallet policy value limits must be unsigned.")
  }
  if (descriptor.grantKind !== "generic") {
    return {
      ...descriptor,
      account: descriptor.account.toLowerCase() as Address,
      calls
    }
  }
  for (const call of calls) assertGenericCallRule(call, descriptor.validUntil)
  return {
    ...descriptor,
    account: descriptor.account.toLowerCase() as Address,
    calls,
    ...normalizeGenericLimits(descriptor, calls)
  }
}

const toEncodedSpendingLimits = (
  limits: readonly WalletPolicySpendingLimit[]
) =>
  limits.map((limit) => ({
    allowance: limit.allowance,
    period: limit.periodSec,
    token: limit.token
  }))

export const encodeWalletPolicyDescriptor = (
  descriptor: WalletPolicyDescriptor
): Hex => {
  const normalized = normalizeWalletPolicyDescriptor(descriptor)
  const common = [
    normalized.version,
    BigInt(normalized.chainId),
    normalized.account,
    grantKindCode[normalized.grantKind],
    normalized.validAfter,
    normalized.validUntil,
    normalized.calls.map((call) => ({
      callType: kernelCallType,
      rules: call.parameterRules.map((rule) => ({
        condition: conditionCode[rule.condition],
        offset: BigInt(rule.offset),
        params: [...rule.params]
      })),
      selector: call.selector,
      target: call.target,
      valueLimit: call.valueLimit
    })),
    normalized.rateLimit?.intervalSec ?? 0,
    normalized.rateLimit?.count ?? 0
  ] as const
  const { feeLimit, spendingLimits } = normalized
  // Checkout and store-management keys keep the encoding, and so the ids,
  // they were installed under.
  if (feeLimit === undefined || spendingLimits === undefined) {
    return encodeAbiParameters(policyEncodingParameters, common)
  }
  return encodeAbiParameters(genericPolicyEncodingParameters, [
    ...common,
    toEncodedSpendingLimits(spendingLimits),
    feeLimit.sponsor ?? zeroAddress,
    "allowance" in feeLimit ? feeLimit.allowance : 0n,
    "allowance" in feeLimit ? feeLimit.periodSec : 0
  ])
}

export const getWalletPolicyHash = (descriptor: WalletPolicyDescriptor) =>
  keccak256(encodeWalletPolicyDescriptor(descriptor))

export const getWalletPermissionId = (
  descriptor: WalletPolicyDescriptor,
  signerId: Address
) =>
  slice(
    keccak256(
      encodePacked(
        ["bytes32", "address"],
        [getWalletPolicyHash(descriptor), signerId]
      )
    ),
    0,
    4
  )

/** DenySignaturePolicy takes no configuration. */
const noConfiguration = "0x"

/**
 * Whether these policies keep their permission's key from signing messages
 * for the account. Kernel accepts an ERC-1271 signature from any installed
 * permission whose policies and signer accept it, and ScopedCallPolicy,
 * TimestampPolicy and RateLimitPolicy accept every one. One policy that
 * refuses is enough:
 * DenySignaturePolicy as the SDK installs it, or TimelockPolicy, which
 * reverts.
 */
export const walletPermissionPoliciesRefuseSignatures = (
  policies: readonly Pick<SliceKernelPolicy, "address" | "data">[]
) =>
  policies.some(
    ({ address, data }) =>
      (isAddressEqual(
        address,
        sliceWalletKernelAddresses.denySignaturePolicy
      ) &&
        data.toLowerCase() === noConfiguration) ||
      isAddressEqual(address, sliceWalletKernelAddresses.timelockPolicy)
  )

/**
 * Refuses a grant whose key could sign messages for the account. A checkout
 * or store-management key's signer, CosignedSessionSigner, answers no
 * ERC-1271 request, so its policies need not refuse them; an app's generic
 * grant's must.
 */
export const assertWalletPermissionSignsNoMessages = ({
  grantKind,
  policies
}: {
  grantKind: WalletGrantKind
  policies: readonly Pick<SliceKernelPolicy, "address" | "data">[]
}) => {
  if (
    grantKind === "generic" &&
    !walletPermissionPoliciesRefuseSignatures(policies)
  ) {
    throw new Error("Wallet permissions cannot sign messages for the account.")
  }
}

export const toWalletPermissionPolicies = (
  descriptor: WalletPolicyDescriptor
): readonly SliceKernelPolicy[] => {
  const normalized = normalizeWalletPolicyDescriptor(descriptor)
  const policies: SliceKernelPolicy[] = [
    {
      address: sliceWalletKernelAddresses.scopedCallPolicy,
      data: encodeAbiParameters(
        [kernelCallPolicyPermissionsAbiParameter],
        [
          normalized.calls.map((call) => ({
            callType: kernelCallType,
            rules: call.parameterRules.map((rule) => ({
              condition: conditionCode[rule.condition],
              offset: BigInt(rule.offset),
              params: [...rule.params]
            })),
            selector: call.selector,
            target: call.target,
            valueLimit: call.valueLimit
          }))
        ]
      ),
      kind: "call"
    }
  ]

  policies.push({
    address: sliceWalletKernelAddresses.timestampPolicy,
    data: encodeAbiParameters(
      [
        { name: "validAfter", type: "uint48" },
        { name: "validUntil", type: "uint48" }
      ],
      [normalized.validAfter, normalized.validUntil]
    ),
    kind: "timestamp"
  })

  // RateLimitPolicy's (interval, count, startAt): `count` operations for the
  // grant's whole life, the k-th valid only after startAt + (k - 1) *
  // interval. Each operation lowers the count and moves startAt on by one
  // interval; neither is ever reset.
  if (normalized.rateLimit !== undefined) {
    policies.push({
      address: sliceWalletKernelAddresses.rateLimitPolicy,
      data: encodePacked(
        ["uint48", "uint48", "uint48"],
        [
          normalized.rateLimit.intervalSec,
          normalized.rateLimit.count,
          normalized.validAfter
        ]
      ),
      kind: "rate-limit"
    })
  }

  // GasPolicy's (allowed, enforcePaymaster, allowedPaymaster, period): a
  // sponsor's paymaster on every operation, with no budget to run out, or
  // the account's allowance each period for what no paymaster pays, charged
  // each such operation's most it can cost. A paymaster's operation costs
  // the allowance nothing.
  if (normalized.feeLimit !== undefined) {
    const fee = normalized.feeLimit
    policies.push({
      address: sliceWalletKernelAddresses.gasPolicy,
      data: encodeAbiParameters(
        gasPolicyConfigurationParameters,
        "allowance" in fee
          ? [fee.allowance, false, zeroAddress, fee.periodSec]
          : [maxUint128, true, fee.sponsor, 0]
      ),
      kind: "gas"
    })
  }

  // An app grant's policies above let every ERC-1271 signature through; a
  // co-signed key's signer refuses them itself.
  if (normalized.grantKind === "generic") {
    policies.push({
      address: sliceWalletKernelAddresses.denySignaturePolicy,
      data: noConfiguration,
      kind: "deny-signature"
    })
  }
  assertWalletPermissionSignsNoMessages({
    grantKind: normalized.grantKind,
    policies
  })
  return policies
}

/**
 * The hook Kernel runs around a permission's executions: for a
 * store-management key, SlicerRegistryHook, which checks as the calls run
 * that a store's own calls reach a store SliceCore lists; for an app grant
 * that limits a token, SpendingLimitHook with those limits. Other grants
 * have none: the hook refuses an empty list.
 */
export const toWalletPermissionHook = (
  descriptor: WalletPolicyDescriptor
): SliceKernelPermissionData["hook"] => {
  const normalized = normalizeWalletPolicyDescriptor(descriptor)
  if (normalized.grantKind === "management") {
    return {
      address: sliceWalletKernelAddresses.slicerRegistryHook,
      data: "0x"
    }
  }
  if (
    normalized.spendingLimits === undefined ||
    normalized.spendingLimits.length === 0
  ) {
    return undefined
  }
  return {
    address: sliceWalletKernelAddresses.spendingLimitHook,
    data: encodeAbiParameters(
      [spendingLimitAbiParameter],
      [toEncodedSpendingLimits(normalized.spendingLimits)]
    )
  }
}

/** The policies Kernel records for a permission, in install order. */
export const getWalletPermissionInstallConfiguration = (
  descriptor: WalletPolicyDescriptor
) => ({
  policies: toWalletPermissionPolicies(descriptor).map((policy) => ({
    address: policy.address,
    configuration: policy.data,
    type: policy.kind
  }))
})

const equalAddressRule = (offset: number, address: Address) => ({
  condition: "equal" as const,
  offset,
  params: [pad(address, { size: 32 })]
})

export const createPositiveAmountRule = (offset: number) => ({
  condition: "greater_than" as const,
  offset,
  params: [pad("0x00", { size: 32 })]
})

export const createNativeTransferCallRule = ({
  recipient
}: {
  recipient: Address
}): WalletPolicyCallRule => ({
  parameterRules: [],
  selector: "0x00000000",
  target: recipient,
  valueLimit: unrestrictedNativeValueLimit
})

export const createErc20TransferCallRule = ({
  recipient,
  token
}: {
  recipient: Address
  token: Address
}): WalletPolicyCallRule => ({
  parameterRules: [equalAddressRule(0, recipient)],
  selector: erc20TransferSelector,
  target: token,
  valueLimit: 0n
})

/**
 * The rules that let `spender` take `token` through Permit2 while the grant
 * lasts: the account approves Permit2 on the token for the largest amount
 * only, which grants nothing on its own and never lowers what other Permit2
 * spenders rely on, and sets the spender's Permit2 allowance, whose expiry may
 * not pass `validUntil`. SpendingLimitHook charges each allowance in full to the
 * period it is set in, and refuses one that outlasts that period.
 */
export const createPermit2AllowanceCallRules = ({
  spender,
  token,
  validUntil
}: {
  spender: Address
  token: Address
  validUntil: number
}): WalletPolicyCallRule[] => [
  {
    parameterRules: [
      equalAddressRule(0, sliceWalletPermit2Address),
      {
        condition: "equal",
        offset: 32,
        params: [numberToHex(maxUint256, { size: 32 })]
      }
    ],
    selector: erc20ApproveSelector,
    target: token,
    valueLimit: 0n
  },
  {
    parameterRules: [
      equalAddressRule(0, token),
      equalAddressRule(32, spender),
      {
        condition: "less_than_or_equal",
        offset: 96,
        params: [numberToHex(validUntil, { size: 32 })]
      }
    ],
    selector: permit2ApproveSelector,
    target: sliceWalletPermit2Address,
    valueLimit: 0n
  }
]

export const assertWalletCallMatchesRule = (
  call: WalletCall,
  rule: WalletPolicyCallRule
) => {
  const value = call.value ?? 0n
  if (
    (!isAddressEqual(call.to, rule.target) &&
      !isAddressEqual(rule.target, walletPolicyWildcardTarget)) ||
    value > rule.valueLimit
  ) {
    throw new Error("Wallet call is outside the delegated policy.")
  }

  const data = call.data ?? "0x"
  if (rule.selector === "0x00000000") {
    if (data !== "0x")
      throw new Error("Native transfer policy does not allow calldata.")
    return
  }
  if (data.slice(0, 10).toLowerCase() !== rule.selector.toLowerCase()) {
    throw new Error("Wallet call selector is outside the delegated policy.")
  }

  for (const parameterRule of rule.parameterRules) {
    const start = 4 + parameterRule.offset
    const end = start + 32
    if (data.length < 2 + end * 2) {
      throw new Error("Wallet call parameter is missing.")
    }
    const actual = slice(data, start, end)
    const expected = parameterRule.params[0]
    const matches =
      parameterRule.condition === "equal"
        ? actual.toLowerCase() === expected.toLowerCase()
        : parameterRule.condition === "greater_than"
          ? hexToBigInt(actual) > hexToBigInt(expected)
          : parameterRule.condition === "less_than_or_equal"
            ? hexToBigInt(actual) <= hexToBigInt(expected)
            : actual.toLowerCase() !== expected.toLowerCase()
    if (!matches) {
      throw new Error("Wallet call parameter is outside the delegated policy.")
    }
  }
}

export const assertWalletCallsMatchPolicy = (
  calls: readonly WalletCall[],
  descriptor: WalletPolicyDescriptor
) => {
  const normalized = normalizeWalletPolicyDescriptor(descriptor)
  if (calls.length === 0) throw new Error("Wallet operation contains no calls.")
  for (const call of calls) {
    const selector = (call.data ?? "0x").slice(0, 10).toLowerCase()
    const selectorMatches = (rule: WalletPolicyCallRule) =>
      selector ===
      (rule.selector === "0x00000000" ? "0x" : rule.selector.toLowerCase())
    const exactRule = normalized.calls.find(
      (rule) => isAddressEqual(call.to, rule.target) && selectorMatches(rule)
    )
    const wildcardRule = normalized.calls.find(
      (rule) =>
        isAddressEqual(rule.target, walletPolicyWildcardTarget) &&
        selectorMatches(rule)
    )
    const matchingRule = exactRule ?? wildcardRule
    if (matchingRule === undefined) {
      throw new Error("Wallet call is not present in the delegated policy.")
    }
    assertWalletCallMatchesRule(call, matchingRule)
    if (
      normalized.grantKind === "management" &&
      selector === configureHookSelector
    )
      assertProductHookCall(call)
  }
}
