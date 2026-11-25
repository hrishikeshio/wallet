import {
  type Address,
  type Hex,
  hexToBigInt,
  isAddress,
  isHex,
  maxUint128,
  maxUint256,
  numberToHex,
  zeroAddress
} from "viem"
import type { SliceWalletNetworkFeeSetting } from "../protocol/index"
import {
  sliceWalletGrantLatestEndSec,
  type WalletPolicyDescriptor
} from "../protocol/index"
import {
  createErc20TransferCallRule,
  createNativeTransferCallRule,
  createPermit2AllowanceCallRules,
  getSliceWalletGrantFeeLimit,
  getWalletPermissionValidAfter,
  normalizeWalletPolicyDescriptor
} from "../protocol/policy"
import { isSliceWalletInfrastructureTarget } from "../protocol/walletInfrastructure"
import type {
  SliceWalletFeeLimit,
  SliceWalletGenericPermission,
  SliceWalletProviderValue,
  SliceWalletSpendingLimit,
  SliceWalletSpendingLimitPeriod
} from "../types"
import type { SliceWalletRequestPaymasterService } from "../types/bundler"
import type {
  ParsedSliceWalletSendCalls,
  ParsedSliceWalletTransaction
} from "../types/providerInternal"
import { invalidProviderRequest, SliceWalletProviderRpcError } from "./errors"
import { canonicalizeSliceWalletPaymasterContext } from "./paymasterContext"

type ProviderRecord = {
  readonly [key: string]: SliceWalletProviderValue | undefined
}

const record = (
  value: SliceWalletProviderValue | undefined,
  label: string
): ProviderRecord => {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw invalidProviderRequest(`${label} must be an object.`)
  }
  return value as ProviderRecord
}

const array = (
  value: SliceWalletProviderValue | undefined,
  label: string
): readonly SliceWalletProviderValue[] => {
  if (!Array.isArray(value)) {
    throw invalidProviderRequest(`${label} must be an array.`)
  }
  return value
}

const assertKeys = (
  value: ProviderRecord,
  required: readonly string[],
  optional: readonly string[] = []
) => {
  const allowed = new Set([...required, ...optional])
  if (Object.keys(value).some((key) => !allowed.has(key))) {
    throw invalidProviderRequest("Wallet request contains an unknown field.")
  }
  if (required.some((key) => !(key in value))) {
    throw invalidProviderRequest("Wallet request is missing a required field.")
  }
}

const string = (value: SliceWalletProviderValue | undefined, label: string) => {
  if (typeof value !== "string") {
    throw invalidProviderRequest(`${label} must be a string.`)
  }
  return value
}

const integer = (
  value: SliceWalletProviderValue | undefined,
  label: string
) => {
  if (typeof value !== "number" || !Number.isSafeInteger(value)) {
    throw invalidProviderRequest(`${label} must be a safe integer.`)
  }
  return value
}

const address = (
  value: SliceWalletProviderValue | undefined,
  label: string
) => {
  const parsed = string(value, label)
  if (!isAddress(parsed)) {
    throw invalidProviderRequest(`${label} must be an address.`)
  }
  return parsed.toLowerCase() as Address
}

const hex = (value: SliceWalletProviderValue | undefined, label: string) => {
  const parsed = string(value, label)
  if (!isHex(parsed, { strict: true })) {
    throw invalidProviderRequest(`${label} must be hex.`)
  }
  return parsed as Hex
}

const quantity = (
  value: SliceWalletProviderValue | undefined,
  label: string
) => {
  let parsed: bigint
  if (typeof value === "string" && /^0x(?:0|[1-9a-f][0-9a-f]*)$/.test(value)) {
    parsed = hexToBigInt(value as Hex)
  } else {
    throw invalidProviderRequest(
      `${label} must be a canonical lowercase hex quantity.`
    )
  }
  if (parsed < 0n || parsed > maxUint256) {
    throw invalidProviderRequest(`${label} is outside uint256.`)
  }
  return parsed
}

const normalizePositiveQuantity = (
  value: SliceWalletProviderValue | undefined,
  label: string
) => {
  const parsed = quantity(value, label)
  if (parsed === 0n) {
    throw invalidProviderRequest(`${label} must be greater than zero.`)
  }
  return numberToHex(parsed)
}

const isOptionalCapability = (value: SliceWalletProviderValue | undefined) => {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false
  }
  return (value as ProviderRecord).optional === true
}

const normalizePaymasterUrl = (value: SliceWalletProviderValue) => {
  const input = string(value, "Paymaster service URL")
  if (input.length > 2_048) {
    throw invalidProviderRequest("Paymaster service URL is too long.")
  }
  let url: URL
  try {
    url = new URL(input)
  } catch {
    throw invalidProviderRequest("Paymaster service URL is invalid.")
  }
  const localHttp =
    url.protocol === "http:" &&
    (url.hostname === "localhost" || url.hostname === "127.0.0.1")
  if (
    (url.protocol !== "https:" && !localHttp) ||
    url.username !== "" ||
    url.password !== "" ||
    url.hash !== ""
  ) {
    throw invalidProviderRequest("Paymaster service URL is not permitted.")
  }
  return url.href
}

const parseSliceWalletCapabilities = ({
  allowRequestPaymaster,
  capabilities,
  paymasterAvailable
}: {
  allowRequestPaymaster: boolean
  capabilities: SliceWalletProviderValue | undefined
  paymasterAvailable: boolean
}): SliceWalletRequestPaymasterService | undefined => {
  if (capabilities === undefined) return undefined
  const input = record(capabilities, "Wallet capabilities")
  let paymasterService: SliceWalletRequestPaymasterService | undefined
  for (const [name, value] of Object.entries(input)) {
    if (name === "atomic") continue
    if (name === "paymasterService" && allowRequestPaymaster) {
      const paymaster = record(value, "Paymaster service capability")
      assertKeys(paymaster, [], ["context", "optional", "url"])
      if (
        paymaster.optional !== undefined &&
        typeof paymaster.optional !== "boolean"
      ) {
        throw invalidProviderRequest(
          "Paymaster service optional flag must be boolean."
        )
      }
      const url =
        paymaster.url === undefined
          ? undefined
          : normalizePaymasterUrl(paymaster.url)
      const supported = url !== undefined || paymasterAvailable
      if (!supported) {
        if (paymaster.optional === true) continue
        throw new SliceWalletProviderRpcError(
          5700,
          "Unsupported required wallet capability: paymasterService."
        )
      }
      const context =
        paymaster.context === undefined
          ? undefined
          : canonicalizeSliceWalletPaymasterContext(paymaster.context)
      paymasterService = {
        ...(context === undefined ? {} : { context }),
        ...(url === undefined ? {} : { url })
      }
      continue
    }
    if (!isOptionalCapability(value)) {
      throw new SliceWalletProviderRpcError(
        5700,
        `Unsupported required wallet capability: ${name}.`
      )
    }
  }
  return paymasterService
}

export const assertSliceWalletCapabilities = ({
  capabilities,
  paymasterAvailable
}: {
  capabilities: SliceWalletProviderValue | undefined
  paymasterAvailable: boolean
}) => {
  parseSliceWalletCapabilities({
    allowRequestPaymaster: true,
    capabilities,
    paymasterAvailable
  })
}

export const parseSliceWalletSendCalls = ({
  account,
  chainId,
  params,
  paymasterAvailable,
  supportedChainIds = [chainId]
}: {
  account: Address
  chainId: number
  params: SliceWalletProviderValue | undefined
  paymasterAvailable: boolean | ((requestedChainId: number) => boolean)
  supportedChainIds?: readonly number[]
}): ParsedSliceWalletSendCalls => {
  const items = array(params, "wallet_sendCalls params")
  if (items.length !== 1) {
    throw invalidProviderRequest("wallet_sendCalls expects one parameter.")
  }
  const input = record(items[0], "wallet_sendCalls request")
  assertKeys(
    input,
    ["atomicRequired", "calls", "chainId", "version"],
    ["capabilities", "from", "id"]
  )
  if (input.version !== "2.0.0") {
    throw invalidProviderRequest(
      "Slice Wallet supports wallet_sendCalls 2.0.0."
    )
  }
  if (typeof input.atomicRequired !== "boolean") {
    throw invalidProviderRequest("atomicRequired must be boolean.")
  }
  if (
    input.from !== undefined &&
    address(input.from, "Call sender").toLowerCase() !== account.toLowerCase()
  ) {
    throw new SliceWalletProviderRpcError(4100, "Call sender is not connected.")
  }
  const requestedChain = quantity(input.chainId, "Call chain id")
  if (requestedChain > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw invalidProviderRequest("Call chain id is too large.")
  }
  const requestedChainId = Number(requestedChain)
  if (!supportedChainIds.includes(requestedChainId)) {
    throw new SliceWalletProviderRpcError(
      5710,
      "Requested chain is unsupported."
    )
  }
  const paymasterService = parseSliceWalletCapabilities({
    allowRequestPaymaster: true,
    capabilities: input.capabilities,
    paymasterAvailable:
      typeof paymasterAvailable === "function"
        ? paymasterAvailable(requestedChainId)
        : paymasterAvailable
  })
  const callInputs = array(input.calls, "Wallet calls")
  if (callInputs.length === 0 || callInputs.length > 64) {
    throw invalidProviderRequest(
      "Wallet calls must contain between 1 and 64 calls."
    )
  }
  const calls = callInputs.map((value) => {
    const call = record(value, "Wallet call")
    assertKeys(call, ["to"], ["capabilities", "data", "value"])
    parseSliceWalletCapabilities({
      allowRequestPaymaster: false,
      capabilities: call.capabilities,
      paymasterAvailable: false
    })
    return {
      data: call.data === undefined ? "0x" : hex(call.data, "Call data"),
      to: address(call.to, "Call target"),
      value: call.value === undefined ? 0n : quantity(call.value, "Call value")
    }
  })
  const id = input.id === undefined ? undefined : string(input.id, "Call id")
  if (
    id !== undefined &&
    (id.length === 0 || new TextEncoder().encode(id).length > 4_096)
  ) {
    throw invalidProviderRequest(
      "Call id must contain between 1 and 4096 characters."
    )
  }
  return {
    calls,
    chainId: requestedChainId,
    ...(id === undefined ? {} : { id }),
    ...(paymasterService === undefined ? {} : { paymasterService })
  }
}

/**
 * Refuses calls an app asks the account to make to itself or to one of the
 * wallet's contracts: either changes the account's own configuration (its
 * root, its permissions and their modules), which no app request does. App
 * permissions hold their call rules to the same targets.
 */
export const assertSliceWalletAppCallTargets = ({
  account,
  calls
}: {
  account: Address
  calls: readonly { to: Address }[]
}) => {
  if (
    calls.some(({ to }) =>
      isSliceWalletInfrastructureTarget({ account, target: to })
    )
  ) {
    throw new SliceWalletProviderRpcError(
      4100,
      "Apps cannot send calls to the account or its wallet contracts."
    )
  }
}

export const parseSliceWalletTransaction = (
  params: SliceWalletProviderValue | undefined
): ParsedSliceWalletTransaction => {
  const items = array(params, "eth_sendTransaction params")
  if (items.length !== 1) {
    throw invalidProviderRequest("eth_sendTransaction expects one parameter.")
  }
  const input = record(items[0], "Transaction request")
  const ignoredQuantityFields = [
    "gas",
    "gasPrice",
    "maxFeePerGas",
    "maxPriorityFeePerGas",
    "nonce",
    "type"
  ] as const
  assertKeys(
    input,
    ["from", "to"],
    ["chainId", "data", ...ignoredQuantityFields, "value"]
  )
  // EOA transaction gas and nonce hints cannot be honored by an ERC-4337
  // account. Validate their wire shape, then derive the UserOperation fields.
  for (const field of ignoredQuantityFields) {
    if (input[field] !== undefined) {
      quantity(input[field], `Transaction ${field}`)
    }
  }
  const transactionChainId =
    input.chainId === undefined
      ? undefined
      : quantity(input.chainId, "Transaction chainId")
  if (
    transactionChainId !== undefined &&
    transactionChainId > BigInt(Number.MAX_SAFE_INTEGER)
  ) {
    throw invalidProviderRequest("Transaction chainId is too large.")
  }
  return {
    call: {
      data:
        input.data === undefined ? "0x" : hex(input.data, "Transaction data"),
      to: address(input.to, "Transaction target"),
      value:
        input.value === undefined
          ? 0n
          : quantity(input.value, "Transaction value")
    },
    ...(transactionChainId === undefined
      ? {}
      : { chainId: Number(transactionChainId) }),
    from: address(input.from, "Transaction sender")
  }
}

const parseRateLimit = (
  value: SliceWalletProviderValue | undefined
): NonNullable<WalletPolicyDescriptor["rateLimit"]> => {
  const data = record(value, "Rate limit")
  assertKeys(data, ["count", "intervalSec"])
  const count = integer(data.count, "Rate-limit count")
  const intervalSec = integer(data.intervalSec, "Rate-limit interval")
  if (count < 1 || count > 100 || intervalSec < 60) {
    throw invalidProviderRequest(
      "Rate limit must use count 1 to 100 and an interval of at least 60 seconds."
    )
  }
  return { count, intervalSec }
}

const parseGenericPermission = (
  value: SliceWalletProviderValue
): SliceWalletGenericPermission => {
  const permission = record(value, "Wallet permission")
  assertKeys(permission, ["data", "type"], ["required"])
  if (permission.type !== "slice-call") {
    throw invalidProviderRequest("Unsupported wallet permission type.")
  }
  if (
    permission.required !== undefined &&
    typeof permission.required !== "boolean"
  ) {
    throw invalidProviderRequest("Permission required flag must be boolean.")
  }
  const data = record(permission.data, "Permission data")
  const template = string(data.template, "Permission template")
  if (template === "native-transfer") {
    assertKeys(data, ["recipient", "template"])
    return {
      data: {
        recipient: address(data.recipient, "Native transfer recipient"),
        template
      },
      type: "slice-call"
    }
  }
  if (template === "erc20-transfer") {
    assertKeys(data, ["recipient", "template", "token"])
    return {
      data: {
        recipient: address(data.recipient, "Token recipient"),
        template,
        token: address(data.token, "Token address")
      },
      type: "slice-call"
    }
  }
  if (template === "permit2-allowance") {
    assertKeys(data, ["spender", "template", "token"])
    return {
      data: {
        spender: address(data.spender, "Token spender"),
        template,
        token: address(data.token, "Token address")
      },
      type: "slice-call"
    }
  }
  throw invalidProviderRequest("Unsupported wallet permission template.")
}

const parseSpendingLimit = (
  value: SliceWalletProviderValue
): SliceWalletSpendingLimit => {
  const limit = record(value, "Spending limit")
  const token =
    limit.token === "native" ? "native" : address(limit.token, "Spending token")
  if (limit.amount === "unlimited") {
    assertKeys(limit, ["amount", "token"])
    return { amount: "unlimited", token }
  }
  assertKeys(limit, ["amount", "period", "token"])
  if (limit.period !== "day" && limit.period !== "week") {
    throw invalidProviderRequest(
      "A spending limit's period must be a day or a week."
    )
  }
  return {
    amount: normalizePositiveQuantity(limit.amount, "Spending limit"),
    period: limit.period,
    token
  }
}

/**
 * An app's request names its paymaster alone; a granted fee, as a stored
 * grant reads back, also the account's allowance and its period.
 */
const parseFeeLimit = (
  value: SliceWalletProviderValue | undefined,
  granted: boolean
): SliceWalletFeeLimit => {
  const fee = record(value, "Fee limit")
  const sponsor =
    fee.sponsor === undefined ? undefined : address(fee.sponsor, "Fee sponsor")
  if (!granted || !("amount" in fee)) {
    assertKeys(fee, ["sponsor"])
    if (sponsor === undefined)
      throw invalidProviderRequest("A fee limit names the app's paymaster.")
    return { sponsor }
  }
  assertKeys(fee, ["amount", "period"], ["sponsor"])
  const amount = normalizePositiveQuantity(fee.amount, "Fee allowance")
  if (hexToBigInt(amount) > maxUint128) {
    throw invalidProviderRequest("A fee allowance must fit uint128.")
  }
  const period = string(fee.period, "Fee period")
  if (period !== "day" && period !== "week") {
    throw invalidProviderRequest("A fee allowance resets each day or week.")
  }
  return { amount, period, ...(sponsor === undefined ? {} : { sponsor }) }
}

const spendingPeriodSeconds = {
  day: 86_400,
  week: 604_800
} as const satisfies Record<SliceWalletSpendingLimitPeriod, number>

/** The token a permission moves, `"native"` for the native currency. */
const permissionToken = ({ data }: SliceWalletGenericPermission) =>
  data.template === "native-transfer" ? "native" : data.token

const toPolicyToken = (token: SliceWalletSpendingLimit["token"]) =>
  token === "native" ? zeroAddress : token

/** The call rules a permission installs; a Permit2 allowance ends with the grant. */
const toSliceWalletGenericPermissionCallRules = (
  permission: SliceWalletGenericPermission,
  validUntil: number
) => {
  const data = permission.data
  if (data.template === "native-transfer") {
    return [createNativeTransferCallRule({ recipient: data.recipient })]
  }
  if (data.template === "erc20-transfer") {
    return [
      createErc20TransferCallRule({
        recipient: data.recipient,
        token: data.token
      })
    ]
  }
  return createPermit2AllowanceCallRules({
    spender: data.spender,
    token: data.token,
    validUntil
  })
}

const isOptionalPermission = (value: SliceWalletProviderValue) =>
  typeof value === "object" &&
  value !== null &&
  !Array.isArray(value) &&
  Reflect.get(value, "required") === false

export const parseSliceWalletGrantPermissions = ({
  account,
  chainId,
  granted = false,
  networkFees = null,
  now,
  params
}: {
  account: Address
  chainId: number
  /** A stored grant read back: its fees stay as they were granted. */
  granted?: boolean
  /**
   * The account's network fee setting, which composes an app's request's
   * fees: null while unset, Slice's allowance for the chain.
   */
  networkFees?: SliceWalletNetworkFeeSetting | null
  now: number
  params: SliceWalletProviderValue | undefined
}) => {
  const items = array(params, "wallet_grantPermissions params")
  if (items.length !== 1) {
    throw invalidProviderRequest(
      "wallet_grantPermissions expects one parameter."
    )
  }
  const input = record(items[0], "Permission request")
  assertKeys(
    input,
    ["expiry", "permissions", "spendingLimits"],
    ["feeLimit", "rateLimit", "signer"]
  )
  if (input.signer !== undefined) {
    throw invalidProviderRequest(
      "Slice Wallet creates its permission signer inside the isolated frame."
    )
  }
  const expiresAt = integer(input.expiry, "Permission expiry")
  if (expiresAt <= now || expiresAt > sliceWalletGrantLatestEndSec) {
    throw invalidProviderRequest(
      "Permission expiry must be in the future, and no later than year 9999."
    )
  }
  const requested = array(input.permissions, "Permissions")
  if (requested.length === 0 || requested.length > 16) {
    throw invalidProviderRequest("Request between 1 and 16 permissions.")
  }
  const permissions: SliceWalletGenericPermission[] = []
  for (const value of requested) {
    try {
      permissions.push(parseGenericPermission(value))
    } catch (error) {
      if (!isOptionalPermission(value)) throw error
    }
  }
  if (permissions.length === 0) {
    throw invalidProviderRequest(
      "Permission request contains no supported permissions."
    )
  }

  // One limit for each token the permissions name. A limit for a token only
  // an optional permission this wallet left out named goes with it.
  const tokens = new Set(permissions.map(permissionToken))
  const requestedLimits = array(input.spendingLimits, "Spending limits").map(
    parseSpendingLimit
  )
  if (
    new Set(requestedLimits.map(({ token }) => token)).size !==
    requestedLimits.length
  ) {
    throw invalidProviderRequest("Name each token's spending limit once.")
  }
  const spendingLimits = requestedLimits.filter(({ token }) =>
    tokens.has(token)
  )
  if (spendingLimits.length !== tokens.size) {
    throw invalidProviderRequest(
      "Every token a permission names needs a spending limit, an amount or unlimited."
    )
  }

  const rateLimit =
    input.rateLimit === undefined ? undefined : parseRateLimit(input.rateLimit)
  if (rateLimit !== undefined && rateLimit.intervalSec > expiresAt - now) {
    throw invalidProviderRequest(
      "The rate limit's interval must fit within the grant's lifetime."
    )
  }
  const requestedFee =
    input.feeLimit === undefined
      ? undefined
      : parseFeeLimit(input.feeLimit, granted)
  const policyFee =
    requestedFee === undefined
      ? getSliceWalletGrantFeeLimit({ chainId, networkFees })
      : "amount" in requestedFee
        ? {
            allowance: hexToBigInt(requestedFee.amount),
            periodSec: spendingPeriodSeconds[requestedFee.period],
            ...(requestedFee.sponsor === undefined
              ? {}
              : { sponsor: requestedFee.sponsor })
          }
        : // A granted fee that names no allowance is the app's paymaster's
          // alone.
          granted
          ? { sponsor: requestedFee.sponsor }
          : getSliceWalletGrantFeeLimit({
              chainId,
              networkFees,
              sponsor: requestedFee.sponsor
            })
  if (policyFee === null) {
    throw invalidProviderRequest(
      "This app doesn't pay network fees, and the account's settings don't let apps spend its ETH on them."
    )
  }

  let policy: WalletPolicyDescriptor
  try {
    policy = normalizeWalletPolicyDescriptor({
      account,
      calls: permissions.flatMap((permission) =>
        toSliceWalletGenericPermissionCallRules(permission, expiresAt)
      ),
      chainId,
      feeLimit: policyFee,
      grantKind: "generic" as const,
      ...(rateLimit === undefined ? {} : { rateLimit }),
      spendingLimits: spendingLimits.flatMap((limit) =>
        limit.amount === "unlimited"
          ? []
          : [
              {
                allowance: hexToBigInt(limit.amount),
                periodSec: spendingPeriodSeconds[limit.period],
                token: toPolicyToken(limit.token)
              }
            ]
      ),
      validAfter: getWalletPermissionValidAfter(now * 1_000),
      validUntil: expiresAt,
      version: 1 as const
    })
  } catch (error) {
    throw invalidProviderRequest(
      error instanceof Error ? error.message : "Permission request is invalid."
    )
  }
  return {
    feeLimit: toSliceWalletFeeLimit(policyFee),
    permissions,
    policy,
    ...(rateLimit === undefined ? {} : { rateLimit }),
    spendingLimits
  }
}

/** A granted fee as the app reads it: amounts in hex, a day or a week. */
const toSliceWalletFeeLimit = (
  fee: NonNullable<WalletPolicyDescriptor["feeLimit"]>
): SliceWalletFeeLimit =>
  "allowance" in fee
    ? {
        amount: numberToHex(fee.allowance),
        period: fee.periodSec === spendingPeriodSeconds.day ? "day" : "week",
        ...(fee.sponsor === undefined ? {} : { sponsor: fee.sponsor })
      }
    : { sponsor: fee.sponsor }

/**
 * A stored grant's limits as the app asked for them: one spending limit for
 * each token its permissions name, unlimited where the hook lists none, and
 * its fee and rate limits.
 */
export const getSliceWalletGrantLimits = (
  permissions: readonly SliceWalletGenericPermission[],
  policy: WalletPolicyDescriptor
) => {
  const tokens = [...new Set(permissions.map(permissionToken))]
  const spendingLimits = tokens.map((token): SliceWalletSpendingLimit => {
    const limit = policy.spendingLimits?.find(
      (candidate) =>
        candidate.token.toLowerCase() === toPolicyToken(token).toLowerCase()
    )
    if (limit === undefined) return { amount: "unlimited", token }
    const period =
      limit.periodSec === spendingPeriodSeconds.day ? "day" : "week"
    return { amount: numberToHex(limit.allowance), period, token }
  })
  if (policy.feeLimit === undefined) {
    throw new Error("An app grant names who pays its network fees.")
  }
  return {
    feeLimit: toSliceWalletFeeLimit(policy.feeLimit),
    ...(policy.rateLimit === undefined ? {} : { rateLimit: policy.rateLimit }),
    spendingLimits
  }
}
