import { encodeAbiParameters, keccak256 } from "viem"
import { getWalletPolicyHash } from "../policy"
import type {
  SliceWalletCheckoutGrant,
  SliceWalletCheckoutLimits,
  SliceWalletFrameSession,
  SliceWalletProtocolValue
} from "../types/frame"
import { parseWalletAllowanceUsdMicros } from "./allowance"

/** What an app offers when it names no Faster checkout budget: $250 a month. */
export const sliceWalletDefaultCheckoutLimits: SliceWalletCheckoutLimits = {
  monthlyUsdMicros: "250000000"
}

/** The single allowance figure older readers use: the monthly budget, else the daily one. */
export const getSliceWalletCheckoutAllowanceUsdMicros = (
  limits: SliceWalletCheckoutLimits
) => {
  const allowance = limits.monthlyUsdMicros ?? limits.dailyUsdMicros
  if (allowance === undefined)
    throw new Error("Select a daily or monthly checkout limit.")
  return allowance
}

/** The same checkout session with reviewed budgets; key, co-signer, policy and expiry stay bound. */
export const withSliceWalletCheckoutLimits = <
  Session extends SliceWalletFrameSession & {
    checkout: SliceWalletCheckoutGrant
  }
>(
  session: Session,
  limits: SliceWalletCheckoutLimits
): Session => ({
  ...session,
  checkout: {
    coSignerAddress: session.checkout.coSignerAddress,
    allowanceUsdMicros: getSliceWalletCheckoutAllowanceUsdMicros(limits),
    limits
  }
})

/** Inclusive/exclusive boundaries of the UTC calendar window containing this timestamp. */
export const getSliceWalletCheckoutLimitWindow = (
  period: "utc_day" | "utc_month",
  timestampSec: number
) => {
  if (!Number.isSafeInteger(timestampSec) || timestampSec < 0)
    throw new Error(
      "Checkout window timestamp must be a nonnegative safe integer."
    )
  const date = new Date(timestampSec * 1000)
  if (!Number.isFinite(date.getTime()))
    throw new Error("Checkout window timestamp is out of range.")
  const windowStart =
    period === "utc_day"
      ? Math.floor(timestampSec / 86_400) * 86_400
      : Date.UTC(date.getUTCFullYear(), date.getUTCMonth(), 1) / 1000
  const windowEndExclusive =
    period === "utc_day"
      ? windowStart + 86_400
      : Date.UTC(date.getUTCFullYear(), date.getUTCMonth() + 1, 1) / 1000
  if (
    !Number.isSafeInteger(windowStart) ||
    !Number.isSafeInteger(windowEndExclusive)
  )
    throw new Error("Checkout window boundaries are out of range.")
  return { windowStart, windowEndExclusive }
}

/** Dollar budgets use UTC calendar days and UTC calendar months. Both constraints apply. */
export const parseSliceWalletCheckoutLimits = (
  value: SliceWalletProtocolValue
): SliceWalletCheckoutLimits => {
  if (typeof value !== "object" || value === null || Array.isArray(value))
    throw new Error("Checkout limits must be an object.")
  const input = value as { readonly [key: string]: SliceWalletProtocolValue }
  if (
    Object.keys(input).some(
      (key) => key !== "dailyUsdMicros" && key !== "monthlyUsdMicros"
    ) ||
    (input.dailyUsdMicros === undefined && input.monthlyUsdMicros === undefined)
  )
    throw new Error("Select a daily or monthly checkout limit.")
  const parse = (amount: SliceWalletProtocolValue | undefined) => {
    if (amount === undefined) return undefined
    if (typeof amount !== "string")
      throw new Error("Checkout limit must be a decimal string.")
    return parseWalletAllowanceUsdMicros(amount)
  }
  const dailyUsdMicros = parse(input.dailyUsdMicros)
  const monthlyUsdMicros = parse(input.monthlyUsdMicros)
  return {
    ...(dailyUsdMicros === undefined ? {} : { dailyUsdMicros }),
    ...(monthlyUsdMicros === undefined ? {} : { monthlyUsdMicros })
  }
}

/** Full-width commitment in the root-signed install calldata; zero means that window is disabled. */
export const hashSliceWalletCheckoutLimits = (
  limits: SliceWalletCheckoutLimits
) => {
  const parsed = parseSliceWalletCheckoutLimits(limits)
  return keccak256(
    encodeAbiParameters(
      [{ type: "uint128" }, { type: "uint128" }],
      [
        BigInt(parsed.dailyUsdMicros ?? "0"),
        BigInt(parsed.monthlyUsdMicros ?? "0")
      ]
    )
  )
}

/** Only reviewed budgets may change; account, key, policy, expiry and co-signer remain bound. */
export const isSliceWalletCheckoutLimitUpdate = (
  session: SliceWalletFrameSession,
  expected: SliceWalletFrameSession
) => {
  if (
    session.grantKind !== "checkout" ||
    expected.grantKind !== "checkout" ||
    session.checkout?.limits === undefined ||
    expected.checkout === undefined
  )
    return false
  const limits = parseSliceWalletCheckoutLimits(session.checkout.limits)
  return (
    session.account.toLowerCase() === expected.account.toLowerCase() &&
    session.chainId === expected.chainId &&
    session.expiresAt === expected.expiresAt &&
    session.permissionId.toLowerCase() ===
      expected.permissionId.toLowerCase() &&
    session.publicKey.toLowerCase() === expected.publicKey.toLowerCase() &&
    session.signerId.toLowerCase() === expected.signerId.toLowerCase() &&
    getWalletPolicyHash(session.policy) ===
      getWalletPolicyHash(expected.policy) &&
    session.checkout.coSignerAddress.toLowerCase() ===
      expected.checkout.coSignerAddress.toLowerCase() &&
    session.checkout.allowanceUsdMicros ===
      getSliceWalletCheckoutAllowanceUsdMicros(limits) &&
    session.checkout.budgetPeriodSec === undefined
  )
}
