import { encodeAbiParameters, keccak256 } from "viem"
import type {
  SliceWalletCheckoutLimits,
  SliceWalletProtocolValue
} from "../types/frame"
import { parseWalletAllowanceUsdMicros } from "./allowance"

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
