import {
  type Address,
  bytesToHex,
  encodeAbiParameters,
  getAddress,
  type Hex,
  keccak256
} from "viem"
import { getWalletPolicyHash } from "../policy"
import type {
  SliceWalletCheckoutCurrency,
  SliceWalletCheckoutGrant,
  SliceWalletCheckoutLimits,
  SliceWalletCheckoutLimitsProposal,
  SliceWalletCheckoutTerms,
  SliceWalletFrameSession,
  SliceWalletProtocolValue
} from "../types/frame"
import { parseWalletAllowanceUsdMicros } from "./allowance"

/**
 * How long before its expiry a Faster checkout key is renewed: from then,
 * the next payment uses the passkey and installs the browser's next key,
 * which uninstalls this one in the same operation.
 */
export const sliceWalletCheckoutKeyRenewalSec = 3 * 86_400

/**
 * The fiat currencies Faster checkout limits are set in: those Slice's
 * commerce supports (`fiatCurrencies` in `@slicekit/commerce`, kept equal by
 * a test).
 */
export const sliceWalletCheckoutCurrencies = [
  "USD",
  "EUR",
  "GBP",
  "JPY",
  "CAD",
  "AUD",
  "CNY",
  "INR",
  "CHF",
  "ARS"
] as const

/** The largest limit, in whole units of its currency. */
export const sliceWalletCheckoutLimitMaximum = 1_000_000_000

/**
 * What a round amount of each currency is multiplied by to stand near the
 * same in dollars: 1 for the currencies close to the dollar, else a power
 * of ten.
 */
const checkoutCurrencyScales: Record<SliceWalletCheckoutCurrency, number> = {
  ARS: 1_000,
  AUD: 1,
  CAD: 1,
  CHF: 1,
  CNY: 10,
  EUR: 1,
  GBP: 1,
  INR: 100,
  JPY: 100,
  USD: 1
}

/** A currency Faster checkout limits are set in, or a refusal. */
export const parseSliceWalletCheckoutCurrency = (
  value: SliceWalletProtocolValue | undefined
): SliceWalletCheckoutCurrency => {
  const currency = sliceWalletCheckoutCurrencies.find(
    (supported) => supported === value
  )
  if (currency === undefined)
    throw new Error("Checkout limits name an unsupported currency.")
  return currency
}

/**
 * The amounts a limit control offers in a currency, smallest first: 100,
 * 250, 500 and 1,000 in dollars, euros or pounds, and as many round units
 * of a currency worth less.
 */
export const getSliceWalletCheckoutLimitPresets = (
  currency: SliceWalletCheckoutCurrency
) =>
  [100, 250, 500, 1_000].map(
    (amount) => amount * checkoutCurrencyScales[currency]
  )

/**
 * What Slice ID offers when nothing names a budget: the second preset a
 * month, $250 in dollars.
 */
export const getSliceWalletDefaultCheckoutLimits = (
  currency: SliceWalletCheckoutCurrency
): SliceWalletCheckoutLimits => ({
  currency,
  monthly: 250 * checkoutCurrencyScales[currency]
})

/** A limit: a positive whole number of its currency, at most the maximum. */
const parseLimitAmount = (amount: SliceWalletProtocolValue | undefined) => {
  if (amount === undefined) return undefined
  if (
    typeof amount !== "number" ||
    !Number.isSafeInteger(amount) ||
    amount < 1 ||
    amount > sliceWalletCheckoutLimitMaximum
  )
    throw new Error(
      "A checkout limit is a positive whole number of its currency."
    )
  return amount
}

/** A limits object's keys: a currency, and a daily or monthly limit or both. */
const readLimits = (
  value: SliceWalletProtocolValue,
  currencyRequired: boolean
) => {
  if (typeof value !== "object" || value === null || Array.isArray(value))
    throw new Error("Checkout limits must be an object.")
  const input = value as { readonly [key: string]: SliceWalletProtocolValue }
  if (
    Object.keys(input).some(
      (key) => key !== "currency" && key !== "daily" && key !== "monthly"
    ) ||
    (input.daily === undefined && input.monthly === undefined)
  )
    throw new Error("Select a daily or monthly checkout limit.")
  const daily = parseLimitAmount(input.daily)
  const monthly = parseLimitAmount(input.monthly)
  const currency =
    input.currency === undefined && !currencyRequired
      ? undefined
      : parseSliceWalletCheckoutCurrency(input.currency)
  return {
    ...(currency === undefined ? {} : { currency }),
    ...(daily === undefined ? {} : { daily }),
    ...(monthly === undefined ? {} : { monthly })
  }
}

/**
 * Limits in whole units of a currency, per UTC calendar day and per UTC
 * calendar month. Both apply where both are set.
 */
export const parseSliceWalletCheckoutLimits = (
  value: SliceWalletProtocolValue
): SliceWalletCheckoutLimits => {
  const { currency, ...limits } = readLimits(value, true)
  if (currency === undefined)
    throw new Error("Checkout limits name an unsupported currency.")
  return { currency, ...limits }
}

/** A site's proposal of limits: the same form, its currency optional. */
export const parseSliceWalletCheckoutLimitsProposal = (
  value: SliceWalletProtocolValue
): SliceWalletCheckoutLimitsProposal => readLimits(value, false)

/** A proposal's limits: in its own currency, else in the person's. */
export const resolveSliceWalletCheckoutLimits = (
  proposal: SliceWalletCheckoutLimitsProposal,
  currency: SliceWalletCheckoutCurrency
): SliceWalletCheckoutLimits => ({
  ...proposal,
  currency: proposal.currency ?? currency
})

/** The same limits: currency, daily and monthly alike, or both absent. */
export const isSameSliceWalletCheckoutLimits = (
  left: SliceWalletCheckoutLimits | undefined,
  right: SliceWalletCheckoutLimits | undefined
) =>
  left === undefined || right === undefined
    ? left === right
    : left.currency === right.currency &&
      left.daily === right.daily &&
      left.monthly === right.monthly

/**
 * The same checkout session with reviewed budgets: new terms, the limits at
 * `terms`' version and salt; key, co-signer, policy and expiry stay bound.
 * Throws for terms without a salt: limits a key commits to are always new
 * terms, never the held ones known by their hash.
 */
export const withSliceWalletCheckoutLimits = <
  Session extends SliceWalletFrameSession & {
    checkout: SliceWalletCheckoutGrant
  }
>(
  session: Session,
  limits: SliceWalletCheckoutLimits,
  terms: Pick<SliceWalletCheckoutGrant, "termsSalt" | "termsVersion">
): Session => {
  if (terms.termsVersion === undefined || terms.termsSalt === undefined)
    throw new Error("Checkout limits need the version and salt of their terms.")
  return {
    ...session,
    checkout: {
      coSignerAddress: session.checkout.coSignerAddress,
      limits,
      termsSalt: terms.termsSalt,
      termsVersion: terms.termsVersion
    }
  }
}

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

/** A terms version: a positive safe integer, which only grows. */
export const parseSliceWalletCheckoutTermsVersion = (
  value: SliceWalletProtocolValue | undefined
) => {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 1)
    throw new Error("Checkout terms version must be a positive integer.")
  return value
}

/** A terms salt: 32 bytes, canonical lowercase hex. */
export const parseSliceWalletCheckoutTermsSalt = (
  value: SliceWalletProtocolValue | undefined
): Hex => {
  if (typeof value !== "string" || !/^0x[0-9a-f]{64}$/.test(value))
    throw new Error("Checkout terms salt must be 32 bytes of lowercase hex.")
  return value as Hex
}

/** New terms' salt, made with them: 32 random bytes. */
export const createSliceWalletCheckoutTermsSalt = () =>
  bytesToHex(crypto.getRandomValues(new Uint8Array(32)))

/**
 * An account's terms: a daily or monthly limit or both, in a currency, at a
 * version, with its salt.
 */
export const parseSliceWalletCheckoutTerms = (
  value: SliceWalletProtocolValue
): SliceWalletCheckoutTerms => {
  if (typeof value !== "object" || value === null || Array.isArray(value))
    throw new Error("Checkout terms must be an object.")
  const { salt, version, ...limits } = value as {
    readonly [key: string]: SliceWalletProtocolValue
  }
  return {
    ...parseSliceWalletCheckoutLimits(limits),
    salt: parseSliceWalletCheckoutTermsSalt(salt),
    version: parseSliceWalletCheckoutTermsVersion(version)
  }
}

/** A terms commitment: 32 bytes, canonical lowercase hex. */
export const parseSliceWalletCheckoutTermsHash = (
  value: SliceWalletProtocolValue | undefined
): Hex => {
  if (typeof value !== "string" || !/^0x[0-9a-f]{64}$/.test(value))
    throw new Error("Checkout terms hash must be 32 bytes of lowercase hex.")
  return value as Hex
}

/**
 * A checkout key's terms, from its grant: `limits` at `termsVersion` with
 * `termsSalt`. Null for a key with no limits: a connection's, or a browser's
 * that commits to the held terms by their hash alone.
 */
export const getSliceWalletCheckoutGrantTerms = (
  checkout: SliceWalletCheckoutGrant
): SliceWalletCheckoutTerms | null => {
  if (checkout.limits === undefined) return null
  if (checkout.termsVersion === undefined || checkout.termsSalt === undefined)
    throw new Error("Checkout limits need the version and salt of their terms.")
  return parseSliceWalletCheckoutTerms({
    ...checkout.limits,
    salt: checkout.termsSalt,
    version: checkout.termsVersion
  })
}

/**
 * `keccak256(abi.encode(string currency, uint64 daily, uint64 monthly,
 * uint64 version, bytes32 salt))`: what a checkout key's install commits
 * to, appended to its TimestampPolicy data. Limits are whole units of the
 * currency; zero means that window is disabled. The salt keeps the limits
 * from being found by trying likely values.
 */
export const hashSliceWalletCheckoutTerms = (
  terms: SliceWalletCheckoutTerms
) => {
  const parsed = parseSliceWalletCheckoutTerms(terms)
  return keccak256(
    encodeAbiParameters(
      [
        { type: "string" },
        { type: "uint64" },
        { type: "uint64" },
        { type: "uint64" },
        { type: "bytes32" }
      ],
      [
        parsed.currency,
        BigInt(parsed.daily ?? 0),
        BigInt(parsed.monthly ?? 0),
        BigInt(parsed.version),
        parsed.salt
      ]
    )
  )
}

/**
 * What a browser key's install commits to: the hash of the new terms it
 * authorizes, or of the held terms it was made under (`termsHash`). Null for
 * a connection's key, which commits to no terms.
 */
export const getSliceWalletCheckoutGrantTermsHash = (
  checkout: SliceWalletCheckoutGrant
): Hex | null => {
  if (checkout.termsHash !== undefined) {
    if (
      checkout.limits !== undefined ||
      checkout.termsSalt !== undefined ||
      checkout.termsVersion === undefined
    )
      throw new Error("A terms commitment is a version and a hash alone.")
    return parseSliceWalletCheckoutTermsHash(checkout.termsHash)
  }
  const terms = getSliceWalletCheckoutGrantTerms(checkout)
  return terms === null ? null : hashSliceWalletCheckoutTerms(terms)
}

/**
 * A checkout grant in its canonical form, or a refusal of any other: a
 * connection's allowance alone, in USD micros, for the key's lifetime; a
 * browser's new terms, its limits with their version and salt; or the held
 * terms' commitment, a version and a hash with no amounts. Frame and
 * ceremony messages, stored descriptors and new sessions are read by it
 * alike.
 */
export const normalizeSliceWalletCheckoutGrant = (
  checkout: SliceWalletCheckoutGrant
): SliceWalletCheckoutGrant => {
  const { coSignerAddress } = checkout
  if (checkout.termsHash !== undefined) {
    if (checkout.allowanceUsdMicros !== undefined)
      throw new Error("A terms commitment is a version and a hash alone.")
    // Checks the commitment is a version and a hash alone.
    const termsHash = getSliceWalletCheckoutGrantTermsHash(checkout)
    if (termsHash === null) throw new Error("Checkout terms hash is missing.")
    return {
      coSignerAddress,
      termsHash,
      termsVersion: parseSliceWalletCheckoutTermsVersion(checkout.termsVersion)
    }
  }
  // Limits without their version and salt are refused here.
  const terms = getSliceWalletCheckoutGrantTerms(checkout)
  if (terms !== null) {
    if (checkout.allowanceUsdMicros !== undefined)
      throw new Error("A browser's checkout terms carry no allowance.")
    const { salt, version, ...limits } = terms
    return { coSignerAddress, limits, termsSalt: salt, termsVersion: version }
  }
  if (checkout.termsVersion !== undefined || checkout.termsSalt !== undefined)
    throw new Error("Checkout terms need their limits.")
  if (checkout.allowanceUsdMicros === undefined)
    throw new Error("A checkout grant carries its allowance.")
  return {
    allowanceUsdMicros: parseWalletAllowanceUsdMicros(
      checkout.allowanceUsdMicros
    ),
    coSignerAddress
  }
}

const checkoutTermsTypes = {
  FasterCheckoutTerms: [
    { name: "account", type: "address" },
    { name: "currency", type: "string" },
    { name: "daily", type: "uint64" },
    { name: "monthly", type: "uint64" },
    { name: "version", type: "uint64" },
    { name: "salt", type: "bytes32" }
  ]
} as const

/**
 * The EIP-712 message an account signs to set its terms on a chain without a
 * key's install: the dashboard's limits change, one prompt and no gas. Its
 * own signature, checked through ERC-1271 (ERC-6492 for an account without
 * code). Limits are whole units of the currency; zero means that window is
 * disabled.
 */
export const getSliceWalletCheckoutTermsTypedData = ({
  account,
  chainId,
  terms
}: {
  account: Address
  chainId: number
  terms: SliceWalletCheckoutTerms
}) => {
  const parsed = parseSliceWalletCheckoutTerms(terms)
  return {
    domain: { chainId, name: "Slice ID Faster checkout", version: "1" },
    message: {
      account: getAddress(account),
      currency: parsed.currency,
      daily: BigInt(parsed.daily ?? 0),
      monthly: BigInt(parsed.monthly ?? 0),
      version: BigInt(parsed.version),
      salt: parsed.salt
    },
    primaryType: "FasterCheckoutTerms" as const,
    types: checkoutTermsTypes
  }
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
  parseSliceWalletCheckoutLimits(session.checkout.limits)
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
    session.checkout.allowanceUsdMicros === undefined &&
    session.checkout.termsHash === undefined
  )
}
