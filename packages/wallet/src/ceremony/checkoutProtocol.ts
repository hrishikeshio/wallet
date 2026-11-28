import { parseSliceWalletFrameSession } from "./protocol"

export {
  assertSliceWalletPreparedCheckout,
  getSliceWalletCheckoutReplacementFees
} from "../checkoutValidation"

import {
  getSliceCheckoutSpendIntent,
  getSliceWalletChainManifest,
  isKernelPermissionValidationNonce,
  isKernelRootValidationNonce,
  parseSliceWalletCheckoutLimitsProposal,
  type SliceWalletProtocolValue
} from "../protocol/index"
import type {
  SliceWalletCheckoutPaymasterRequest,
  SliceWalletCheckoutPaymasterResponse,
  SliceWalletCheckoutPrepared,
  SliceWalletCheckoutRequest
} from "../types"
import {
  addressValue,
  assertKeys,
  hexValue,
  integerValue,
  record,
  stringValue,
  userOperationValue
} from "./validation"

const checkoutCallValue = (value: SliceWalletProtocolValue) => {
  const call = record(value, "Checkout call")
  assertKeys(call, ["to", "data", "value"])
  if (
    typeof call.value !== "bigint" ||
    call.value < 0n ||
    call.value >= 1n << 256n
  )
    throw new Error("Checkout call value is invalid.")
  const data = hexValue(call.data, "Checkout calldata")
  if (data.length % 2 !== 0 || data.length > 131_074)
    throw new Error("Checkout calldata has an invalid length.")
  return {
    to: addressValue(call.to, "Checkout destination"),
    data,
    value: call.value
  }
}

/** The account's upkeep around a passkey's payment: at most 64 calls in all. */
const accountCallsValue = (value: SliceWalletProtocolValue) => {
  const input = record(value, "Account calls")
  assertKeys(input, ["after", "before"])
  if (
    !Array.isArray(input.after) ||
    !Array.isArray(input.before) ||
    input.after.length + input.before.length === 0 ||
    input.after.length + input.before.length > 64
  )
    throw new Error("Account calls are invalid.")
  return {
    after: input.after.map(checkoutCallValue),
    before: input.before.map(checkoutCallValue)
  }
}

export const parseSliceWalletCheckoutRequest = (
  value: SliceWalletProtocolValue
): SliceWalletCheckoutRequest => {
  const input = record(value, "Checkout request")
  assertKeys(
    input,
    ["account", "calls", "chainId", "expiresAt", "nonce", "type", "version"],
    ["surface", "fasterCheckout", "replaces", "sponsorship"]
  )
  if (input.type !== "slice-wallet:checkout-request" || input.version !== 1)
    throw new Error("Checkout request is invalid.")
  if (input.surface !== undefined && input.surface !== "checkout_frame")
    throw new Error("Checkout surface is invalid.")
  if (input.sponsorship !== undefined && input.sponsorship !== "host")
    throw new Error("Checkout sponsorship is invalid.")
  const account = addressValue(input.account, "Checkout account")
  const chainId = integerValue(input.chainId, "Checkout chain")
  getSliceWalletChainManifest(chainId)
  const expiresAt = integerValue(input.expiresAt, "Checkout expiration")
  if (expiresAt <= 0) throw new Error("Checkout expiration is invalid.")
  if (
    !Array.isArray(input.calls) ||
    !input.calls.length ||
    input.calls.length > 64
  )
    throw new Error("Checkout calls are invalid.")
  const calls = input.calls.map(checkoutCallValue)
  // A permission install only ever comes from the reviewed faster-checkout offer, never from the app's calls.
  const intent = getSliceCheckoutSpendIntent(calls, chainId, account)
  if (!intent || intent.permissionInstall !== undefined)
    throw new Error(
      "The Slice checkout frame accepts only canonical checkout requests."
    )
  // The site offers Faster checkout and names no key: Slice ID holds the
  // account's, and makes one when the person turns it on.
  const fasterCheckout =
    input.fasterCheckout === undefined
      ? undefined
      : (() => {
          const offer = record(input.fasterCheckout, "Faster checkout offer")
          assertKeys(offer, [], ["enabled", "limits"])
          if (offer.enabled !== undefined && offer.enabled !== true)
            throw new Error("Faster checkout selection is invalid.")
          return {
            ...(offer.enabled === true ? { enabled: true as const } : {}),
            ...(offer.limits === undefined
              ? {}
              : {
                  limits: parseSliceWalletCheckoutLimitsProposal(offer.limits)
                })
          }
        })()
  const replaces =
    input.replaces === undefined
      ? undefined
      : (() => {
          const replaced = record(input.replaces, "Replaced payment")
          assertKeys(replaced, [
            "maxFeePerGas",
            "maxPriorityFeePerGas",
            "nonce"
          ])
          const { maxFeePerGas, maxPriorityFeePerGas, nonce } = replaced
          if (
            typeof nonce !== "bigint" ||
            nonce < 0n ||
            nonce >= 1n << 256n ||
            !isKernelRootValidationNonce(nonce) ||
            typeof maxFeePerGas !== "bigint" ||
            typeof maxPriorityFeePerGas !== "bigint" ||
            maxFeePerGas <= 0n ||
            maxPriorityFeePerGas < 0n ||
            maxPriorityFeePerGas > maxFeePerGas ||
            maxFeePerGas >= 1n << 128n
          )
            throw new Error("Replaced payment is invalid.")
          // A replacement offers Faster checkout as any passkey payment
          // does: only one of the two lands, with whatever key it installs.
          return { maxFeePerGas, maxPriorityFeePerGas, nonce }
        })()
  return {
    account,
    calls,
    ...(fasterCheckout === undefined ? {} : { fasterCheckout }),
    chainId,
    expiresAt,
    nonce: hexValue(input.nonce, "Checkout nonce", 32),
    ...(replaces === undefined ? {} : { replaces }),
    ...(input.sponsorship === undefined
      ? {}
      : { sponsorship: input.sponsorship }),
    ...(input.surface === undefined ? {} : { surface: input.surface }),
    type: input.type,
    version: 1
  }
}

/**
 * The most a paymaster request or its answer carries between Slice ID and
 * the site, in UTF-8 bytes: the bound Slice ID's own paymaster route takes.
 */
export const sliceWalletCheckoutPaymasterBodyLimit = 65_536

const paymasterBody = (value: SliceWalletProtocolValue, label: string) => {
  const body = stringValue(value, label)
  if (
    new TextEncoder().encode(body).byteLength >
    sliceWalletCheckoutPaymasterBodyLimit
  )
    throw new Error(`${label} is too large.`)
  return body
}

export const parseSliceWalletCheckoutPaymasterRequest = (
  value: SliceWalletProtocolValue
): SliceWalletCheckoutPaymasterRequest => {
  const input = record(value, "Paymaster request")
  assertKeys(input, ["body", "id", "nonce", "type", "version"])
  if (input.type !== "slice-wallet:paymaster-request" || input.version !== 1)
    throw new Error("Paymaster request is invalid.")
  return {
    body: paymasterBody(input.body, "Paymaster request body"),
    id: hexValue(input.id, "Paymaster request id", 16),
    nonce: hexValue(input.nonce, "Checkout nonce", 32),
    type: input.type,
    version: 1
  }
}

export const parseSliceWalletCheckoutPaymasterResponse = (
  value: SliceWalletProtocolValue
): SliceWalletCheckoutPaymasterResponse => {
  const input = record(value, "Paymaster response")
  assertKeys(input, ["body", "id", "nonce", "status", "type", "version"])
  if (input.type !== "slice-wallet:paymaster-response" || input.version !== 1)
    throw new Error("Paymaster response is invalid.")
  const status = integerValue(input.status, "Paymaster response status")
  if (status < 200 || status > 599)
    throw new Error("Paymaster response status is invalid.")
  return {
    body: paymasterBody(input.body, "Paymaster response body"),
    id: hexValue(input.id, "Paymaster request id", 16),
    nonce: hexValue(input.nonce, "Checkout nonce", 32),
    status,
    type: input.type,
    version: 1
  }
}

export const parseSliceWalletCheckoutPrepared = (
  value: SliceWalletProtocolValue
): SliceWalletCheckoutPrepared => {
  const input = record(value, "Prepared checkout")
  assertKeys(
    input,
    ["nonce", "type", "userOperation", "version"],
    ["accountCalls", "checkoutSession", "validUntil"]
  )
  if (input.type !== "slice-wallet:checkout-prepared" || input.version !== 1)
    throw new Error("Prepared checkout is invalid.")
  const validUntil =
    input.validUntil === undefined
      ? undefined
      : integerValue(input.validUntil, "Prepared checkout validity")
  const userOperation = userOperationValue(input.userOperation)
  // Only a keyed payment has a validity: the key's own permission pays the
  // reviewed calls alone, with no install, no upkeep and no passkey.
  if (
    validUntil !== undefined &&
    (validUntil <= 0 ||
      !isKernelPermissionValidationNonce(userOperation.nonce) ||
      input.checkoutSession !== undefined ||
      input.accountCalls !== undefined)
  )
    throw new Error("Prepared checkout validity is invalid.")
  return {
    ...(validUntil === undefined ? {} : { validUntil }),
    ...(input.accountCalls === undefined
      ? {}
      : { accountCalls: accountCallsValue(input.accountCalls) }),
    nonce: hexValue(input.nonce, "Checkout nonce", 32),
    type: input.type,
    ...(input.checkoutSession === undefined
      ? {}
      : {
          checkoutSession: parseSliceWalletFrameSession(input.checkoutSession)
        }),
    userOperation,
    version: 1
  }
}
