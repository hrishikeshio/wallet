import { parseSliceWalletFrameSession } from "./protocol"

export {
  assertSliceWalletPreparedCheckout,
  getSliceWalletCheckoutReplacementFees
} from "../checkoutValidation"

import {
  assertSliceCheckoutPolicyDescriptor,
  getSliceCheckoutSpendIntent,
  getSliceWalletChainManifest,
  isKernelRootValidationNonce,
  type SliceWalletProtocolValue
} from "../protocol/index"
import type {
  SliceWalletCheckoutPrepared,
  SliceWalletCheckoutRequest
} from "../types"
import {
  addressValue,
  assertKeys,
  hexValue,
  integerValue,
  record,
  userOperationValue
} from "./validation"

export const parseSliceWalletCheckoutRequest = (
  value: SliceWalletProtocolValue
): SliceWalletCheckoutRequest => {
  const input = record(value, "Checkout request")
  assertKeys(
    input,
    ["account", "calls", "chainId", "expiresAt", "nonce", "type", "version"],
    ["surface", "fasterCheckout", "replaces"]
  )
  if (input.type !== "slice-wallet:checkout-request" || input.version !== 1)
    throw new Error("Checkout request is invalid.")
  if (input.surface !== undefined && input.surface !== "checkout_frame")
    throw new Error("Checkout surface is invalid.")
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
  const calls = input.calls.map((value) => {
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
  })
  // A permission install only ever comes from the reviewed faster-checkout offer, never from the app's calls.
  const intent = getSliceCheckoutSpendIntent(calls, chainId, account)
  if (!intent || intent.permissionInstall !== undefined)
    throw new Error(
      "The Slice checkout frame accepts only canonical checkout requests."
    )
  const fasterCheckout =
    input.fasterCheckout === undefined
      ? undefined
      : (() => {
          const offer = record(input.fasterCheckout, "Faster checkout offer")
          assertKeys(offer, ["session"], ["enabled"])
          if (offer.enabled !== undefined && offer.enabled !== true)
            throw new Error("Faster checkout selection is invalid.")
          const session = parseSliceWalletFrameSession(offer.session)
          if (
            session.grantKind !== "checkout" ||
            session.account.toLowerCase() !== account.toLowerCase() ||
            session.chainId !== chainId ||
            session.checkout?.limits === undefined
          )
            throw new Error(
              "Faster checkout session does not match this payment."
            )
          // Only the canonical checkout authority may ride along with a payment.
          assertSliceCheckoutPolicyDescriptor(session.policy)
          return {
            session,
            ...(offer.enabled === true ? { enabled: true as const } : {})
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
          // Replacing a payment never installs Faster checkout alongside it.
          if (fasterCheckout !== undefined)
            throw new Error(
              "A replacement payment can't offer Faster checkout."
            )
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
    ...(input.surface === undefined ? {} : { surface: input.surface }),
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
    ["checkoutSession"]
  )
  if (input.type !== "slice-wallet:checkout-prepared" || input.version !== 1)
    throw new Error("Prepared checkout is invalid.")
  return {
    nonce: hexValue(input.nonce, "Checkout nonce", 32),
    type: input.type,
    ...(input.checkoutSession === undefined
      ? {}
      : {
          checkoutSession: parseSliceWalletFrameSession(input.checkoutSession)
        }),
    userOperation: userOperationValue(input.userOperation),
    version: 1
  }
}
