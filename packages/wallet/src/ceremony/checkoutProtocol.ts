export { assertSliceWalletPreparedCheckout } from "../checkoutValidation"

import { parseSliceWalletUnsignedUserOperation } from "../frame/protocol"
import {
  getSliceCheckoutSpendIntent,
  getSliceWalletChainManifest,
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
  record
} from "./validation"

export const parseSliceWalletCheckoutRequest = (
  value: SliceWalletProtocolValue
): SliceWalletCheckoutRequest => {
  const input = record(value, "Checkout request")
  assertKeys(
    input,
    ["account", "calls", "chainId", "expiresAt", "nonce", "type", "version"],
    ["surface"]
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
  if (!getSliceCheckoutSpendIntent(calls, chainId, account))
    throw new Error(
      "The Slice checkout frame accepts only canonical checkout requests."
    )
  return {
    account,
    calls,
    chainId,
    expiresAt,
    nonce: hexValue(input.nonce, "Checkout nonce", 32),
    ...(input.surface === undefined ? {} : { surface: input.surface }),
    type: input.type,
    version: 1
  }
}

export const parseSliceWalletCheckoutPrepared = (
  value: SliceWalletProtocolValue
): SliceWalletCheckoutPrepared => {
  const input = record(value, "Prepared checkout")
  assertKeys(input, ["nonce", "type", "userOperation", "version"])
  if (input.type !== "slice-wallet:checkout-prepared" || input.version !== 1)
    throw new Error("Prepared checkout is invalid.")
  return {
    nonce: hexValue(input.nonce, "Checkout nonce", 32),
    type: input.type,
    userOperation: parseSliceWalletUnsignedUserOperation(input.userOperation),
    version: 1
  }
}
