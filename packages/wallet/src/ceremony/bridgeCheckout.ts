import { hexToBytes, isHex } from "viem"
import { parseSliceWalletFrameRequest } from "../frame/protocol"
import {
  isSliceWalletCheckoutLimitUpdate,
  parseSliceWalletCheckoutLimits
} from "../protocol/execution"
import type {
  SliceWalletFrameSession,
  SliceWalletProtocolValue
} from "../protocol/index"
import type {
  SliceWalletBridgeCheckoutLimitsRequest,
  SliceWalletBridgeCheckoutLimitsResponse
} from "../types/frame"
import { parseSliceWalletFrameSession } from "./protocol"
import { assertKeys, hexValue, record, stringValue } from "./validation"

export const parseSliceWalletBridgeCheckoutLimitsRequest = (
  value: SliceWalletProtocolValue
): SliceWalletBridgeCheckoutLimitsRequest => {
  const input = record(value, "Checkout bridge limits request")
  assertKeys(
    input,
    ["requestId", "session", "limits", "type", "version"],
    ["termsSalt", "termsVersion"]
  )
  if (
    input.type !== "slice-wallet:bridge-update-checkout-limits" ||
    input.version !== 1
  )
    throw new Error("Checkout bridge limits request is invalid.")
  const requestId = hexValue(input.requestId, "Checkout limits request id", 32)
  const parsed = parseSliceWalletFrameRequest({
    id: requestId,
    method: "updatePendingCheckoutLimits",
    params: {
      session: input.session,
      limits: input.limits,
      ...(input.termsVersion === undefined
        ? {}
        : { termsVersion: input.termsVersion }),
      ...(input.termsSalt === undefined ? {} : { termsSalt: input.termsSalt })
    },
    version: 1
  })
  if (
    parsed.method !== "updatePendingCheckoutLimits" ||
    parsed.params.session.grantKind !== "checkout"
  )
    throw new Error("Checkout bridge requires a checkout session.")
  return {
    ...parsed.params,
    session: { ...parsed.params.session, grantKind: "checkout" },
    requestId,
    type: "slice-wallet:bridge-update-checkout-limits",
    version: 1
  }
}

export const parseSliceWalletBridgeCheckoutLimitsResponse = (
  value: SliceWalletProtocolValue,
  request: SliceWalletBridgeCheckoutLimitsRequest,
  expected: SliceWalletFrameSession
): SliceWalletBridgeCheckoutLimitsResponse => {
  const input = record(value, "Checkout bridge limits response")
  if (input.version !== 1 || input.requestId !== request.requestId)
    throw new Error("Checkout bridge response does not match the request.")
  if (input.type === "slice-wallet:bridge-error") {
    assertKeys(input, ["requestId", "error", "type", "version"])
    return {
      requestId: request.requestId,
      error: stringValue(input.error, "Checkout limits error"),
      type: input.type,
      version: 1
    }
  }
  assertKeys(input, ["requestId", "session", "type", "version"])
  if (input.type !== "slice-wallet:bridge-checkout-limits")
    throw new Error("Checkout bridge limits response is invalid.")
  const session = parseSliceWalletFrameSession(input.session)
  const limits = parseSliceWalletCheckoutLimits(request.limits)
  if (
    !isSliceWalletCheckoutLimitUpdate(session, expected) ||
    session.checkout?.limits?.dailyUsdMicros !== limits.dailyUsdMicros ||
    session.checkout?.limits?.monthlyUsdMicros !== limits.monthlyUsdMicros ||
    session.checkout?.termsVersion !==
      (request.termsVersion ?? expected.checkout?.termsVersion) ||
    session.checkout?.termsSalt !==
      (request.termsSalt ?? expected.checkout?.termsSalt) ||
    session.account.toLowerCase() !== request.session.account.toLowerCase() ||
    session.chainId !== request.session.chainId
  )
    throw new Error("Checkout bridge returned a different session or limits.")
  return { requestId: request.requestId, session, type: input.type, version: 1 }
}

export const isSliceWalletBridgeCheckoutLimitsRequest = (
  value: SliceWalletProtocolValue
) =>
  typeof value === "object" &&
  value !== null &&
  !Array.isArray(value) &&
  Reflect.get(value, "type") === "slice-wallet:bridge-update-checkout-limits"

export const checkoutBridgeRequestId = (value: SliceWalletProtocolValue) => {
  if (typeof value !== "object" || value === null || Array.isArray(value))
    return null
  const requestId = Reflect.get(value, "requestId")
  return typeof requestId === "string" &&
    isHex(requestId, { strict: true }) &&
    hexToBytes(requestId).length === 32
    ? requestId
    : null
}
