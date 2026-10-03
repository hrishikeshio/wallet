import { hexToBytes, isHex } from "viem"
import { parseSliceWalletFrameRequest } from "../frame/protocol"
import { parseSliceWalletCheckoutLimits } from "../protocol/execution"
import type {
  SliceWalletFrameSession,
  SliceWalletProtocolValue
} from "../protocol/index"
import { getWalletPolicyHash } from "../protocol/policy"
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
  assertKeys(input, ["requestId", "session", "limits", "type", "version"])
  if (
    input.type !== "slice-wallet:bridge-update-checkout-limits" ||
    input.version !== 1
  )
    throw new Error("Checkout bridge limits request is invalid.")
  const requestId = hexValue(input.requestId, "Checkout limits request id", 32)
  const parsed = parseSliceWalletFrameRequest({
    id: requestId,
    method: "updatePendingCheckoutLimits",
    params: { session: input.session, limits: input.limits },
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
      (limits.monthlyUsdMicros ?? limits.dailyUsdMicros) &&
    session.checkout.budgetPeriodSec === undefined
  )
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
