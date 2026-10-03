import { expect, test } from "bun:test"
import type { Address, Hex } from "viem"
import { createSliceCheckoutPolicyDescriptor } from "../protocol/execution"
import {
  getSliceWalletP256SignerId,
  getWalletPermissionId,
  getWalletPolicyHash,
  type SliceWalletFrameSession,
  type SliceWalletProtocolValue
} from "../protocol/index"
import type { SliceWalletBridgeCheckoutLimitsRequest } from "../types/frame"
import {
  parseSliceWalletBridgeCheckoutLimitsRequest,
  parseSliceWalletBridgeCheckoutLimitsResponse
} from "./bridgeCheckout"

const account = "0x1000000000000000000000000000000000000001" as Address
const coSigner = "0x2000000000000000000000000000000000000002" as Address
const publicKey = `0x04${"11".repeat(64)}` as Hex
const signerId = getSliceWalletP256SignerId(publicKey)
const policy = createSliceCheckoutPolicyDescriptor({
  account,
  chainId: 8453,
  startsAt: 100,
  expiresAt: 200
})
const session = {
  account,
  chainId: 8453,
  checkout: { allowanceUsdMicros: "100000000", coSignerAddress: coSigner },
  expiresAt: 200,
  grantKind: "checkout",
  permissionId: getWalletPermissionId(policy, signerId),
  policy,
  publicKey,
  signerId
} satisfies SliceWalletFrameSession
const request = {
  requestId: `0x${"22".repeat(32)}` as Hex,
  session: { account, chainId: 8453, grantKind: "checkout" },
  limits: { monthlyUsdMicros: "250000000", dailyUsdMicros: "100000000" },
  type: "slice-wallet:bridge-update-checkout-limits",
  version: 1
} as const satisfies SliceWalletBridgeCheckoutLimitsRequest
const updated = {
  ...session,
  checkout: {
    ...session.checkout,
    allowanceUsdMicros: "250000000",
    limits: request.limits
  }
}
const response = {
  requestId: request.requestId,
  session: updated,
  type: "slice-wallet:bridge-checkout-limits",
  version: 1
} as const

test("checkout bridge parses positive reviewed budgets and binds every response to its exact request", () => {
  expect(parseSliceWalletBridgeCheckoutLimitsRequest(request)).toEqual(request)
  const parsed = parseSliceWalletBridgeCheckoutLimitsResponse(
    response,
    request,
    session
  )
  if (parsed.type !== "slice-wallet:bridge-checkout-limits")
    throw new Error(parsed.error)
  const { policy: parsedPolicy, ...parsedMetadata } = parsed.session
  const { policy: expectedPolicy, ...expectedMetadata } = updated
  expect(parsedMetadata).toEqual(expectedMetadata)
  expect(getWalletPolicyHash(parsedPolicy)).toBe(
    getWalletPolicyHash(expectedPolicy)
  )
  const invalidRequests: readonly SliceWalletProtocolValue[] = [
    { ...request, requestId: "0x12" },
    { ...request, version: 2 },
    { ...request, limits: {} },
    { ...request, limits: { dailyUsdMicros: "0" } },
    { ...request, session: { ...request.session, grantKind: "management" } },
    { ...request, extra: true }
  ]
  for (const invalid of invalidRequests)
    expect(() => parseSliceWalletBridgeCheckoutLimitsRequest(invalid)).toThrow()
  for (const invalid of [
    { ...response, requestId: `0x${"33".repeat(32)}` },
    { ...response, version: 2 },
    { ...response, extra: true },
    {
      ...response,
      session: {
        ...updated,
        checkout: { ...updated.checkout, allowanceUsdMicros: "100000000" }
      }
    },
    {
      ...response,
      session: {
        ...updated,
        checkout: {
          ...updated.checkout,
          limits: { monthlyUsdMicros: "500000000" },
          allowanceUsdMicros: "500000000"
        }
      }
    }
  ])
    expect(() =>
      parseSliceWalletBridgeCheckoutLimitsResponse(invalid, request, session)
    ).toThrow()
})
test("checkout bridge refuses changes to account, chain, expiry, co-signer, key and full call authority", () => {
  for (const changed of [
    { ...updated, account: coSigner },
    { ...updated, chainId: 10 },
    { ...updated, expiresAt: 199 },
    { ...updated, checkout: { ...updated.checkout, coSignerAddress: account } },
    { ...updated, publicKey: `0x04${"44".repeat(64)}` as Hex },
    { ...updated, permissionId: "0x12345678" as Hex },
    { ...updated, policy: { ...updated.policy, validAfter: 101 } }
  ])
    expect(() =>
      parseSliceWalletBridgeCheckoutLimitsResponse(
        { ...response, session: changed },
        request,
        session
      )
    ).toThrow()
})
