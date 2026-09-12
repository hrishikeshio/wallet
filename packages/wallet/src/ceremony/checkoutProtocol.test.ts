import { expect, test } from "bun:test"
import { zeroAddress } from "viem"
import { checkoutCeremonyFixture } from "../execution/test/checkoutCeremonyFixture"
import { SliceWalletOperationValidationError } from "../protocol/operationValidationError"
import {
  assertSliceWalletPreparedCheckout,
  parseSliceWalletCheckoutPrepared,
  parseSliceWalletCheckoutRequest
} from "./checkoutProtocol"

test("accepts canonical checkout calls and exactly matching preparation", () => {
  const { request, userOperation } = checkoutCeremonyFixture()
  expect(parseSliceWalletCheckoutRequest(request)).toEqual(request)
  expect(assertSliceWalletPreparedCheckout(request, userOperation)).toMatch(
    /^0x[0-9a-f]{64}$/
  )
  expect(
    parseSliceWalletCheckoutPrepared({
      nonce: request.nonce,
      type: "slice-wallet:checkout-prepared",
      userOperation,
      version: 1
    }).userOperation
  ).toEqual(userOperation)
})

test.each([
  "unknown",
  "version",
  "nonce",
  "surface",
  "chain",
  "calls",
  "value",
  "expiry"
])("rejects malformed request %s", (field) => {
  const { request } = checkoutCeremonyFixture()
  const bad =
    field === "unknown"
      ? { ...request, malicious: true }
      : field === "version"
        ? { ...request, version: 2 }
        : field === "nonce"
          ? { ...request, nonce: "0x12" }
          : field === "surface"
            ? { ...request, surface: "trusted" }
            : field === "chain"
              ? { ...request, chainId: 1 }
              : field === "calls"
                ? { ...request, calls: [] }
                : field === "value"
                  ? { ...request, calls: [{ ...request.calls[0], value: -1n }] }
                  : { ...request, expiresAt: 0 }
  expect(() => parseSliceWalletCheckoutRequest(bad)).toThrow()
})

test("rejects non-checkout execution even for the correct account", () => {
  const { request } = checkoutCeremonyFixture()
  expect(() =>
    parseSliceWalletCheckoutRequest({
      ...request,
      calls: [{ to: request.account, data: "0x", value: 5n }]
    })
  ).toThrow("canonical checkout")
})

test.each(["sender", "calls", "expiry", "gas"])(
  "rejects a changed prepared checkout %s",
  (field) => {
    const { request, userOperation } = checkoutCeremonyFixture()
    expect(() =>
      assertSliceWalletPreparedCheckout(
        field === "expiry" ? { ...request, expiresAt: 1 } : request,
        {
          ...userOperation,
          ...(field === "sender"
            ? { sender: zeroAddress }
            : field === "calls"
              ? { callData: "0x" as const }
              : field === "gas"
                ? { maxFeePerGas: 10n ** 30n }
                : {})
        }
      )
    ).toThrow(SliceWalletOperationValidationError)
  }
)
