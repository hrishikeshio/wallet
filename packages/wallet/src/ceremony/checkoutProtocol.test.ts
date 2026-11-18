import { expect, test } from "bun:test"
import { zeroAddress } from "viem"
import { checkoutCeremonyFixture } from "../execution/test/checkoutCeremonyFixture"
import { encodeKernelCalls } from "../kernel/execution"
import { createSliceCheckoutPolicyDescriptor } from "../protocol/execution"
import { getKernelPermissionNonceKey } from "../protocol/kernel/nonce"
import { SliceWalletOperationValidationError } from "../protocol/operationValidationError"
import { getSliceWalletP256SignerId } from "../protocol/p256Server"
import { encodeSliceWalletCheckoutPermissionInstallCall } from "../protocol/permission"
import { getWalletPermissionId } from "../protocol/policy"
import type {
  SliceWalletFrameSession,
  SliceWalletProtocolValue
} from "../protocol/types/frame"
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

test("offers Faster checkout with proposed limits and never a key", () => {
  const { request } = checkoutCeremonyFixture()
  const limits = { dailyUsdMicros: "75000000", monthlyUsdMicros: "250000000" }
  expect(
    parseSliceWalletCheckoutRequest({
      ...request,
      fasterCheckout: { enabled: true, limits }
    }).fasterCheckout
  ).toEqual({ enabled: true, limits })
  expect(
    parseSliceWalletCheckoutRequest({ ...request, fasterCheckout: {} })
      .fasterCheckout
  ).toEqual({})
  const invalid: readonly SliceWalletProtocolValue[] = [
    { session: {} },
    { enabled: false },
    { limits: { annualUsdMicros: "1" } }
  ]
  for (const fasterCheckout of invalid)
    expect(() =>
      parseSliceWalletCheckoutRequest({ ...request, fasterCheckout })
    ).toThrow()
})

test("binds the key Slice ID installs, with its terms, to the exact payment operation", () => {
  const { request, userOperation } = checkoutCeremonyFixture()
  const expiresAt = Math.floor(Date.now() / 1000) + 3600
  const publicKey = `0x04${"11".repeat(64)}` as const
  const policy = createSliceCheckoutPolicyDescriptor({
    account: request.account,
    chainId: request.chainId,
    expiresAt
  })
  const signerId = getSliceWalletP256SignerId(publicKey)
  const session: SliceWalletFrameSession = {
    account: request.account,
    chainId: request.chainId,
    expiresAt,
    grantKind: "checkout",
    publicKey,
    policy,
    signerId,
    permissionId: getWalletPermissionId(policy, signerId),
    checkout: {
      allowanceUsdMicros: "250000000",
      coSignerAddress: request.account,
      limits: { dailyUsdMicros: "75000000", monthlyUsdMicros: "250000000" },
      termsVersion: 1,
      termsSalt: `0x${"ab".repeat(32)}` as const
    }
  }
  const offered = { ...request, fasterCheckout: {} }
  const prepared = {
    ...userOperation,
    callData: encodeKernelCalls([
      ...request.calls,
      encodeSliceWalletCheckoutPermissionInstallCall(session)
    ])
  }
  expect(assertSliceWalletPreparedCheckout(offered, prepared, session)).toMatch(
    /^0x[0-9a-f]{64}$/
  )
  // The person may change the limits on the sheet: the calls bind them.
  const changed: SliceWalletFrameSession = {
    ...session,
    checkout: {
      coSignerAddress: request.account,
      termsVersion: 1,
      termsSalt: `0x${"ab".repeat(32)}`,
      allowanceUsdMicros: "250000001",
      limits: { dailyUsdMicros: "75000000", monthlyUsdMicros: "250000001" }
    }
  }
  expect(() =>
    assertSliceWalletPreparedCheckout(offered, prepared, changed)
  ).toThrow("reviewed calls")
  // A payment that didn't offer it installs nothing.
  expect(() =>
    assertSliceWalletPreparedCheckout(request, prepared, session)
  ).toThrow("didn't offer")
  expect(() => assertSliceWalletPreparedCheckout(offered, prepared)).toThrow(
    "reviewed calls"
  )
  // Only the account's canonical checkout authority, committing to terms.
  for (const key of [
    { ...session, account: zeroAddress },
    { ...session, chainId: 1 },
    {
      ...session,
      checkout: {
        allowanceUsdMicros: "250000000",
        coSignerAddress: request.account
      }
    }
  ] satisfies SliceWalletFrameSession[])
    expect(() =>
      assertSliceWalletPreparedCheckout(offered, prepared, key)
    ).toThrow("Faster checkout")
})

test("takes a payment the account's key signed for the reviewed calls alone", () => {
  const { request, userOperation } = checkoutCeremonyFixture()
  const keyed = {
    ...userOperation,
    nonce: getKernelPermissionNonceKey({ permissionId: "0x01020304" }) << 64n
  }
  expect(assertSliceWalletPreparedCheckout(request, keyed)).toMatch(
    /^0x[0-9a-f]{64}$/
  )
  expect(() =>
    assertSliceWalletPreparedCheckout(request, {
      ...keyed,
      nonce:
        getKernelPermissionNonceKey({
          enable: true,
          permissionId: "0x01020304"
        }) << 64n
    })
  ).toThrow("root-validation nonce")
  expect(() =>
    assertSliceWalletPreparedCheckout(
      {
        ...request,
        replaces: {
          maxFeePerGas: 1n,
          maxPriorityFeePerGas: 1n,
          nonce: userOperation.nonce
        }
      },
      keyed
    )
  ).toThrow("reviewed calls alone")
})

test("reads a keyed payment's validity, never beside an install", () => {
  const { request, userOperation } = checkoutCeremonyFixture()
  const prepared = {
    nonce: request.nonce,
    type: "slice-wallet:checkout-prepared",
    userOperation,
    version: 1
  } as const
  expect(
    parseSliceWalletCheckoutPrepared({ ...prepared, validUntil: 1_900_000_000 })
      .validUntil
  ).toBe(1_900_000_000)
  expect(() =>
    parseSliceWalletCheckoutPrepared({ ...prepared, validUntil: 0 })
  ).toThrow("validity")
  expect(() =>
    parseSliceWalletCheckoutPrepared({
      ...prepared,
      checkoutSession: {},
      validUntil: 1_900_000_000
    })
  ).toThrow()
})

test("binds a replacement to the replaced payment's nonce and outbids its fees", () => {
  const { request, userOperation } = checkoutCeremonyFixture()
  const replaces = {
    maxFeePerGas: userOperation.maxFeePerGas,
    maxPriorityFeePerGas: userOperation.maxPriorityFeePerGas,
    nonce: userOperation.nonce
  }
  const replacing = parseSliceWalletCheckoutRequest({ ...request, replaces })
  expect(replacing.replaces).toEqual(replaces)
  const outbid = {
    ...userOperation,
    maxFeePerGas: (userOperation.maxFeePerGas * 11n + 9n) / 10n,
    maxPriorityFeePerGas: (userOperation.maxPriorityFeePerGas * 11n + 9n) / 10n
  }
  expect(assertSliceWalletPreparedCheckout(replacing, outbid)).toMatch(
    /^0x[0-9a-f]{64}$/
  )
  // Its own fees don't outbid it, and another nonce doesn't replace it.
  expect(() =>
    assertSliceWalletPreparedCheckout(replacing, userOperation)
  ).toThrow("does not replace")
  expect(() =>
    assertSliceWalletPreparedCheckout(replacing, {
      ...outbid,
      nonce: outbid.nonce + 1n
    })
  ).toThrow("does not replace")
})

test("rejects a malformed replacement", () => {
  const { request, userOperation } = checkoutCeremonyFixture()
  const replaces = {
    maxFeePerGas: userOperation.maxFeePerGas,
    maxPriorityFeePerGas: userOperation.maxPriorityFeePerGas,
    nonce: userOperation.nonce
  }
  expect(() =>
    parseSliceWalletCheckoutRequest({
      ...request,
      replaces: { ...replaces, nonce: "0x0" }
    })
  ).toThrow("Replaced payment is invalid.")
  expect(() =>
    parseSliceWalletCheckoutRequest({
      ...request,
      replaces: { ...replaces, extra: 1n }
    })
  ).toThrow()
})
