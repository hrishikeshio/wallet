import { expect, test } from "bun:test"
import { zeroAddress } from "viem"
import { checkoutCeremonyFixture } from "../execution/test/checkoutCeremonyFixture"
import { parseSliceWalletCheckoutGrant } from "../frame/protocol"
import { encodeKernelCalls } from "../kernel/execution"
import { buildSliceWalletAccountTargetMarkerCalls } from "../protocol/accountTargetMarkers"
import {
  createSliceCheckoutPolicyDescriptor,
  hashSliceWalletCheckoutTerms
} from "../protocol/execution"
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
  parseSliceWalletCheckoutPaymasterRequest,
  parseSliceWalletCheckoutPaymasterResponse,
  parseSliceWalletCheckoutPrepared,
  parseSliceWalletCheckoutRequest,
  sliceWalletCheckoutPaymasterBodyLimit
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

test("takes the site's offer of its session for paymaster data, and no other", () => {
  const { request } = checkoutCeremonyFixture()
  expect(
    parseSliceWalletCheckoutRequest({ ...request, sponsorship: "host" })
      .sponsorship
  ).toBe("host")
  expect(() =>
    parseSliceWalletCheckoutRequest({ ...request, sponsorship: "app" })
  ).toThrow("Checkout sponsorship is invalid.")
})

test("bounds paymaster messages to their ids and size", () => {
  const nonce = `0x${"ab".repeat(32)}` as const
  const id = `0x${"cd".repeat(16)}` as const
  const body = "x".repeat(sliceWalletCheckoutPaymasterBodyLimit)
  expect(
    parseSliceWalletCheckoutPaymasterRequest({
      body,
      id,
      nonce,
      type: "slice-wallet:paymaster-request",
      version: 1
    }).body
  ).toBe(body)
  expect(() =>
    parseSliceWalletCheckoutPaymasterRequest({
      body: `${body}x`,
      id,
      nonce,
      type: "slice-wallet:paymaster-request",
      version: 1
    })
  ).toThrow("Paymaster request body is too large.")
  expect(() =>
    parseSliceWalletCheckoutPaymasterRequest({
      body: "{}",
      id: `0x${"cd".repeat(32)}`,
      nonce,
      type: "slice-wallet:paymaster-request",
      version: 1
    })
  ).toThrow("Paymaster request id has an invalid length.")
  const response = {
    body: "{}",
    id,
    nonce,
    status: 200,
    type: "slice-wallet:paymaster-response",
    version: 1
  } as const
  expect(parseSliceWalletCheckoutPaymasterResponse(response)).toEqual(response)
  expect(() =>
    parseSliceWalletCheckoutPaymasterResponse({ ...response, status: 0 })
  ).toThrow("Paymaster response status is invalid.")
  expect(() =>
    parseSliceWalletCheckoutPaymasterResponse({ ...response, extra: true })
  ).toThrow("unknown field")
})

test("accepts a payment whose gas a paymaster pays, bound to that paymaster", () => {
  const { request, userOperation } = checkoutCeremonyFixture()
  const sponsored = {
    ...userOperation,
    paymaster: "0x4000000000000000000000000000000000000004" as const,
    paymasterData: "0xabcd" as const,
    paymasterPostOpGasLimit: 1n,
    paymasterVerificationGasLimit: 1n
  }
  const hash = assertSliceWalletPreparedCheckout(request, sponsored)
  expect(hash).toMatch(/^0x[0-9a-f]{64}$/)
  expect(hash).not.toBe(
    assertSliceWalletPreparedCheckout(request, userOperation)
  )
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
  const limits = { currency: "EUR", daily: 75, monthly: 250 } as const
  expect(
    parseSliceWalletCheckoutRequest({
      ...request,
      fasterCheckout: { enabled: true, limits }
    }).fasterCheckout
  ).toEqual({ enabled: true, limits })
  // Without a currency, the person's: Slice ID resolves it.
  expect(
    parseSliceWalletCheckoutRequest({
      ...request,
      fasterCheckout: { limits: { monthly: 300 } }
    }).fasterCheckout
  ).toEqual({ limits: { monthly: 300 } })
  expect(
    parseSliceWalletCheckoutRequest({ ...request, fasterCheckout: {} })
      .fasterCheckout
  ).toEqual({})
  const invalid: readonly SliceWalletProtocolValue[] = [
    { session: {} },
    { enabled: false },
    { limits: { annual: 1 } },
    { limits: { monthly: 12.5 } },
    { limits: { currency: "XYZ", monthly: 300 } }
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
    coSignerAddress: request.account,
    checkout: {
      limits: { currency: "EUR", daily: 75, monthly: 250 },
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
      termsVersion: 1,
      termsSalt: `0x${"ab".repeat(32)}`,
      limits: { currency: "EUR", daily: 75, monthly: 251 }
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
      checkout: { allowanceUsdMicros: "250000000" }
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
    userOperation: {
      ...userOperation,
      nonce: getKernelPermissionNonceKey({ permissionId: "0x01020304" }) << 64n
    },
    version: 1
  } as const
  expect(
    parseSliceWalletCheckoutPrepared({ ...prepared, validUntil: 1_900_000_000 })
      .validUntil
  ).toBe(1_900_000_000)
  // A payment the passkey signs, on the root, has no validity of a key's.
  expect(() =>
    parseSliceWalletCheckoutPrepared({
      ...prepared,
      userOperation,
      validUntil: 1_900_000_000
    })
  ).toThrow("validity")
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
  // A replacement offers Faster checkout as any other payment.
  expect(
    parseSliceWalletCheckoutRequest({
      ...request,
      fasterCheckout: { enabled: true },
      replaces
    })
  ).toMatchObject({ fasterCheckout: { enabled: true }, replaces })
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

test("binds a key made under the account's held terms by their hash alone", () => {
  const { request, userOperation } = checkoutCeremonyFixture()
  const expiresAt = Math.floor(Date.now() / 1000) + 3600
  const publicKey = `0x04${"12".repeat(64)}` as const
  const policy = createSliceCheckoutPolicyDescriptor({
    account: request.account,
    chainId: request.chainId,
    expiresAt
  })
  const signerId = getSliceWalletP256SignerId(publicKey)
  const termsHash = hashSliceWalletCheckoutTerms({
    currency: "USD",
    monthly: 250,
    salt: `0x${"ab".repeat(32)}`,
    version: 4
  })
  const session: SliceWalletFrameSession = {
    account: request.account,
    chainId: request.chainId,
    checkout: { termsHash, termsVersion: 4 },
    coSignerAddress: request.account,
    expiresAt,
    grantKind: "checkout",
    permissionId: getWalletPermissionId(policy, signerId),
    policy,
    publicKey,
    signerId
  }
  const offered = { ...request, fasterCheckout: {} }
  const install = encodeSliceWalletCheckoutPermissionInstallCall(session)
  expect(
    assertSliceWalletPreparedCheckout(
      offered,
      {
        ...userOperation,
        callData: encodeKernelCalls([...request.calls, install])
      },
      session
    )
  ).toMatch(/^0x[0-9a-f]{64}$/)
  // A replacement installs it as well, at the replaced payment's nonce.
  const replaces = {
    maxFeePerGas: userOperation.maxFeePerGas,
    maxPriorityFeePerGas: userOperation.maxPriorityFeePerGas,
    nonce: userOperation.nonce
  }
  expect(
    assertSliceWalletPreparedCheckout(
      parseSliceWalletCheckoutRequest({ ...offered, replaces }),
      {
        ...userOperation,
        callData: encodeKernelCalls([...request.calls, install]),
        maxFeePerGas: (userOperation.maxFeePerGas * 11n + 9n) / 10n,
        maxPriorityFeePerGas:
          (userOperation.maxPriorityFeePerGas * 11n + 9n) / 10n
      },
      session
    )
  ).toMatch(/^0x[0-9a-f]{64}$/)
  // The same install as a key at those very terms, amounts and salt known.
  expect(install).toEqual(
    encodeSliceWalletCheckoutPermissionInstallCall({
      ...session,
      checkout: {
        limits: { currency: "USD", monthly: 250 },
        termsSalt: `0x${"ab".repeat(32)}`,
        termsVersion: 4
      }
    })
  )
  // A commitment carries no amounts, and comes with its version.
  expect(() =>
    parseSliceWalletCheckoutGrant({
      allowanceUsdMicros: "1",
      termsHash,
      termsVersion: 4
    })
  ).toThrow("version and a hash alone")
  expect(parseSliceWalletCheckoutGrant({ termsHash, termsVersion: 4 })).toEqual(
    { termsHash, termsVersion: 4 }
  )
  // Limits are new terms: never without their version and salt.
  expect(() =>
    parseSliceWalletCheckoutGrant({
      limits: { currency: "USD", monthly: 250 }
    })
  ).toThrow("version and salt")
})

test("takes a passkey's payment with the account's own upkeep around the reviewed calls", () => {
  const { request, userOperation } = checkoutCeremonyFixture()
  const [version, target] = buildSliceWalletAccountTargetMarkerCalls({
    account: request.account,
    targetHash: `0x${"7e".repeat(32)}`,
    version: 3
  })
  const accountCalls = { after: [version, target], before: [] }
  const upkept = {
    ...userOperation,
    callData: encodeKernelCalls([...request.calls, version, target])
  }
  expect(
    assertSliceWalletPreparedCheckout(request, upkept, undefined, {
      accountCalls
    })
  ).toMatch(/^0x[0-9a-f]{64}$/)
  // Upkeep is only the account's own administration: never a payment.
  expect(() =>
    assertSliceWalletPreparedCheckout(
      request,
      {
        ...userOperation,
        callData: encodeKernelCalls([...request.calls, ...request.calls])
      },
      undefined,
      { accountCalls: { after: request.calls, before: [] } }
    )
  ).toThrow("account's own upkeep")
  // A keyed payment's nonce takes no upkeep.
  const keyed = {
    ...upkept,
    nonce: getKernelPermissionNonceKey({ permissionId: "0x00c0ffee" }) << 64n
  }
  expect(() =>
    assertSliceWalletPreparedCheckout(request, keyed, undefined, {
      accountCalls
    })
  ).toThrow("reviewed calls alone")
  expect(
    parseSliceWalletCheckoutPrepared({
      accountCalls,
      nonce: request.nonce,
      type: "slice-wallet:checkout-prepared",
      userOperation: upkept,
      version: 1
    })
  ).toMatchObject({
    accountCalls,
    userOperation: { callData: upkept.callData }
  })
})
