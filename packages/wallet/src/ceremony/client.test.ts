import { describe, expect, it, mock } from "bun:test"
import { type Address, type Hex, zeroAddress } from "viem"
import {
  createErc20TransferCallRule,
  createNativeTransferCallRule,
  getSliceWalletP256SignerId,
  getWalletPermissionId,
  type SliceWalletPermissionAuthorization,
  type SliceWalletProtocolValue
} from "../protocol/index"
import { testOwnerKey } from "../protocol/test/testOwnerKey"
import { createSliceWalletCeremonyBroker } from "./broker"
import {
  assertSliceWalletBatchSessions,
  authorizeSliceWalletSession,
  authorizeSliceWalletSessions
} from "./client"

const account = "0x1000000000000000000000000000000000000001" as Address
const coSigner = "0x2000000000000000000000000000000000000002" as Address
const token = "0x3000000000000000000000000000000000000003" as Address
const spender = "0x4000000000000000000000000000000000000004" as Address
const publicKey = `0x04${"11".repeat(64)}` as Hex
const signerId = getSliceWalletP256SignerId(publicKey)
const policy = {
  account,
  calls: [createErc20TransferCallRule({ recipient: spender, token })],
  chainId: 8453,
  grantKind: "checkout",
  validAfter: 100,
  validUntil: 200,
  version: 1
} as const
const session = {
  account,
  chainId: 8453,
  checkout: { allowanceUsdMicros: "100000000" },
  coSignerAddress: coSigner,
  expiresAt: 200,
  grantKind: "checkout",
  permissionId: getWalletPermissionId(policy, signerId),
  policy,
  publicKey,
  signerId
} as const
const authorization = {
  accountIndex: 0,
  appOrigin: "https://shop.example",
  enableNonce: "0",
  enableSignature: "0x01",
  executionGrant: {
    expiresAt: 200,
    nonce: `0x${"22".repeat(32)}` as Hex,
    scopes: ["wallet_execution"],
    signerProof: `0x${"33".repeat(64)}` as Hex
  },
  rootCredential: {
    credentialIdHash: `0x${"44".repeat(32)}` as Hex,
    // The root owner's key: a passkey's, then its leanSPHINCS key.
    publicKey: testOwnerKey(`0x04${"55".repeat(64)}`)
  },
  session
} as const satisfies SliceWalletPermissionAuthorization
const managementPolicy = {
  ...policy,
  grantKind: "management"
} as const
const managementSession = {
  account,
  chainId: 8453,
  coSignerAddress: coSigner,
  expiresAt: 200,
  grantKind: "management",
  permissionId: getWalletPermissionId(managementPolicy, signerId),
  policy: managementPolicy,
  publicKey,
  signerId
} as const
const managementAuthorization = {
  ...authorization,
  executionGrant: {
    ...authorization.executionGrant,
    scopes: ["store_management"]
  },
  session: managementSession
} as const satisfies SliceWalletPermissionAuthorization

const createPopupWindow = ({
  responseForAttempt = () => ({
    authorization,
    type: "slice-wallet:ceremony-authorization" as const
  })
}: {
  responseForAttempt?: (attempt: number) =>
    | {
        authorization: SliceWalletPermissionAuthorization
        type: "slice-wallet:ceremony-authorization"
      }
    | {
        authorizations: readonly SliceWalletPermissionAuthorization[]
        type: "slice-wallet:ceremony-authorizations"
      }
    | {
        reason: "visibility_unstable"
        type: "slice-wallet:popup-required"
      }
} = {}) => {
  const close = mock(() => undefined)
  let attempt = 0
  const popup = Object.assign(new MessageChannel().port1, {
    close,
    location: { href: "about:blank" },
    postMessage: ((
      message: SliceWalletProtocolValue,
      _targetOrigin: string,
      transfer?: readonly Transferable[]
    ) => {
      if (
        typeof message !== "object" ||
        message === null ||
        Array.isArray(message)
      ) {
        throw new Error("Ceremony connect message is invalid.")
      }
      const input = message as {
        readonly [key: string]: SliceWalletProtocolValue
      }
      const port = transfer?.[0]
      if (typeof input.nonce !== "string" || !(port instanceof MessagePort)) {
        throw new Error("Ceremony connect channel is invalid.")
      }
      attempt += 1
      setTimeout(
        () =>
          port.postMessage({
            nonce: input.nonce,
            ...responseForAttempt(attempt),
            version: 1
          }),
        20
      )
    }) as Window["postMessage"]
  })
  const open = mock(
    (_url?: string | URL, _target?: string, _features?: string) => popup
  )
  let onMessage:
    | ((event: MessageEvent<SliceWalletProtocolValue>) => void)
    | null = null
  const window = Object.assign(Object.create(null) as Window, {
    addEventListener: (_type: "message", listener: typeof onMessage) => {
      onMessage = listener
    },
    crypto: globalThis.crypto,
    isSecureContext: true,
    location: {
      hostname: "shop.example",
      origin: "https://shop.example",
      protocol: "https:"
    },
    navigator: {
      userActivation: { isActive: true },
      userAgent: "Mozilla/5.0 Chrome/140.0 Safari/537.36"
    },
    open,
    removeEventListener: (_type: "message", listener: typeof onMessage) => {
      if (onMessage === listener) onMessage = null
    }
  })
  return { close, open, popup, ready: () => onMessage, window }
}

const waitForPendingCeremony = async (
  broker: ReturnType<typeof createSliceWalletCeremonyBroker>
) => {
  for (let attempt = 0; attempt < 100; attempt += 1) {
    if (broker.getPending() !== null) return
    await Bun.sleep(1)
  }
  throw new Error("The ceremony was not deferred.")
}

describe("authorizeSliceWalletSession", () => {
  it("accepts only reviewed checkout budgets while keeping its key, policy and co-signer fixed", async () => {
    const updatedAuthorization = {
      ...authorization,
      session: {
        ...session,
        checkout: {
          limits: { currency: "EUR" as const, daily: 100, monthly: 250 },
          termsSalt: `0x${"ab".repeat(32)}` as const,
          termsVersion: 1
        }
      }
    }
    const harness = createPopupWindow({
      responseForAttempt: () => ({
        authorization: updatedAuthorization,
        type: "slice-wallet:ceremony-authorization"
      })
    })
    const result = authorizeSliceWalletSession({
      session,
      timeoutMs: 100,
      window: harness.window
    })
    queueMicrotask(() =>
      harness.ready()?.(
        new MessageEvent("message", {
          data: { type: "slice-wallet:ceremony-ready", version: 1 },
          origin: "https://id.slice.so",
          source: harness.popup
        })
      )
    )
    await expect(result).resolves.toEqual(updatedAuthorization)
    for (const changed of [
      { ...updatedAuthorization.session, coSignerAddress: account },
      { ...updatedAuthorization.session, expiresAt: 199 },
      {
        ...updatedAuthorization.session,
        checkout: {
          ...updatedAuthorization.session.checkout,
          allowanceUsdMicros: "500000000"
        }
      }
    ]) {
      const rejected = createPopupWindow({
        responseForAttempt: () => ({
          authorization: { ...updatedAuthorization, session: changed },
          type: "slice-wallet:ceremony-authorization"
        })
      })
      const attempt = authorizeSliceWalletSession({
        session,
        timeoutMs: 100,
        window: rejected.window
      })
      queueMicrotask(() =>
        rejected.ready()?.(
          new MessageEvent("message", {
            data: { type: "slice-wallet:ceremony-ready", version: 1 },
            origin: "https://id.slice.so",
            source: rejected.popup
          })
        )
      )
      await expect(attempt).rejects.toThrow()
    }
  })
  it("addresses management ceremonies without store scope", async () => {
    const harness = createPopupWindow({
      responseForAttempt: () => ({
        authorization: managementAuthorization,
        type: "slice-wallet:ceremony-authorization"
      })
    })
    const resultPromise = authorizeSliceWalletSession({
      session: managementSession,
      timeoutMs: 100,
      window: harness.window
    })
    queueMicrotask(() => {
      harness.ready()?.(
        new MessageEvent("message", {
          data: { type: "slice-wallet:ceremony-ready", version: 1 },
          origin: "https://id.slice.so",
          source: harness.popup
        })
      )
    })

    await expect(resultPromise).resolves.toEqual(managementAuthorization)
    const ceremonyUrl = new URL(harness.popup.location.href)
    expect(ceremonyUrl.searchParams.has("slicerId")).toBe(false)
  })

  it("keeps the consent timeout separate from popup readiness", async () => {
    const harness = createPopupWindow()
    const resultPromise = authorizeSliceWalletSession({
      popupReadyTimeoutMs: 5,
      session,
      timeoutMs: 1_000,
      window: harness.window
    })
    queueMicrotask(() => {
      harness.ready()?.(
        new MessageEvent("message", {
          data: { type: "slice-wallet:ceremony-ready", version: 1 },
          origin: "https://id.slice.so",
          source: harness.popup
        })
      )
    })
    await expect(resultPromise).resolves.toEqual(authorization)
    expect(harness.close).toHaveBeenCalledTimes(1)
  })

  it("defers an activation-expired grant and resumes the exact session", async () => {
    const broker = createSliceWalletCeremonyBroker()
    const harness = createPopupWindow()
    harness.window.navigator.userActivation = {
      hasBeenActive: true,
      isActive: false
    }

    const original = authorizeSliceWalletSession({
      ceremonyBroker: broker,
      session,
      timeoutMs: 100,
      window: harness.window
    })
    await waitForPendingCeremony(broker)
    expect(broker.getPending()).toMatchObject({
      kind: "grant",
      reason: "user_activation_expired"
    })

    const continuation = broker.continueInPopup()
    queueMicrotask(() => {
      harness.ready()?.(
        new MessageEvent("message", {
          data: { type: "slice-wallet:ceremony-ready", version: 1 },
          origin: "https://id.slice.so",
          source: harness.popup
        })
      )
    })

    await expect(continuation).resolves.toEqual(authorization)
    await expect(original).resolves.toEqual(authorization)
  })

  it("treats popup_required as terminal for the dialog and resumes in a popup", async () => {
    const broker = createSliceWalletCeremonyBroker()
    const harness = createPopupWindow({
      responseForAttempt: (attempt) =>
        attempt === 1
          ? {
              reason: "visibility_unstable",
              type: "slice-wallet:popup-required"
            }
          : {
              authorization,
              type: "slice-wallet:ceremony-authorization"
            }
    })
    const original = authorizeSliceWalletSession({
      ceremonyBroker: broker,
      session,
      timeoutMs: 100,
      window: harness.window
    })
    queueMicrotask(() => {
      harness.ready()?.(
        new MessageEvent("message", {
          data: { type: "slice-wallet:ceremony-ready", version: 1 },
          origin: "https://id.slice.so",
          source: harness.popup
        })
      )
    })
    await waitForPendingCeremony(broker)
    expect(broker.getPending()).toMatchObject({
      kind: "grant",
      reason: "visibility_unstable"
    })

    const continuation = broker.continueInPopup()
    queueMicrotask(() => {
      harness.ready()?.(
        new MessageEvent("message", {
          data: { type: "slice-wallet:ceremony-ready", version: 1 },
          origin: "https://id.slice.so",
          source: harness.popup
        })
      )
    })

    await expect(continuation).resolves.toEqual(authorization)
    await expect(original).resolves.toEqual(authorization)
    expect(harness.close).toHaveBeenCalledTimes(2)
  })

  it("rejects a multichain batch whose policy differs", async () => {
    const secondPublicKey = `0x04${"66".repeat(64)}` as Hex
    const secondSignerId = getSliceWalletP256SignerId(secondPublicKey)
    // Another recipient on the second chain.
    const secondPolicy = {
      ...policy,
      calls: [createErc20TransferCallRule({ recipient: coSigner, token })],
      chainId: 10
    } as const
    await expect(
      authorizeSliceWalletSessions({
        sessions: [
          session,
          {
            ...session,
            chainId: 10,
            permissionId: getWalletPermissionId(secondPolicy, secondSignerId),
            policy: secondPolicy,
            publicKey: secondPublicKey,
            signerId: secondSignerId
          }
        ],
        window: harnesslessWindow
      })
    ).rejects.toThrow("same policy")
  })

  it("discloses an app grant's limits as part of the batch's one policy", () => {
    const app = (chainId: number, allowance: bigint) => {
      const appPolicy = {
        account,
        calls: [createNativeTransferCallRule({ recipient: spender })],
        chainId,
        feeLimit: { allowance: 10n ** 15n, periodSec: 604_800 },
        grantKind: "generic",
        spendingLimits: [{ allowance, periodSec: 86_400, token: zeroAddress }],
        validAfter: 100,
        validUntil: 200,
        version: 1
      } as const
      return {
        account,
        chainId,
        expiresAt: 200,
        grantKind: "generic",
        permissionId: getWalletPermissionId(appPolicy, signerId),
        policy: appPolicy,
        publicKey,
        signerId
      } as const
    }
    expect(() =>
      assertSliceWalletBatchSessions([
        app(8453, 10n ** 16n),
        app(10, 10n ** 16n)
      ])
    ).not.toThrow()
    expect(() =>
      assertSliceWalletBatchSessions([
        app(8453, 10n ** 16n),
        app(10, 10n ** 17n)
      ])
    ).toThrow("same policy")
    expect(() =>
      assertSliceWalletBatchSessions([
        app(8453, 10n ** 16n),
        {
          ...app(10, 10n ** 16n),
          policy: {
            ...app(10, 10n ** 16n).policy,
            feeLimit: { allowance: 1n, periodSec: 604_800 }
          }
        }
      ])
    ).toThrow("same policy")
  })

  it("forces direct broker-less batch iframe requests into a popup", async () => {
    const harness = createPopupWindow({
      responseForAttempt: () => ({
        authorizations: [authorization],
        type: "slice-wallet:ceremony-authorizations"
      })
    })
    const result = authorizeSliceWalletSessions({
      ceremonyMode: "iframe",
      document: Object.create(null) as Document,
      sessions: [session],
      timeoutMs: 100,
      window: harness.window
    })
    queueMicrotask(() => {
      harness.ready()?.(
        new MessageEvent("message", {
          data: { type: "slice-wallet:ceremony-ready", version: 1 },
          origin: "https://id.slice.so",
          source: harness.popup
        })
      )
    })

    await expect(result).resolves.toEqual([authorization])
    expect(harness.window.open).toHaveBeenCalledTimes(1)
  })
})

const harnesslessWindow = Object.assign(Object.create(null) as Window, {
  crypto: globalThis.crypto,
  location: { origin: "https://shop.example" },
  navigator: { userActivation: { isActive: false } },
  open: () => null
})
