import { expect, mock, test } from "bun:test"
import { zeroHash } from "viem"
import { checkoutCeremonyFixture } from "../execution/test/checkoutCeremonyFixture"
import {
  type SliceWalletProtocolValue,
  sliceWalletEntryPoint
} from "../protocol/index"
import { getKernelPermissionNonceKey } from "../protocol/kernel/nonce"
import { createSliceWalletCeremonyBroker } from "./broker"
import { signSliceWalletCheckout } from "./checkoutClient"
import {
  assertSliceWalletPreparedCheckout,
  parseSliceWalletCheckoutRequest
} from "./checkoutProtocol"

const setup = (
  mode: "valid" | "missing" | "nonce" | "hash" | "popup" | "keyed",
  {
    askPaymaster = false,
    fasterCheckout,
    fetchSponsorshipRequest,
    inline = true,
    popupBlocked = false,
    popupReason = "capability_unsupported",
    reveal = false
  }: {
    /** Slice ID asks the app for paymaster data before it prepares. */
    askPaymaster?: boolean
    /** The app offers Faster checkout. */
    fasterCheckout?: { enabled: true }
    /** The app's session route for Slice ID's paymaster requests. */
    fetchSponsorshipRequest?: (request: Request) => Promise<Response>
    /** The app mounts the checkout frame in its own page. */
    inline?: boolean
    /** The browser blocks Slice ID's window. */
    popupBlocked?: boolean
    /** Why the frame asks for Slice ID's window, in `popup` mode. */
    popupReason?: "capability_unsupported" | "visibility_unstable"
    /** Slice ID reveals the hosted dialog for review before signing. */
    reveal?: boolean
  } = {}
) => {
  const {
    request: { account, calls },
    userOperation
  } = checkoutCeremonyFixture()
  // The same calls, as Slice ID signs them with the account's Faster checkout key.
  const keyedOperation = {
    ...userOperation,
    nonce: getKernelPermissionNonceKey({ permissionId: "0x01020304" }) << 64n
  }
  const received: ReturnType<typeof parseSliceWalletCheckoutRequest>[] = []
  // The app's answers to Slice ID's paymaster requests.
  const paymasterAnswers: SliceWalletProtocolValue[] = []
  let onReady:
    | ((event: MessageEvent<SliceWalletProtocolValue>) => void)
    | null = null
  const ports: MessagePort[] = []
  const createSource = (popup: boolean) =>
    Object.assign(Object.create(null) as WindowProxy, {
      closed: false,
      close: mock(() => undefined),
      location: { href: "about:blank" },
      postMessage: (
        _message: SliceWalletProtocolValue,
        _origin: string,
        transfer: Transferable[] = []
      ) => {
        if (transfer.length === 0) {
          expect(_message).toMatchObject({
            type: "slice-wallet:surface-motion",
            version: 1
          })
          return
        }
        const port = transfer[0]
        if (!(port instanceof MessagePort))
          throw new Error("Missing fixture port")
        ports.push(port)
        port.addEventListener(
          "message",
          async (event: MessageEvent<SliceWalletProtocolValue>) => {
            const request = parseSliceWalletCheckoutRequest(event.data)
            received.push(request)
            if (askPaymaster) {
              const answered = new Promise<void>((resolve) =>
                port.addEventListener(
                  "message",
                  (answer: MessageEvent<SliceWalletProtocolValue>) => {
                    paymasterAnswers.push(answer.data)
                    resolve()
                  },
                  { once: true }
                )
              )
              port.postMessage({
                body: JSON.stringify({
                  id: 1,
                  jsonrpc: "2.0",
                  method: "pm_getPaymasterData",
                  params: [
                    { callData: "0x", nonce: "0x0", sender: request.account },
                    sliceWalletEntryPoint.address,
                    "0x7a69"
                  ]
                }),
                id: `0x${"cd".repeat(16)}`,
                nonce: request.nonce,
                type: "slice-wallet:paymaster-request",
                version: 1
              })
              await answered
            }
            // The frame asks for the window once, for the first request.
            if (mode === "popup" && !popup && received.length === 1) {
              port.postMessage({
                nonce: request.nonce,
                type: "slice-wallet:popup-required",
                reason: popupReason,
                version: 1
              })
              return
            }
            if (reveal)
              port.postMessage({
                nonce: request.nonce,
                type: "slice-wallet:ceremony-reveal",
                version: 1
              })
            if (mode !== "missing")
              port.postMessage({
                nonce: mode === "nonce" ? zeroHash : request.nonce,
                type: "slice-wallet:checkout-prepared",
                userOperation,
                version: 1
              })
            if (mode === "keyed")
              port.postMessage({
                nonce: request.nonce,
                type: "slice-wallet:checkout-prepared",
                userOperation: keyedOperation,
                validUntil: 1_900_000_000,
                version: 1
              })
            const hash = assertSliceWalletPreparedCheckout(
              request,
              mode === "keyed" ? keyedOperation : userOperation
            )
            port.postMessage({
              nonce: request.nonce,
              type: "slice-wallet:root-signature",
              hash: mode === "hash" ? zeroHash : hash,
              signature: "0x1234",
              version: 1
            })
          },
          { once: true }
        )
        port.start()
      }
    })
  const embedded = createSource(false)
  const popup = createSource(true)
  const ready = (source: WindowProxy) =>
    queueMicrotask(() =>
      onReady?.(
        Object.assign({} as MessageEvent<SliceWalletProtocolValue>, {
          data: { type: "slice-wallet:ceremony-ready", version: 1 },
          origin: "https://id.slice.so",
          source
        })
      )
    )
  const sandboxTokens: string[] = []
  const iframe = Object.assign({} as HTMLIFrameElement, {
    allow: "",
    contentWindow: embedded,
    sandbox: {
      add: (...tokens: string[]) => {
        sandboxTokens.push(...tokens)
      }
    },
    src: "",
    style: {}
  })
  const surfaceRoot = Object.assign({} as HTMLElement, {
    dataset: {},
    style: {},
    isConnected: true,
    appendChild: () => iframe,
    remove: () => {
      surfaceRoot.isConnected = false
    },
    setAttribute: () => undefined
  })
  // Every visibility the hosted dialog's root took, in order.
  const visibility: string[] = []
  let shown = "hidden"
  Object.defineProperty(surfaceRoot.style, "visibility", {
    get: () => shown,
    set: (value: string) => {
      shown = value
      visibility.push(value)
    }
  })
  const container = Object.assign({} as HTMLElement, {
    querySelector: () => null,
    appendChild: () => {
      // Mounted again after an earlier attempt removed it.
      surfaceRoot.isConnected = true
      ready(embedded)
      return surfaceRoot
    }
  })
  const document = Object.assign({} as Document, {
    body: {
      appendChild: () => {
        ready(embedded)
        return surfaceRoot
      }
    },
    createElement: (tag: string) => (tag === "iframe" ? iframe : surfaceRoot),
    querySelector: () => null
  })
  const window = Object.assign({} as Window, {
    crypto: globalThis.crypto,
    navigator: { userActivation: { isActive: true }, userAgent: "Chrome" },
    location: { protocol: "https:", hostname: "host.example" },
    matchMedia: () => ({ matches: false }),
    addEventListener: (_type: string, listener: typeof onReady) => {
      onReady = listener
    },
    removeEventListener: () => {
      onReady = null
    },
    open: mock(() => {
      if (popupBlocked) return null
      ready(popup)
      return popup
    })
  })
  const broker = createSliceWalletCeremonyBroker()
  const result = signSliceWalletCheckout({
    account,
    calls,
    chainId: 31337,
    expiresAt: Date.now() + 60_000,
    document,
    ...(fasterCheckout === undefined ? {} : { fasterCheckout }),
    ...(fetchSponsorshipRequest === undefined
      ? {}
      : { fetchSponsorshipRequest }),
    ...(inline ? { inlineMount: { container } } : {}),
    window,
    ceremonyBroker: broker
  })
  return {
    broker,
    calls,
    iframe,
    keyedOperation,
    paymasterAnswers,
    received,
    result,
    sandboxTokens,
    userOperation,
    visibility,
    window,
    close: () => {
      broker.cancel()
      for (const port of ports) port.close()
    }
  }
}

test("immediately mounts the native checkout and binds preparation to its final signature", async () => {
  const f = setup("valid")
  try {
    expect(f.iframe.src).toContain("/dialog/root?")
    expect(f.iframe.src).toContain("checkoutFrame=1")
    expect(f.iframe.allow).toBe("publickey-credentials-get https://id.slice.so")
    // Slice ID reads the accounts remembered on its own site only with an
    // existing storage-access grant, which a sandboxed frame needs this for.
    expect(f.sandboxTokens).toContain("allow-storage-access-by-user-activation")
    const signed = await f.result
    expect(f.received).toHaveLength(1)
    expect(f.received[0].calls).toEqual(f.calls)
    expect(signed.userOperation).toEqual(f.userOperation)
    expect(signed.signature).toBe("0x1234")
    expect(f.window.open).not.toHaveBeenCalled()
    expect(f.broker.getActivePopup?.()).toBeNull()
  } finally {
    f.close()
  }
})

test("offers the app's session route for Slice ID's paymaster data only where the app has one", async () => {
  const withRoute = setup("valid", {
    fetchSponsorshipRequest: async () => Response.json({})
  })
  const without = setup("valid")
  try {
    await withRoute.result
    await without.result
    expect(withRoute.received[0]?.sponsorship).toBe("host")
    expect(without.received[0]?.sponsorship).toBeUndefined()
  } finally {
    withRoute.close()
    without.close()
  }
})

test("answers Slice ID's paymaster request during the checkout, refusing a chain Slice ID sponsors nothing on", async () => {
  const fetchSponsorshipRequest = mock(async () => Response.json({}))
  const f = setup("valid", { askPaymaster: true, fetchSponsorshipRequest })
  try {
    const signed = await f.result
    expect(signed.signature).toBe("0x1234")
    // The local chain has no Slice ID paymaster: nothing goes to the route.
    expect(fetchSponsorshipRequest).not.toHaveBeenCalled()
    expect(f.paymasterAnswers).toEqual([
      expect.objectContaining({
        id: `0x${"cd".repeat(16)}`,
        nonce: f.received[0]?.nonce,
        status: 403,
        type: "slice-wallet:paymaster-response",
        version: 1
      })
    ])
  } finally {
    f.close()
  }
})

test("without a frame in the app's page, the hosted dialog stays hidden unless Slice ID reveals it", async () => {
  const f = setup("valid", { inline: false })
  try {
    // Slice ID's own dialog, never the embedded checkout frame.
    expect(f.iframe.src).toContain("/dialog/root?")
    expect(f.iframe.src).not.toContain("checkoutFrame")
    const signed = await f.result
    expect(f.received).toHaveLength(1)
    expect(f.received[0].surface).toBeUndefined()
    expect(signed.signature).toBe("0x1234")
    // A checkout approved without review shows nothing behind its passkey.
    expect(f.visibility).not.toContain("visible")
  } finally {
    f.close()
  }
})

test("Slice ID reveals the hosted dialog for a checkout it reviews", async () => {
  const f = setup("valid", { inline: false, reveal: true })
  try {
    const signed = await f.result
    expect(f.received[0].surface).toBeUndefined()
    expect(f.visibility).toContain("visible")
    expect(signed.signature).toBe("0x1234")
  } finally {
    f.close()
  }
})

test("returns the payment Slice ID signed with the account's key last, with its validity", async () => {
  const f = setup("keyed")
  try {
    const signed = await f.result
    // The reviewed payment was prepared first; the keyed one replaced it.
    expect(signed.userOperation).toEqual(f.keyedOperation)
    expect(signed.validUntil).toBe(1_900_000_000)
    expect(signed.hash).toBe(
      assertSliceWalletPreparedCheckout(f.received[0], f.keyedOperation)
    )
    expect(f.received[0].fasterCheckout).toBeUndefined()
  } finally {
    f.close()
  }
})

test.each(["missing", "nonce", "hash"] as const)(
  "rejects %s preparation/signature binding",
  async (mode) => {
    const f = setup(mode)
    try {
      await expect(f.result).rejects.toThrow()
    } finally {
      f.close()
    }
  }
)

test("uses an explicit popup continuation with the same calls when embedded WebAuthn is blocked", async () => {
  const f = setup("popup")
  try {
    await new Promise<void>((resolve) => {
      const unsubscribe = f.broker.subscribe((pending) => {
        if (pending) {
          unsubscribe()
          resolve()
        }
      })
    })
    expect(f.window.open).not.toHaveBeenCalled()
    expect(f.broker.getPending()?.reason).toBe("capability_unsupported")
    const continuation = f.broker.continueInPopup()
    expect(f.broker.getActivePopup?.()?.kind).toBe("checkout")
    await continuation
    const signed = await f.result
    expect(f.window.open).toHaveBeenCalledTimes(1)
    expect(f.received).toHaveLength(2)
    expect(f.received[1]).toEqual({ ...f.received[0], surface: undefined })
    expect(signed.userOperation).toEqual(f.userOperation)
    expect(f.broker.getActivePopup?.()).toBeNull()
  } finally {
    f.close()
  }
})

/** Waits for the broker to hold a pending ceremony. */
const pendingOf = (
  broker: ReturnType<typeof createSliceWalletCeremonyBroker>
) =>
  new Promise<void>((resolve) => {
    if (broker.getPending() !== null) return resolve()
    const unsubscribe = broker.subscribe((pending) => {
      if (pending) {
        unsubscribe()
        resolve()
      }
    })
  })

test("pays with the passkey in the frame, offering no Faster checkout, where the browser blocks the window a key needs", async () => {
  const f = setup("popup", {
    fasterCheckout: { enabled: true },
    popupBlocked: true
  })
  try {
    await pendingOf(f.broker)
    expect(f.broker.getPending()?.reason).toBe("capability_unsupported")
    await f.broker.continueInPopup()
    const signed = await f.result
    expect(f.window.open).toHaveBeenCalledTimes(1)
    // The same payment again in the frame, without the offer.
    expect(f.received).toHaveLength(2)
    expect(f.received[0]?.fasterCheckout).toEqual({ enabled: true })
    expect(f.received[1]?.fasterCheckout).toBeUndefined()
    expect(f.received[1]?.calls).toEqual(f.received[0]?.calls)
    expect(signed.userOperation).toEqual(f.userOperation)
  } finally {
    f.close()
  }
})

test.each([
  ["no Faster checkout offered", {}],
  [
    "another reason for the window",
    {
      fasterCheckout: { enabled: true },
      popupReason: "visibility_unstable"
    }
  ]
] as const)(
  "still needs the window where it is blocked, with %s",
  async (_, options) => {
    const f = setup("popup", { ...options, popupBlocked: true })
    try {
      await pendingOf(f.broker)
      await f.broker.continueInPopup().catch(() => undefined)
      // The blocked window is asked for again; nothing is paid in the frame.
      await pendingOf(f.broker)
      expect(f.broker.getPending()?.reason).toBe("popup_blocked")
      expect(f.window.open).toHaveBeenCalledTimes(1)
      expect(f.received).toHaveLength(1)
    } finally {
      f.close()
      await f.result.catch(() => undefined)
    }
  }
)
