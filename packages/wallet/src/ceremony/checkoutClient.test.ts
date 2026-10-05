import { expect, mock, test } from "bun:test"
import { zeroHash } from "viem"
import { checkoutCeremonyFixture } from "../execution/test/checkoutCeremonyFixture"
import type { SliceWalletProtocolValue } from "../protocol/index"
import { createSliceWalletCeremonyBroker } from "./broker"
import { signSliceWalletCheckout } from "./checkoutClient"
import {
  assertSliceWalletPreparedCheckout,
  parseSliceWalletCheckoutRequest
} from "./checkoutProtocol"

const setup = (mode: "valid" | "missing" | "nonce" | "hash" | "popup") => {
  const {
    request: { account, calls },
    userOperation
  } = checkoutCeremonyFixture()
  const received: ReturnType<typeof parseSliceWalletCheckoutRequest>[] = []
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
          (event: MessageEvent<SliceWalletProtocolValue>) => {
            const request = parseSliceWalletCheckoutRequest(event.data)
            received.push(request)
            if (mode === "popup" && !popup) {
              port.postMessage({
                nonce: request.nonce,
                type: "slice-wallet:popup-required",
                reason: "capability_unsupported",
                version: 1
              })
              return
            }
            if (mode !== "missing")
              port.postMessage({
                nonce: mode === "nonce" ? zeroHash : request.nonce,
                type: "slice-wallet:checkout-prepared",
                userOperation,
                version: 1
              })
            const hash = assertSliceWalletPreparedCheckout(
              request,
              userOperation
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
    }
  })
  const container = Object.assign({} as HTMLElement, {
    querySelector: () => null,
    appendChild: () => {
      ready(embedded)
      return surfaceRoot
    }
  })
  const document = Object.assign({} as Document, {
    createElement: (tag: string) => (tag === "iframe" ? iframe : surfaceRoot)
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
    idOrigin: "https://id.slice.so",
    inlineMount: { container },
    window,
    ceremonyBroker: broker
  })
  return {
    broker,
    calls,
    iframe,
    received,
    result,
    sandboxTokens,
    userOperation,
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
