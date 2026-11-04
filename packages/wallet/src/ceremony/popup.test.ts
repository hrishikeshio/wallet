import { describe, expect, it, mock, spyOn } from "bun:test"
import {
  sliceWalletBrokerRequiredDialogRoutes,
  sliceWalletDialogCeremonyRoutes
} from "../ceremonyRoutes"
import type { SliceWalletProtocolValue } from "../protocol/index"
import { SliceWalletUserGestureRequiredError } from "./broker"
import {
  openSliceWalletCeremonyChannel,
  resolveSliceWalletCeremonyMode,
  runSliceWalletCeremonyAttempt,
  SliceWalletCeremonyUnboundError,
  waitForSliceWalletCeremonyMessage
} from "./popup"

const createSurface = () => {
  let closed = false
  const source = Object.create(null) as WindowProxy
  const surface = {
    close: mock(() => {
      closed = true
    }),
    get closed() {
      return closed
    },
    postMessage: mock(() => undefined),
    reveal: mock(() => undefined),
    source
  }

  return { close: surface.close, surface }
}

describe("waitForSliceWalletCeremonyMessage", () => {
  it("a retained window stays open, then ends its channel once closed", async () => {
    const channel = new MessageChannel()
    let closed = false
    const close = mock(() => {
      closed = true
    })
    const surface = {
      close,
      get closed() {
        return closed
      },
      postMessage: mock(() => undefined),
      reveal: mock(() => undefined),
      source: Object.create(null) as WindowProxy
    }
    channel.port1.start()
    const closePort = spyOn(channel.port1, "close")
    const result = waitForSliceWalletCeremonyMessage({
      parse: (value) => value,
      port: channel.port1,
      retainSurface: () => true,
      surface
    })
    channel.port2.postMessage({ type: "slice-wallet:test", version: 1 })
    await expect(result).resolves.toEqual({
      type: "slice-wallet:test",
      version: 1
    })
    expect(close).not.toHaveBeenCalled()
    expect(closePort).not.toHaveBeenCalled()
    closed = true
    await new Promise((resolve) => setTimeout(resolve, 150))
    expect(closePort).toHaveBeenCalledTimes(1)
    expect(close).not.toHaveBeenCalled()
    channel.port2.close()
  })

  for (const alreadyAborted of [false, true])
    it(`aborting closes an opened ceremony and ignores late approval (already aborted: ${alreadyAborted})`, async () => {
      const channel = new MessageChannel()
      const { close, surface } = createSurface()
      const controller = new AbortController()
      const parse = mock((value: SliceWalletProtocolValue) => value)
      if (alreadyAborted) controller.abort()
      channel.port1.start()
      const result = waitForSliceWalletCeremonyMessage({
        parse,
        port: channel.port1,
        surface,
        signal: controller.signal
      })
      controller.abort()
      channel.port2.postMessage({ type: "late-approval", version: 1 })
      await expect(result).rejects.toThrow("User rejected the request")
      expect(close).toHaveBeenCalledTimes(1)
      expect(parse).not.toHaveBeenCalled()
      channel.port2.close()
    })
  for (const closedByHost of [false, true])
    it(`handles a queued popup response after ${closedByHost ? "host dismissal" : "self closure"}`, async () => {
      const channel = new MessageChannel()
      const { surface } = createSurface()
      const popup = { ...surface, closed: true, closedByHost }
      channel.port1.start()
      const response = { type: "slice-wallet:test", version: 1 }
      const result = waitForSliceWalletCeremonyMessage({
        parse: (value) => value,
        port: channel.port1,
        surface: popup
      })
      channel.port2.postMessage(response)
      if (closedByHost)
        await expect(result).rejects.toThrow("User rejected the request")
      else await expect(result).resolves.toEqual(response)
      channel.port2.close()
    })
  it("ignores late approval while the closed surface is still fading out", async () => {
    const channel = new MessageChannel()
    const { close, surface } = createSurface()
    channel.port1.start()
    const parse = mock((value: SliceWalletProtocolValue) => value)
    const result = waitForSliceWalletCeremonyMessage({
      parse,
      port: channel.port1,
      surface
    })
    close()
    channel.port2.postMessage({ type: "late-approval", version: 1 })
    await expect(result).rejects.toThrow("User rejected the request")
    expect(parse).not.toHaveBeenCalled()
    channel.port2.close()
  })
  it("rejects immediately when the user closes the ceremony", async () => {
    const channel = new MessageChannel()
    const { close, surface } = createSurface()
    channel.port1.start()

    const result = waitForSliceWalletCeremonyMessage({
      parse: (value) => value,
      port: channel.port1,
      surface,
      timeoutMs: 5_000
    })

    close()

    await expect(result).rejects.toThrow("User rejected the request")
    channel.port2.close()
  })

  it("still resolves a valid ceremony response", async () => {
    const channel = new MessageChannel()
    const { close, surface } = createSurface()
    const response = {
      type: "slice-wallet:test",
      version: 1
    } satisfies SliceWalletProtocolValue
    channel.port1.start()

    const result = waitForSliceWalletCeremonyMessage({
      parse: (value) => value,
      port: channel.port1,
      surface,
      timeoutMs: 5_000
    })
    channel.port2.postMessage(response)

    await expect(result).resolves.toEqual(response)
    expect(close).toHaveBeenCalledTimes(1)
    channel.port2.close()
  })

  it("consumes an intermediate reveal without closing the ceremony", async () => {
    const channel = new MessageChannel()
    const { close, surface } = createSurface()
    const finalResponse = {
      type: "slice-wallet:complete",
      version: 1
    } satisfies SliceWalletProtocolValue
    channel.port1.start()

    const result = waitForSliceWalletCeremonyMessage({
      handleIntermediateMessage: (value) => {
        if (
          typeof value !== "object" ||
          value === null ||
          !("type" in value) ||
          value.type !== "slice-wallet:reveal"
        ) {
          return false
        }
        surface.reveal()
        return true
      },
      parse: (value) => value,
      port: channel.port1,
      surface,
      timeoutMs: 5_000
    })
    channel.port2.postMessage({
      type: "slice-wallet:reveal",
      version: 1
    })
    await Bun.sleep(0)
    expect(surface.reveal).toHaveBeenCalledTimes(1)
    expect(close).not.toHaveBeenCalled()

    channel.port2.postMessage(finalResponse)
    await expect(result).resolves.toEqual(finalResponse)
    expect(close).toHaveBeenCalledTimes(1)
    channel.port2.close()
  })

  it("rejects as unbound, closing the surface, when its document loses the binding", async () => {
    const channel = new MessageChannel()
    const { close, surface } = createSurface()
    const binding = new AbortController()
    channel.port1.start()
    const parse = mock((value: SliceWalletProtocolValue) => value)
    const result = waitForSliceWalletCeremonyMessage({
      parse,
      port: channel.port1,
      surface: { ...surface, unbound: binding.signal }
    })
    binding.abort()
    channel.port2.postMessage({ type: "late-approval", version: 1 })
    await expect(result).rejects.toBeInstanceOf(SliceWalletCeremonyUnboundError)
    expect(close).toHaveBeenCalledTimes(1)
    expect(parse).not.toHaveBeenCalled()
    channel.port2.close()
  })

  it("waits without a deadline when timeoutMs is omitted", async () => {
    const channel = new MessageChannel()
    const { surface } = createSurface()
    const response = {
      type: "slice-wallet:no-timeout",
      version: 1
    } satisfies SliceWalletProtocolValue
    channel.port1.start()

    const result = waitForSliceWalletCeremonyMessage({
      parse: (value) => value,
      port: channel.port1,
      surface
    })
    channel.port2.postMessage(response)

    await expect(result).resolves.toEqual(response)
    channel.port2.close()
  })
})

describe("openSliceWalletCeremonyChannel", () => {
  it.each([
    "https://evil.example/ceremony/connect",
    "//evil.example/ceremony/connect"
  ])("keeps the ceremony path %s on Slice ID", (path) => {
    expect(() =>
      openSliceWalletCeremonyChannel({
        nonce: `0x${"11".repeat(32)}`,
        path,
        window: Object.create(null) as Window
      })
    ).toThrow("Slice Wallet ceremony paths must stay on Slice ID.")
  })

  it("opens and pins Slice ID's origin when the ceremony starts", async () => {
    const serviceOriginsHook = Symbol.for("slice.serviceOrigins")
    const harnessOrigin = "https://localhost:3443"
    const location = { href: "about:blank" }
    const popup = Object.assign(Object.create(null) as WindowProxy, {
      close: mock(() => undefined),
      closed: false,
      location,
      postMessage: mock(() => undefined)
    })
    const listeners = new Set<(event: MessageEvent) => void>()
    const window = Object.assign(Object.create(null) as Window, {
      addEventListener: ((
        _type: string,
        listener: (event: MessageEvent) => void
      ) => listeners.add(listener)) as Window["addEventListener"],
      matchMedia: () => ({ matches: false }),
      open: () => popup,
      removeEventListener: ((
        _type: string,
        listener: (event: MessageEvent) => void
      ) => listeners.delete(listener)) as Window["removeEventListener"]
    })
    const announce = (origin: string) => {
      for (const listener of [...listeners])
        listener(
          Object.assign(Object.create(null) as MessageEvent, {
            data: { type: "slice-wallet:ceremony-ready", version: 1 },
            origin,
            source: popup
          })
        )
    }
    Reflect.set(globalThis, serviceOriginsHook, { id: harnessOrigin })
    try {
      const opened = openSliceWalletCeremonyChannel({
        nonce: `0x${"11".repeat(32)}`,
        path: "/ceremony/connect",
        readyTimeoutMs: 100,
        window
      })
      expect(location.href).toMatch(
        /^https:\/\/localhost:3443\/ceremony\/connect#nonce=/
      )
      // Production Slice ID is another origin for this harness.
      announce("https://id.slice.so")
      expect(popup.postMessage).not.toHaveBeenCalled()
      announce(harnessOrigin)
      const channel = await opened
      expect(popup.postMessage).toHaveBeenCalledWith(
        expect.objectContaining({ type: "slice-wallet:ceremony-connect" }),
        harnessOrigin,
        expect.any(Array)
      )
      channel.port.close()
      channel.surface.close()
    } finally {
      Reflect.deleteProperty(globalThis, serviceOriginsHook)
    }
  })

  it("keeps the direct public opener enforcing broker-required routes", async () => {
    const location = { href: "about:blank" }
    const popup = Object.assign(Object.create(null) as WindowProxy, {
      close: mock(() => undefined),
      closed: false,
      location,
      postMessage: mock(() => undefined)
    })
    const open = mock(() => popup)
    let onMessage:
      | ((event: MessageEvent<SliceWalletProtocolValue>) => void)
      | null = null
    const window = Object.assign(Object.create(null) as Window, {
      addEventListener: ((_type: "message", listener: typeof onMessage) => {
        onMessage = listener
      }) as Window["addEventListener"],
      isSecureContext: true,
      location: { hostname: "shop.slice.so", protocol: "https:" },
      matchMedia: () => ({ matches: false }),
      navigator: { userAgent: "Mozilla/5.0 Chrome/140.0 Safari/537.36" },
      open,
      removeEventListener: ((_type: "message", listener: typeof onMessage) => {
        if (onMessage === listener) onMessage = null
      }) as Window["removeEventListener"]
    })

    const channelPromise = openSliceWalletCeremonyChannel({
      document: Object.create(null) as Document,
      mode: "iframe",
      nonce: `0x${"11".repeat(32)}`,
      path: "/ceremony/recovery",
      readyTimeoutMs: 100,
      window
    })
    queueMicrotask(() => {
      const readyEvent = Object.assign(
        Object.create(null) as MessageEvent<SliceWalletProtocolValue>,
        {
          data: {
            type: "slice-wallet:ceremony-ready",
            version: 1
          } satisfies SliceWalletProtocolValue,
          origin: "https://id.slice.so",
          source: popup
        }
      )
      onMessage?.(readyEvent)
    })

    const channel = await channelPromise

    expect(open).toHaveBeenCalledWith(
      "",
      "slice-wallet-ceremony",
      "popup,width=760,height=800"
    )
    expect(location.href).toMatch(
      /^https:\/\/id\.slice\.so\/ceremony\/recovery#nonce=/
    )
    channel.port.close()
    channel.surface.close()
  })

  it("creates the iframe surface with the complete capability boundary", async () => {
    const source = Object.assign(Object.create(null) as WindowProxy, {
      postMessage: mock(() => undefined)
    })
    const sandboxTokens: string[] = []
    const iframe = Object.assign(Object.create(null) as HTMLIFrameElement, {
      allow: "",
      contentWindow: source,
      referrerPolicy: "",
      sandbox: {
        add: (...tokens: string[]) => sandboxTokens.push(...tokens)
      },
      src: "",
      style: {},
      title: ""
    })
    const backdrop = Object.assign(Object.create(null) as HTMLDivElement, {
      dataset: {},
      style: {}
    })
    const dialog = Object.assign(Object.create(null) as HTMLDialogElement, {
      showModal: mock(() => undefined),
      close: mock(() => undefined),
      addEventListener: mock(() => undefined),
      appendChild: mock(() => iframe),
      dataset: {},
      remove: mock(() => undefined),
      setAttribute: mock(() => undefined),
      style: {}
    })
    let iframeVisibilityAtMount: string | undefined
    const appendChild = mock(() => {
      iframeVisibilityAtMount = iframe.style.visibility
      return dialog
    })
    const document = Object.assign(Object.create(null) as Document, {
      body: { appendChild },
      querySelector: () => dialog,
      createElement: ((tagName: string) =>
        tagName === "iframe"
          ? iframe
          : tagName === "style"
            ? { textContent: "" }
            : tagName === "dialog"
              ? dialog
              : backdrop) as Document["createElement"]
    })
    let onMessage:
      | ((event: MessageEvent<SliceWalletProtocolValue>) => void)
      | null = null
    const window = Object.assign(Object.create(null) as Window, {
      addEventListener: ((type: string, listener: EventListener) => {
        if (type === "message") {
          onMessage = listener as (
            event: MessageEvent<SliceWalletProtocolValue>
          ) => void
        }
      }) as Window["addEventListener"],
      isSecureContext: true,
      location: { hostname: "shop.slice.so", protocol: "https:" },
      navigator: { userAgent: "Mozilla/5.0 Chrome/140.0 Safari/537.36" },
      removeEventListener: mock(() => undefined)
    })
    const nonce = `0x${"22".repeat(32)}` as const

    const channelPromise = openSliceWalletCeremonyChannel({
      document,
      extensionRoute: {
        channel: "chromium-extension",
        id: "connection-1",
        origin: "http://localhost:3001",
        version: 1
      },
      mode: "iframe",
      nonce,
      path: "/ceremony/grant",
      readyTimeoutMs: 100,
      window
    })
    queueMicrotask(() =>
      onMessage?.(
        Object.assign(
          Object.create(null) as MessageEvent<SliceWalletProtocolValue>,
          {
            data: {
              type: "slice-wallet:ceremony-ready",
              version: 1
            } satisfies SliceWalletProtocolValue,
            origin: "https://id.slice.so",
            source
          }
        )
      )
    )

    const channel = await channelPromise

    expect(sandboxTokens).toEqual([
      "allow-downloads",
      "allow-forms",
      "allow-popups",
      "allow-popups-to-escape-sandbox",
      "allow-same-origin",
      "allow-scripts",
      "allow-storage-access-by-user-activation"
    ])
    expect(iframe.referrerPolicy).toBe("no-referrer")
    expect(iframe.allow).toBe(
      "publickey-credentials-create https://id.slice.so; clipboard-write https://id.slice.so; publickey-credentials-get https://id.slice.so"
    )
    expect(iframe.src).toContain("/dialog/grant")
    const ceremonyUrl = new URL(iframe.src)
    expect(ceremonyUrl.searchParams.has("nonce")).toBe(false)
    expect(new URLSearchParams(ceremonyUrl.hash.slice(1)).get("nonce")).toBe(
      nonce
    )
    expect(iframeVisibilityAtMount).toBe("hidden")
    expect(iframe.style.colorScheme).toBe("light")
    expect(iframe.style.visibility).toBe("visible")
    expect(dialog.style.pointerEvents).toBe("auto")
    expect(backdrop.style.backdropFilter).toBe("blur(4px)")
    expect(backdrop.style.transition).toBe(
      "backdrop-filter 250ms linear(0, 0.062 5%, 0.191 10%, 0.338 15%, 0.475 20%, 0.692 30%, 0.829 40%, 0.908 50%, 0.952 60%, 0.976 70%, 0.988 80%, 0.995 90%, 1 100%)"
    )
    expect(iframe.style.pointerEvents).toBe("auto")
    expect(dialog.style.zIndex).toBe("2147483647")
    expect(dialog.showModal).toHaveBeenCalledTimes(1)
    expect(appendChild).toHaveBeenCalledTimes(1)
    expect(source.postMessage).toHaveBeenCalledWith(
      {
        extensionRoute: {
          channel: "chromium-extension",
          id: "connection-1",
          origin: "http://localhost:3001",
          version: 1
        },
        nonce,
        type: "slice-wallet:ceremony-connect",
        version: 1
      },
      "https://id.slice.so",
      [expect.any(MessagePort)]
    )
    channel.port.close()
    channel.surface.close()
    expect(channel.surface.closed).toBe(true)
    expect(dialog.inert).toBe(true)
    expect(backdrop.style.backdropFilter).toBe("blur(0px)")
    expect(backdrop.style.transitionDuration).toBe("250ms")
    expect(dialog.setAttribute).toHaveBeenCalledWith("aria-hidden", "true")
    expect(source.postMessage).toHaveBeenLastCalledWith(
      {
        type: "slice-wallet:surface-motion",
        version: 1,
        nonce,
        state: "closed"
      },
      "https://id.slice.so"
    )
    expect(dialog.remove).not.toHaveBeenCalled()
    await Bun.sleep(200)
    expect(dialog.remove).not.toHaveBeenCalled()
    await Bun.sleep(80)
    expect(dialog.remove).toHaveBeenCalledTimes(1)
  })

  it("classifies only iframe readiness timeouts as unstable visibility", async () => {
    const popup = Object.assign(Object.create(null) as WindowProxy, {
      close: mock(() => undefined),
      closed: false,
      location: { href: "about:blank" },
      postMessage: mock(() => undefined)
    })
    const popupWindow = Object.assign(Object.create(null) as Window, {
      addEventListener: mock(() => undefined),
      matchMedia: () => ({ matches: false }),
      navigator: { userAgent: "Mozilla/5.0 Chrome/140.0 Safari/537.36" },
      open: () => popup,
      removeEventListener: mock(() => undefined)
    })
    await expect(
      openSliceWalletCeremonyChannel({
        nonce: `0x${"33".repeat(32)}`,
        path: "/ceremony/root",
        readyTimeoutMs: 1,
        window: popupWindow
      })
    ).rejects.toThrow("bridge timed out")

    const iframe = Object.assign(Object.create(null) as HTMLIFrameElement, {
      contentWindow: Object.assign(Object.create(null) as WindowProxy, {
        postMessage: mock(() => undefined)
      }),
      sandbox: { add: () => undefined },
      style: {}
    })
    const backdrop = Object.assign(Object.create(null) as HTMLDivElement, {
      dataset: {},
      style: {}
    })
    const dialog = Object.assign(Object.create(null) as HTMLDialogElement, {
      showModal: () => undefined,
      close: () => undefined,
      addEventListener: () => undefined,
      appendChild: () => iframe,
      dataset: {},
      remove: () => undefined,
      setAttribute: () => undefined,
      style: {}
    })
    let createdRoot = false
    const document = Object.assign(Object.create(null) as Document, {
      body: { appendChild: () => dialog },
      querySelector: () => null,
      createElement: ((tagName: string) => {
        if (tagName === "iframe") return iframe
        if (tagName === "div" && !createdRoot) {
          createdRoot = true
          return dialog
        }
        return backdrop
      }) as Document["createElement"]
    })
    const iframeWindow = Object.assign(Object.create(null) as Window, {
      addEventListener: mock(() => undefined),
      isSecureContext: true,
      location: { hostname: "shop.slice.so", protocol: "https:" },
      navigator: { userAgent: "Mozilla/5.0 Chrome/140.0 Safari/537.36" },
      removeEventListener: mock(() => undefined)
    })
    const error = await openSliceWalletCeremonyChannel({
      document,
      mode: "iframe",
      nonce: `0x${"44".repeat(32)}`,
      path: "/ceremony/root",
      readyTimeoutMs: 1,
      window: iframeWindow
    }).catch((error: Error) => error)
    expect(error).toBeInstanceOf(SliceWalletUserGestureRequiredError)
    expect((error as SliceWalletUserGestureRequiredError).reason).toBe(
      "visibility_unstable"
    )
  })
})

describe("ceremony binding", () => {
  const origin = "https://id.slice.so"
  const ready = { type: "slice-wallet:ceremony-ready", version: 1 }
  const openPopupChannel = async () => {
    const listeners = new Set<(event: MessageEvent) => void>()
    const popup = Object.assign(Object.create(null) as WindowProxy, {
      close: mock(() => {
        Object.assign(popup, { closed: true })
      }),
      closed: false,
      location: { href: "about:blank" },
      postMessage: mock(() => undefined)
    })
    const window = Object.assign(Object.create(null) as Window, {
      addEventListener: ((
        _type: string,
        listener: (event: MessageEvent) => void
      ) => listeners.add(listener)) as Window["addEventListener"],
      matchMedia: () => ({ matches: false }),
      navigator: { userAgent: "Mozilla/5.0 Chrome/140.0 Safari/537.36" },
      open: () => popup,
      removeEventListener: ((
        _type: string,
        listener: (event: MessageEvent) => void
      ) => listeners.delete(listener)) as Window["removeEventListener"]
    })
    const announce = (event: Partial<MessageEvent> = {}) => {
      for (const listener of [...listeners])
        listener({
          data: ready,
          origin,
          source: popup,
          ...event
        } as MessageEvent)
    }
    const opened = openSliceWalletCeremonyChannel({
      nonce: `0x${"55".repeat(32)}`,
      path: "/ceremony/connect",
      window
    })
    announce()
    const channel = await opened
    return { announce, channel, listeners, popup }
  }

  it("unbinds a surface whose document announces readiness again", async () => {
    const { announce, channel, listeners, popup } = await openPopupChannel()
    expect(popup.postMessage).toHaveBeenCalledTimes(1)
    expect(channel.surface.unbound?.aborted).toBe(false)
    // Another window's readiness, or another origin's, is not this document's.
    announce({ source: Object.create(null) as WindowProxy })
    announce({ origin: "https://evil.example" })
    expect(channel.surface.unbound?.aborted).toBe(false)
    announce()
    expect(channel.surface.unbound?.aborted).toBe(true)
    expect(listeners.size).toBe(0)
    // Never answered: the owner restarts the ceremony on a fresh surface.
    expect(popup.postMessage).toHaveBeenCalledTimes(1)
    channel.port.close()
  })

  it("stops watching a closed surface", async () => {
    const { announce, channel, listeners } = await openPopupChannel()
    channel.surface.close()
    announce()
    expect(channel.surface.unbound?.aborted).toBe(false)
    expect(listeners.size).toBe(0)
    channel.port.close()
  })

  it("restarts an unbound attempt, up to a limit, and passes other failures through", async () => {
    const unbound = mock(async (): Promise<string> => {
      throw new SliceWalletCeremonyUnboundError()
    })
    await expect(runSliceWalletCeremonyAttempt(unbound)).rejects.toBeInstanceOf(
      SliceWalletCeremonyUnboundError
    )
    expect(unbound).toHaveBeenCalledTimes(3)

    let attempts = 0
    await expect(
      runSliceWalletCeremonyAttempt(async () => {
        attempts += 1
        if (attempts === 1) throw new SliceWalletCeremonyUnboundError()
        return "connected"
      })
    ).resolves.toBe("connected")
    expect(attempts).toBe(2)

    const failed = mock(async (): Promise<string> => {
      throw new Error("Rejected.")
    })
    await expect(runSliceWalletCeremonyAttempt(failed)).rejects.toThrow(
      "Rejected."
    )
    expect(failed).toHaveBeenCalledTimes(1)
  })
})

describe("resolveSliceWalletCeremonyMode", () => {
  it("uses the shared route contract and rejects unknown or handoff routes", () => {
    const window = Object.assign(Object.create(null) as Window, {
      isSecureContext: true,
      location: { hostname: "shop.slice.so", protocol: "https:" },
      navigator: { userAgent: "Mozilla/5.0 Chrome/140.0 Safari/537.36" }
    })
    const brokerRequired = new Set<string>(
      sliceWalletBrokerRequiredDialogRoutes
    )
    for (const route of sliceWalletDialogCeremonyRoutes) {
      expect(
        resolveSliceWalletCeremonyMode({
          brokerAvailable: true,
          document: Object.create(null) as Document,
          mode: "iframe",
          path: `/ceremony/${route}`,
          window
        })
      ).toBe("iframe")
      if (brokerRequired.has(route)) {
        expect(
          resolveSliceWalletCeremonyMode({
            document: Object.create(null) as Document,
            mode: "iframe",
            path: `/ceremony/${route}`,
            window
          })
        ).toBe("popup")
      }
    }
    for (const route of ["device-handoff", "unknown"]) {
      expect(
        resolveSliceWalletCeremonyMode({
          brokerAvailable: true,
          document: Object.create(null) as Document,
          mode: "iframe",
          path: `/ceremony/${route}`,
          window
        })
      ).toBe("popup")
    }
  })

  it("never embeds without a document and lets explicit iframe override Safari", () => {
    const window = Object.assign(Object.create(null) as Window, {
      isSecureContext: false,
      location: { hostname: "shop.slice.so", protocol: "https:" },
      navigator: {
        userAgent:
          "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Version/18.5 Safari/605.1.15"
      }
    })
    expect(
      resolveSliceWalletCeremonyMode({
        brokerAvailable: true,
        mode: "iframe",
        path: "/ceremony/connect",
        window
      })
    ).toBe("popup")
    expect(
      resolveSliceWalletCeremonyMode({
        brokerAvailable: true,
        document: Object.create(null) as Document,
        mode: "iframe",
        path: "/ceremony/connect",
        window
      })
    ).toBe("iframe")
  })

  it("allows contracted non-grant routes in the iframe tray", () => {
    const window = Object.assign(Object.create(null) as Window, {
      isSecureContext: true,
      location: { hostname: "shop.slice.so", protocol: "https:" },
      navigator: { userAgent: "Mozilla/5.0 Chrome/140.0 Safari/537.36" }
    })

    expect(
      resolveSliceWalletCeremonyMode({
        document: Object.create(null) as Document,
        mode: "iframe",
        path: "/ceremony/root",
        window
      })
    ).toBe("iframe")
    expect(
      resolveSliceWalletCeremonyMode({
        document: Object.create(null) as Document,
        mode: "iframe",
        path: "/ceremony/connect",
        window
      })
    ).toBe("iframe")
  })

  it("uses the iframe tray on supported secure browsers", () => {
    const window = Object.assign(Object.create(null) as Window, {
      isSecureContext: true,
      location: { hostname: "shop.slice.so", protocol: "https:" },
      navigator: { userAgent: "Mozilla/5.0 Chrome/140.0 Safari/537.36" }
    })

    expect(
      resolveSliceWalletCeremonyMode({
        document: Object.create(null) as Document,
        mode: "auto",
        window
      })
    ).toBe("iframe")
  })

  it("uses a top-level surface on Safari", () => {
    const window = Object.assign(Object.create(null) as Window, {
      isSecureContext: true,
      location: { hostname: "shop.slice.so", protocol: "https:" },
      navigator: {
        userAgent:
          "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Version/18.5 Safari/605.1.15"
      }
    })

    expect(
      resolveSliceWalletCeremonyMode({
        document: Object.create(null) as Document,
        mode: "auto",
        window
      })
    ).toBe("popup")
  })

  it("uses a top-level surface on non-loopback HTTP origins", () => {
    const window = Object.assign(Object.create(null) as Window, {
      isSecureContext: false,
      location: { hostname: "shop.example", protocol: "http:" },
      navigator: { userAgent: "Mozilla/5.0 Chrome/140.0 Safari/537.36" }
    })

    expect(
      resolveSliceWalletCeremonyMode({
        document: Object.create(null) as Document,
        mode: "iframe",
        path: "/ceremony/grant",
        window
      })
    ).toBe("popup")
  })

  it.each(["localhost", "127.0.0.1", "[::1]"])(
    "permits the iframe tray on HTTP loopback host %s",
    (hostname) => {
      const window = Object.assign(Object.create(null) as Window, {
        isSecureContext: true,
        location: { hostname, protocol: "http:" },
        navigator: { userAgent: "Mozilla/5.0 Chrome/140.0 Safari/537.36" }
      })

      expect(
        resolveSliceWalletCeremonyMode({
          document: Object.create(null) as Document,
          mode: "auto",
          path: "/ceremony/grant",
          window
        })
      ).toBe("iframe")
    }
  )

  describe("the external wallet sheet", () => {
    const path = "/ceremony/connect?chainId=8453&externalOnly=1"
    const iPhone =
      "Mozilla/5.0 (iPhone; CPU iPhone OS 18_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148"
    const firefox =
      "Mozilla/5.0 (Macintosh; Intel Mac OS X 14.5; rv:140.0) Gecko/20100101 Firefox/140.0"
    const chrome = "Mozilla/5.0 Chrome/140.0 Safari/537.36"
    class VisibleEntry {}
    Object.defineProperty(VisibleEntry.prototype, "isVisible", {
      value: false
    })
    const browser = ({
      announces = false,
      ethereum = false,
      userAgent,
      visibilityProof = false
    }: {
      announces?: boolean
      ethereum?: boolean
      userAgent: string
      visibilityProof?: boolean
    }) => {
      const window = Object.assign(new EventTarget() as Window, {
        isSecureContext: true,
        location: { hostname: "dashboard.slice.so", protocol: "https:" },
        navigator: { userAgent },
        ...(ethereum ? { ethereum: {} } : {}),
        ...(visibilityProof ? { IntersectionObserverEntry: VisibleEntry } : {})
      })
      // An EIP-6963 wallet answers the request as it is dispatched.
      if (announces)
        window.addEventListener("eip6963:requestProvider", () =>
          window.dispatchEvent(new Event("eip6963:announceProvider"))
        )
      return window
    }
    const resolve = (
      window: Window,
      mode: "auto" | "iframe" | "popup" = "auto"
    ) =>
      resolveSliceWalletCeremonyMode({
        brokerAvailable: true,
        document: Object.create(null) as Document,
        mode,
        path,
        window
      })

    it("shows in the frame inside a wallet's own browser, which opens no second window", () => {
      const wallet = browser({ ethereum: true, userAgent: iPhone })
      expect(resolve(wallet)).toBe("iframe")
      expect(resolve(wallet, "iframe")).toBe("iframe")
      expect(resolve(browser({ announces: true, userAgent: iPhone }))).toBe(
        "iframe"
      )
      // A browser that can prove the frame visible keeps the frame, gated.
      expect(
        resolve(
          browser({ ethereum: true, userAgent: iPhone, visibilityProof: true })
        )
      ).toBe("iframe")
      // The app's own choice of a window, and a page without a document, win.
      expect(resolve(wallet, "popup")).toBe("popup")
      expect(
        resolveSliceWalletCeremonyMode({ mode: "auto", path, window: wallet })
      ).toBe("popup")
    })

    it("opens its own window without a wallet where the frame can't be proven visible", () => {
      expect(resolve(browser({ userAgent: iPhone }))).toBe("popup")
      expect(resolve(browser({ userAgent: iPhone }), "iframe")).toBe("popup")
      expect(resolve(browser({ userAgent: firefox }))).toBe("popup")
      // A desktop browser with a wallet extension has a wallet on the page.
      expect(resolve(browser({ ethereum: true, userAgent: firefox }))).toBe(
        "iframe"
      )
    })

    it("follows the usual rules where the frame can be proven visible", () => {
      expect(
        resolve(browser({ userAgent: chrome, visibilityProof: true }))
      ).toBe("iframe")
      expect(
        resolve(browser({ userAgent: iPhone, visibilityProof: true }))
      ).toBe("popup")
    })

    it("leaves Slice ID's own sign-in to the usual rules", () => {
      expect(
        resolveSliceWalletCeremonyMode({
          document: Object.create(null) as Document,
          mode: "auto",
          path: "/ceremony/connect?chainId=8453",
          window: browser({ ethereum: true, userAgent: firefox })
        })
      ).toBe("iframe")
      expect(
        resolveSliceWalletCeremonyMode({
          document: Object.create(null) as Document,
          mode: "auto",
          path: "/ceremony/connect?chainId=8453",
          window: browser({ ethereum: true, userAgent: iPhone })
        })
      ).toBe("popup")
    })
  })
})
