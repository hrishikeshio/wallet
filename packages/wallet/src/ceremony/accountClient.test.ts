import { describe, expect, it, mock, spyOn } from "bun:test"
import type { Hex } from "viem"
import type { SliceWalletProtocolValue } from "../protocol/index"
import type {
  SliceWalletAccountSurfaceCache,
  SliceWalletCeremonyExtensionInput,
  SliceWalletCeremonySurface
} from "../types"
import { isWalletSelectionRequestedError } from "../userRejectedRequest"
import { connectSliceWalletAccount } from "./accountClient"

const account = "0x1111111111111111111111111111111111111111" as const
const credentialIdHash = `0x${"22".repeat(32)}` as const
const publicKey = `0x04${"33".repeat(64)}` as const

const createWindow = (
  respond: (
    message: SliceWalletProtocolValue,
    reply: (extension?: SliceWalletProtocolValue) => void,
    reject: () => void
  ) => void,
  onHandshake?: (
    reply: (extension?: SliceWalletProtocolValue) => void,
    post: (message: Record<string, SliceWalletProtocolValue>) => void
  ) => void
) => {
  const unloadListeners = new Set<EventListener>()
  let onWindowMessage:
    | ((event: MessageEvent<SliceWalletProtocolValue>) => void)
    | null = null
  let closed = false
  const popup = Object.assign(Object.create(null) as WindowProxy, {
    close: mock(() => {
      closed = true
    }),
    get closed() {
      return closed
    },
    location: { href: "about:blank" },
    postMessage: (
      message: SliceWalletProtocolValue,
      _targetOrigin: string,
      transfer: Transferable[]
    ) => {
      const port = transfer[0]
      if (!(port instanceof MessagePort)) {
        throw new Error("The ceremony channel is missing its message port.")
      }
      const nonce = (message as { nonce: Hex }).nonce
      const reply = (extension?: SliceWalletProtocolValue) =>
        port.postMessage({
          account,
          accountIndex: 0,
          credentialIdHash,
          name: "Personal",
          nonce,
          ...(extension === undefined ? {} : { extension }),
          type: "slice-wallet:ceremony-account",
          version: 1
        })
      const reject = () =>
        port.postMessage({
          code: "user_rejected",
          message: "User rejected the request",
          nonce,
          type: "slice-wallet:ceremony-error",
          version: 1
        })
      port.addEventListener(
        "message",
        (event: MessageEvent<SliceWalletProtocolValue>) =>
          respond(event.data, reply, reject)
      )
      port.start()
      onHandshake?.(reply, (value) => port.postMessage({ ...value, nonce }))
    }
  })
  const window = Object.assign(Object.create(null) as Window, {
    addEventListener: (type: string, listener: EventListener) => {
      if (type === "message") {
        onWindowMessage = listener as (
          event: MessageEvent<SliceWalletProtocolValue>
        ) => void
      }
      if (type === "beforeunload") unloadListeners.add(listener)
    },
    crypto: globalThis.crypto,
    location: { origin: "https://app.example" },
    matchMedia: () => ({ matches: false }),
    navigator: {
      userActivation: { isActive: true },
      userAgent: "Mozilla/5.0 Chrome/140.0 Safari/537.36"
    },
    open: mock(() => {
      queueMicrotask(() =>
        onWindowMessage?.(
          Object.assign(
            Object.create(null) as MessageEvent<SliceWalletProtocolValue>,
            {
              data: { type: "slice-wallet:ceremony-ready", version: 1 },
              origin: "https://id.slice.so",
              source: popup
            }
          )
        )
      )
      return popup
    }),
    removeEventListener: (type: string, listener: EventListener) => {
      if (type === "message" && onWindowMessage === listener) {
        onWindowMessage = null
      }
      if (type === "beforeunload") unloadListeners.delete(listener)
    }
  })
  return { popup, unloadListeners, window }
}

const settle = async (done: () => boolean) => {
  for (let turn = 0; turn < 50 && !done(); turn += 1)
    await new Promise((resolve) => setTimeout(resolve, 0))
  expect(done()).toBe(true)
}

const registryFetch = Object.assign(
  mock(
    (..._args: Parameters<typeof fetch>): ReturnType<typeof fetch> =>
      Promise.resolve(
        Response.json({
          accountAddress: account,
          accountIndex: 0,
          createdAt: new Date().toISOString(),
          credentialIdHash,
          factoryVersion: "slice-kernel-v4-ep09-r1",
          publicKey,
          recoveryGuardians: null,
          recoveryPermissionId: null,
          registrationKind: "initial"
        })
      )
  ),
  { preconnect: globalThis.fetch.preconnect }
) satisfies typeof fetch

describe("Slice wallet account ceremony leave warning", () => {
  it("asks the page before it unloads while the ceremony would lose progress, until it ends", async () => {
    let post: (message: Record<string, SliceWalletProtocolValue>) => void =
      () => {}
    let reply: () => void = () => {}
    const { unloadListeners, window } = createWindow(
      () => {},
      (answer, send) => {
        reply = answer
        post = send
      }
    )
    const warning = (active: boolean) =>
      post({
        active,
        type: "slice-wallet:ceremony-leave-warning",
        version: 1
      })
    const connected = connectSliceWalletAccount({
      chainId: 8453,
      fetch: registryFetch,
      window
    })
    await settle(() => reply !== undefined && unloadListeners.size === 0)
    await new Promise((resolve) => setTimeout(resolve, 0))
    warning(true)
    await settle(() => unloadListeners.size === 1)
    // The browser's own prompt: the listener cancels the unload.
    const [listener] = unloadListeners
    const event = new Event("beforeunload", { cancelable: true })
    listener?.(event)
    expect(event.defaultPrevented).toBe(true)
    // Repeated warnings keep one listener; the ceremony lifts it.
    warning(true)
    warning(false)
    await settle(() => unloadListeners.size === 0)
    // Ending the ceremony lifts it too.
    warning(true)
    await settle(() => unloadListeners.size === 1)
    reply()
    await connected
    expect(unloadListeners.size).toBe(0)
  })
})

describe("Slice wallet account ceremony-extension coordination", () => {
  it("does not impose a deadline on interactive account approval", async () => {
    const deadlines: { run: () => void; delay: number }[] = []
    const originalTimeout = globalThis.setTimeout
    const timer = spyOn(globalThis, "setTimeout").mockImplementation(
      new Proxy(originalTimeout, {
        apply(target, thisArg, args: Parameters<typeof setTimeout>) {
          const [run, delay, ...parameters] = args
          if (delay && delay >= 300_000) {
            deadlines.push({ run: () => run(...parameters), delay })
            return originalTimeout(() => {}, delay)
          }
          return Reflect.apply(target, thisArg, args)
        }
      })
    )
    const { window, popup } = createWindow((_message, reply) => {
      // Simulate the old deadline passing before the user finishes their backup.
      for (const deadline of deadlines)
        if (deadline.delay <= 300_001) deadline.run()
      reply()
    })
    try {
      const result = await connectSliceWalletAccount({
        chainId: 8453,
        fetch: registryFetch,
        window
      })
      expect(result.accountAddress).toBe(account)
      expect(deadlines).toEqual([])
      expect(popup.close).toHaveBeenCalledTimes(1)
    } finally {
      timer.mockRestore()
    }
  })

  it("rejects a result missing the requested extension even when it beats the signer", async () => {
    const { window, popup } = createWindow(
      () => {},
      (reply) => reply()
    )
    await expect(
      connectSliceWalletAccount({
        chainId: 8453,
        fetch: registryFetch,
        signerReady: new Promise(() => {}),
        extension: { prepared: {} },
        window
      })
    ).rejects.toThrow("extension returned no result")
    expect(popup.close).toHaveBeenCalled()
  })
  it("accepts a completed ceremony while the signer is still pending, then verifies the registry", async () => {
    let failSigner = (_error: Error) => {}
    const signerReady = new Promise<void>((_resolve, reject) => {
      failSigner = reject
    })
    const { window } = createWindow(
      () => {},
      (reply) => reply({ status: "timed_out" })
    )
    const connected = await connectSliceWalletAccount({
      chainId: 8453,
      fetch: registryFetch,
      signerReady,
      extension: { prepare: () => new Promise(() => {}) },
      timeoutMs: 1000,
      window
    })
    expect(connected.accountAddress).toBe(account)
    expect(connected.credentialIdHash).toBe(credentialIdHash)
    // The registry record, the account's name in Slice ID, and nothing else.
    expect(connected.name).toBe("Personal")
    expect(connected).not.toHaveProperty("recovery")
    failSigner(new Error("late signer failure"))
    await Promise.resolve()
  })

  it("does not bypass extension validation when the result beats the signer", async () => {
    const { window } = createWindow(
      () => {},
      (reply) => reply({ status: "granted" })
    )
    await expect(
      connectSliceWalletAccount({
        chainId: 8453,
        fetch: registryFetch,
        signerReady: new Promise(() => {}),
        timeoutMs: 1000,
        window
      })
    ).rejects.toThrow("unrequested ceremony extension")
  })
  it("opens the ceremony while the signer loads but does not enable approval yet", async () => {
    let ready = () => {}
    const signerReady = new Promise<void>((resolve) => {
      ready = resolve
    })
    const received = mock(
      (
        _message: SliceWalletProtocolValue,
        _reply: (value: SliceWalletProtocolValue) => void,
        reject: () => void
      ) => reject()
    )
    const { window, popup } = createWindow(received)
    const connection = connectSliceWalletAccount({
      chainId: 8453,
      fetch: registryFetch,
      signerReady,
      timeoutMs: 1000,
      window
    })
    void connection.catch(() => undefined)
    await new Promise((resolve) => setTimeout(resolve, 10))
    expect(window.open).toHaveBeenCalledTimes(1)
    expect(received).not.toHaveBeenCalled()
    ready()
    await expect(connection).rejects.toMatchObject({ code: 4001 })
    expect(received).toHaveBeenCalledTimes(1)
    expect(popup.close).toHaveBeenCalledTimes(1)
  })

  it("closes the visible ceremony if signer initialization fails", async () => {
    const { window, popup } = createWindow(() => {})
    const signerReady = Promise.reject(new Error("Signer failed"))
    void signerReady.catch(() => undefined)
    await expect(
      connectSliceWalletAccount({
        chainId: 8453,
        fetch: registryFetch,
        signerReady,
        timeoutMs: 1000,
        window
      })
    ).rejects.toThrow("Signer failed")
    expect(popup.close).toHaveBeenCalledTimes(1)
  })
  it("only offers wallet selection on an explicitly enabled initial connection", async () => {
    for (const options of [
      {},
      { allowWalletSelection: true },
      { allowWalletSelection: true, requestedAccount: account }
    ]) {
      const { window, popup } = createWindow((_message, _reply, reject) =>
        reject()
      )
      await expect(
        connectSliceWalletAccount({
          ...options,
          chainId: 8453,
          fetch: registryFetch,
          extension: { prepare: () => new Promise(() => undefined) },
          timeoutMs: 100,
          window
        })
      ).rejects.toMatchObject({ code: 4001 })
      // A sheet that offers another wallet may hand over to the host's list.
      for (const parameter of ["allowWalletSelection", "walletList"])
        expect(new URL(popup.location.href).searchParams.get(parameter)).toBe(
          options.allowWalletSelection && !options.requestedAccount ? "1" : null
        )
      expect(popup.close).toHaveBeenCalledTimes(1)
    }
  })

  it("rejects cancellation without waiting for extension preparation", async () => {
    const { window, popup } = createWindow((message, _reply, reject) => {
      if (
        typeof message === "object" &&
        message !== null &&
        !Array.isArray(message) &&
        (message as { status?: string }).status === "preparing"
      ) {
        reject()
      }
    })

    const connection = connectSliceWalletAccount({
      appLogo: "/brand.svg",
      chainId: 8453,
      fetch: registryFetch,
      extension: {
        prepare: () => new Promise(() => undefined)
      },
      timeoutMs: 100,
      window
    })

    await expect(connection).rejects.toMatchObject({
      code: 4001,
      message: "User rejected the request"
    })
    expect(new URL(popup.location.href).searchParams.get("appLogo")).toBe(
      "https://app.example/brand.svg"
    )
  })

  it("returns preparation_failed when preparation rejects", async () => {
    const { window } = createWindow((message, reply) => {
      if (
        typeof message === "object" &&
        message !== null &&
        !Array.isArray(message) &&
        (message as { status?: string }).status === "preparation_failed"
      ) {
        reply({ status: "preparation_failed" })
      }
    })

    const connected = await connectSliceWalletAccount({
      chainId: 8453,
      fetch: registryFetch,
      extension: {
        prepare: async () => {
          throw new Error("nonce service unavailable")
        }
      },
      timeoutMs: 100,
      window
    })

    expect(connected.extension).toEqual({ status: "preparation_failed" })
  })

  it("returns timed_out when consent preparation misses the coordinator window", async () => {
    let replied = false
    const { window } = createWindow((message, reply) => {
      if (
        !replied &&
        typeof message === "object" &&
        message !== null &&
        !Array.isArray(message) &&
        (message as { status?: string }).status === "preparing"
      ) {
        replied = true
        setTimeout(() => reply({ status: "timed_out" }), 5)
      }
    })

    const connected = await connectSliceWalletAccount({
      chainId: 8453,
      fetch: registryFetch,
      extension: {
        prepare: async () => {
          await Bun.sleep(15)
          return {
            claims: {},
            nonce: "abcdefghijklmnop",
            pendingId: "pending",
            sessionSigner: "0x4444444444444444444444444444444444444444"
          }
        }
      },
      timeoutMs: 100,
      window
    })

    expect(connected.extension).toEqual({ status: "timed_out" })
  })
})

/**
 * Slice ID's frame as the host's surface cache hands it over, already
 * prepared: `frame` is the document's end of the channel.
 */
const createFrame = (ready = true, hostModal = false) => {
  const channel = new MessageChannel()
  channel.port1.start()
  channel.port2.start()
  const received: SliceWalletProtocolValue[] = []
  channel.port2.addEventListener("message", (event) =>
    received.push(event.data)
  )
  let closed = false
  const surface = {
    close: mock(() => {
      closed = true
    }),
    get closed() {
      return closed
    },
    conceal: mock(() => {}),
    postMessage: () => {},
    reveal: mock(() => {}),
    source: Object.create(null) as WindowProxy
  } satisfies SliceWalletCeremonySurface
  const nonce = `0x${"77".repeat(32)}` as const
  const surfaceCache = {
    claim: mock(async () => ({
      nonce,
      port: channel.port1,
      prepared: true,
      ready,
      surface
    })),
    destroy: mock(() => {}),
    take: () => undefined,
    warm: async () => {}
  } satisfies SliceWalletAccountSurfaceCache
  const window = Object.assign(Object.create(null) as Window, {
    addEventListener: () => {},
    crypto: globalThis.crypto,
    location: {
      hostname: "app.example",
      origin: "https://app.example",
      protocol: "https:"
    },
    matchMedia: () => ({ matches: false }),
    navigator: { userActivation: { isActive: true } },
    removeEventListener: () => {}
  })
  const send = (message: Record<string, SliceWalletProtocolValue>) =>
    channel.port2.postMessage({ ...message, nonce, version: 1 })
  return {
    connect: (
      extension: SliceWalletCeremonyExtensionInput,
      onReady?: () => void
    ) =>
      connectSliceWalletAccount({
        allowWalletSelection: true,
        ceremonyMode: "iframe",
        chainId: 8453,
        document: {
          querySelector: (selector: string) =>
            hostModal && selector === "dialog:modal" ? ({} as Element) : null,
          querySelectorAll: () => []
        } as unknown as Document,
        extension,
        fetch: registryFetch,
        onReady,
        surfaceCache,
        window
      }),
    received,
    surfaceCache,
    reply: () =>
      send({
        account,
        accountIndex: 0,
        credentialIdHash,
        extension: { status: "granted" },
        name: "Personal",
        type: "slice-wallet:ceremony-account"
      }),
    send,
    surface
  }
}

it("reports the visible account card once even when its chooser is still loading", async () => {
  const frame = createFrame(false)
  const onReady = mock(() => {})
  const connected = frame.connect({ prepared: {} }, onReady)
  await settle(() => onReady.mock.calls.length === 1)
  frame.send({ type: "slice-wallet:ceremony-reveal" })
  frame.reply()
  expect((await connected).accountAddress).toBe(account)
  expect(onReady).toHaveBeenCalledTimes(1)
})

it("under a host modal, lets the cache match its frame instead of discarding it", async () => {
  // The cache keys each frame by whether a host modal was open when it was
  // made: one made under the modal can open above it.
  const frame = createFrame(true, true)
  const onReady = mock(() => {})
  const connected = frame.connect({ prepared: {} }, onReady)
  await settle(() => onReady.mock.calls.length === 1)
  frame.reply()
  expect((await connected).accountAddress).toBe(account)
  expect(frame.surfaceCache.claim).toHaveBeenCalledTimes(1)
  expect(frame.surfaceCache.destroy).not.toHaveBeenCalled()
})

describe("Slice wallet account ceremony wallet list in place", () => {
  const sheet = { height: 868, width: 600 }
  const list = { height: 306, width: 600 }

  it("shows the app's wallet list where the sheet was, and the sheet again on its Back", async () => {
    const frame = createFrame()
    const shown: Parameters<
      NonNullable<SliceWalletCeremonyExtensionInput["walletList"]>
    >[0][] = []
    let returned = false
    const connected = frame.connect({
      prepared: {},
      walletList: async (input) => {
        shown.push(input)
        await input.back(list)
        returned = true
      }
    })
    frame.send({ bounds: sheet, type: "slice-wallet:ceremony-wallet-list" })
    await settle(() => shown.length === 1)
    // The sheet hides as it is, and the list opens from its size.
    expect(frame.surface.conceal).toHaveBeenCalledTimes(1)
    expect(frame.surface.close).not.toHaveBeenCalled()
    expect(shown[0]?.bounds).toEqual(sheet)
    // Back: the sheet moves from the list's size, then says it may show.
    await settle(() => frame.received.length === 1)
    expect(frame.received[0]).toEqual({
      bounds: list,
      nonce: `0x${"77".repeat(32)}`,
      type: "slice-wallet:ceremony-wallet-list-back",
      version: 1
    })
    expect(returned).toBe(false)
    const revealed = frame.surface.reveal.mock.calls.length
    frame.send({ type: "slice-wallet:ceremony-reveal" })
    await settle(() => returned)
    expect(frame.surface.reveal).toHaveBeenCalledTimes(revealed + 1)
    // The same request goes on, and signs in from the sheet.
    frame.reply()
    expect((await connected).accountAddress).toBe(account)
  })

  it("ends the request as another wallet's when the list ends it", async () => {
    const frame = createFrame()
    const connected = frame.connect({
      prepared: {},
      walletList: async () => {}
    })
    frame.send({ bounds: sheet, type: "slice-wallet:ceremony-wallet-list" })
    const error = await connected.then(
      () => null,
      (reason: unknown) => reason
    )
    expect(isWalletSelectionRequestedError(error)).toBe(true)
    // The hidden sheet closes with no answer of its own.
    expect(frame.surface.close).toHaveBeenCalled()
    expect(frame.received).toEqual([])
  })

  it("closes the list when the request ends otherwise", async () => {
    const frame = createFrame()
    const app = new AbortController()
    let listSignal: AbortSignal | undefined
    const listClosed = Promise.withResolvers<void>()
    const connected = frame.connect({
      prepared: {},
      signal: app.signal,
      walletList: async ({ signal }) => {
        listSignal = signal
        await new Promise((resolve) =>
          signal.addEventListener("abort", resolve, { once: true })
        )
        listClosed.resolve()
      }
    })
    frame.send({ bounds: sheet, type: "slice-wallet:ceremony-wallet-list" })
    await settle(() => listSignal !== undefined)
    app.abort()
    await expect(connected).rejects.toMatchObject({ code: 4001 })
    await listClosed.promise
    expect(listSignal?.aborted).toBe(true)
  })

  it("ends at once where no list stands in for the sheet", async () => {
    // A window can't hide behind the list.
    const walletList = mock(async () => {})
    const { window, popup } = createWindow(
      () => {},
      (_reply, post) =>
        post({
          bounds: sheet,
          type: "slice-wallet:ceremony-wallet-list",
          version: 1
        })
    )
    const error = await connectSliceWalletAccount({
      allowWalletSelection: true,
      chainId: 8453,
      extension: { prepared: {}, walletList },
      fetch: registryFetch,
      window
    }).then(
      () => null,
      (reason: unknown) => reason
    )
    expect(isWalletSelectionRequestedError(error)).toBe(true)
    expect(walletList).not.toHaveBeenCalled()
    expect(popup.close).toHaveBeenCalled()

    // Nor does a host without one.
    const frame = createFrame()
    const connected = frame.connect({ prepared: {} })
    frame.send({ bounds: sheet, type: "slice-wallet:ceremony-wallet-list" })
    expect(
      isWalletSelectionRequestedError(
        await connected.then(
          () => null,
          (reason: unknown) => reason
        )
      )
    ).toBe(true)
    expect(frame.surface.conceal).not.toHaveBeenCalled()
  })
})
