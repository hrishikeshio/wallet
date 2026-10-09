import { describe, expect, it, mock, spyOn } from "bun:test"
import type { Hex } from "viem"
import type { SliceWalletProtocolValue } from "../protocol/index"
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
          recoveryPermissionId: null,
          recoverySignerAddress: null,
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
      expect(
        new URL(popup.location.href).searchParams.get("allowWalletSelection")
      ).toBe(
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
