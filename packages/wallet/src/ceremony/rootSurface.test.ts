import { afterEach, expect, jest, mock, test } from "bun:test"
import type { Address, Hex } from "viem"
import type { SliceWalletProtocolValue } from "../protocol/index"
import type { SliceWalletRootSurfaceInput } from "../types"
import { SliceWalletUserGestureRequiredError } from "./broker"
import type { openSliceWalletCeremonyChannel } from "./popup"
import { createRootSurfaceCache } from "./rootSurface"

type OpenInput = Parameters<typeof openSliceWalletCeremonyChannel>[0]

const account = "0x7100000000000000000000000000000000000001" as Address
const otherAccount = "0x7200000000000000000000000000000000000002" as Address

const surfaceFixture = () => {
  const ports = new MessageChannel()
  let closed = false
  const surface = {
    close: mock(() => {
      closed = true
    }),
    get closed() {
      return closed
    },
    postMessage: () => {},
    reveal: mock(() => {}),
    source: {} as Window
  }
  return { ports, surface }
}

const fixture = ({
  acknowledge = true,
  hostModal = false,
  open: openImplementation
}: {
  /** Slice ID answers its activation, as a live document does. */
  acknowledge?: boolean
  hostModal?: boolean
  open?: (input: OpenInput) => Promise<{
    port: MessagePort
    surface: ReturnType<typeof surfaceFixture>["surface"]
  }>
} = {}) => {
  const first = surfaceFixture()
  const listeners = new Map<string, (event?: unknown) => void>()
  const document = {
    addEventListener: (type: string, listener: (event?: unknown) => void) =>
      listeners.set(type, listener),
    querySelector: () => (hostModal ? ({} as Element) : null),
    removeEventListener: (type: string) => listeners.delete(type),
    visibilityState: "visible" as DocumentVisibilityState
  }
  const window = {
    addEventListener: (type: string, listener: (event?: unknown) => void) =>
      listeners.set(type, listener),
    crypto,
    location: { origin: "https://app.example", protocol: "https:" },
    navigator: { userAgent: "Chrome" },
    removeEventListener: (type: string) => listeners.delete(type)
  }
  const input = {
    account,
    chainId: 8453,
    document: document as unknown as Document,
    idOrigin: "https://id.slice.so",
    mode: "iframe",
    window: window as unknown as Window
  } satisfies SliceWalletRootSurfaceInput
  const open = mock(
    openImplementation ??
      (async (_input: OpenInput) => ({
        port: first.ports.port1,
        surface: first.surface
      }))
  )
  const cache = createRootSurfaceCache(open as never)
  const received: SliceWalletProtocolValue[] = []
  first.ports.port2.addEventListener("message", (event) => {
    received.push(event.data)
    const message = event.data as { nonce?: Hex; type?: string }
    if (acknowledge && message.type === "slice-wallet:ceremony-activate")
      first.ports.port2.postMessage({
        nonce: message.nonce,
        type: "slice-wallet:ceremony-activated",
        version: 1
      })
  })
  first.ports.port2.start()
  const dispose = () => {
    cache.destroy()
    first.ports.port1.close()
    first.ports.port2.close()
  }
  return {
    cache,
    dispose,
    document,
    input,
    listeners,
    open,
    ports: first.ports,
    received,
    surface: first.surface
  }
}

const settle = () => new Promise((resolve) => setTimeout(resolve, 5))

/** Settles pending promise callbacks without advancing (possibly fake) timers. */
const flush = async () => {
  for (let step = 0; step < 5; step += 1) await Promise.resolve()
}

afterEach(() => {
  jest.useRealTimers()
})

test("opens one hidden document per account and chain, activated for a single request", async () => {
  const f = fixture()
  try {
    f.cache.warm(f.input)
    f.cache.warm(f.input)
    expect(f.open).toHaveBeenCalledTimes(1)
    const opened = f.open.mock.calls[0]?.[0]
    expect(opened).toMatchObject({
      idOrigin: "https://id.slice.so",
      mode: "iframe",
      path: `/ceremony/root?account=${account}&chainId=8453`,
      prewarm: true,
      revealOnReady: false
    })
    await settle()
    // Nothing is sent before a request takes the document.
    expect(f.received).toEqual([])
    const taken = await f.cache.take(f.input)
    expect(taken?.port).toBe(f.ports.port1)
    expect(taken?.nonce).toBe(opened?.nonce as Hex)
    await settle()
    expect(f.received).toEqual([
      {
        nonce: opened?.nonce as Hex,
        type: "slice-wallet:ceremony-activate",
        version: 1
      }
    ])
    // Documents are never reused, and only Slice ID reveals one.
    expect(await f.cache.take(f.input)).toBeUndefined()
    expect(f.surface.reveal).not.toHaveBeenCalled()
    expect(f.surface.close).not.toHaveBeenCalled()
  } finally {
    f.dispose()
  }
})

test("a request for another account or chain discards the warm document", async () => {
  for (const other of [{ account: otherAccount }, { chainId: 1 }]) {
    const f = fixture()
    try {
      f.cache.warm(f.input)
      await settle()
      expect(await f.cache.take({ ...f.input, ...other })).toBeUndefined()
      expect(f.surface.close).toHaveBeenCalledTimes(1)
      expect(await f.cache.take(f.input)).toBeUndefined()
    } finally {
      f.dispose()
    }
  }
})

test("an account switch replaces the warm document", async () => {
  const second = surfaceFixture()
  second.ports.port2.addEventListener("message", (event) =>
    second.ports.port2.postMessage({
      nonce: (event.data as { nonce: Hex }).nonce,
      type: "slice-wallet:ceremony-activated",
      version: 1
    })
  )
  second.ports.port2.start()
  let opens = 0
  const f = fixture({
    open: async () => {
      opens += 1
      return opens === 1
        ? { port: f.ports.port1, surface: f.surface }
        : { port: second.ports.port1, surface: second.surface }
    }
  })
  try {
    f.cache.warm(f.input)
    await settle()
    f.cache.warm({ ...f.input, account: otherAccount })
    expect(f.surface.close).toHaveBeenCalledTimes(1)
    const taken = await f.cache.take({ ...f.input, account: otherAccount })
    expect(taken?.port).toBe(second.ports.port1)
  } finally {
    f.dispose()
    second.ports.port1.close()
    second.ports.port2.close()
  }
})

test("a request waits for a document that is still loading, up to its ready deadline", async () => {
  const loaded = Promise.withResolvers<void>()
  const f = fixture({
    open: async () => {
      await loaded.promise
      return { port: f.ports.port1, surface: f.surface }
    }
  })
  try {
    f.cache.warm(f.input)
    const taking = f.cache.take(f.input)
    await settle()
    loaded.resolve()
    expect((await taking)?.port).toBe(f.ports.port1)
    expect(f.surface.close).not.toHaveBeenCalled()
  } finally {
    f.dispose()
  }

  let signal: AbortSignal | undefined
  const g = fixture({
    open: (input) => {
      signal = input.signal
      return new Promise(() => {})
    }
  })
  try {
    g.cache.warm(g.input)
    expect(
      await g.cache.take({ ...g.input, readyTimeoutMs: 10 })
    ).toBeUndefined()
    expect(signal?.aborted).toBe(true)
  } finally {
    g.dispose()
  }
})

test("any message before activation discards the document", async () => {
  const f = fixture()
  try {
    f.cache.warm(f.input)
    await settle()
    // An old Slice ID, or one that failed, reports instead of waiting.
    f.ports.port2.postMessage({
      code: "invalid_request",
      message: "The root signature request timed out.",
      nonce: f.open.mock.calls[0]?.[0].nonce,
      type: "slice-wallet:ceremony-error",
      version: 1
    })
    await settle()
    expect(f.surface.close).toHaveBeenCalledTimes(1)
    expect(await f.cache.take(f.input)).toBeUndefined()
  } finally {
    f.dispose()
  }
})

test("a closed surface, or a host modal it would sit behind, is never handed out", async () => {
  const f = fixture()
  try {
    f.cache.warm(f.input)
    await settle()
    f.surface.close()
    expect(await f.cache.take(f.input)).toBeUndefined()
  } finally {
    f.dispose()
  }
  const g = fixture()
  try {
    g.cache.warm(g.input)
    await settle()
    // The document was created outside the top layer; a host modal opened since.
    g.document.querySelector = () => ({}) as Element
    expect(await g.cache.take(g.input)).toBeUndefined()
    expect(g.surface.close).toHaveBeenCalledTimes(1)
  } finally {
    g.dispose()
  }
})

test("popup ceremonies and hidden pages never open a speculative document", async () => {
  const f = fixture()
  try {
    const { mode: _mode, ...defaultMode } = f.input
    f.cache.warm({ ...f.input, mode: "popup" })
    // Without an explicit mode, root ceremonies default to popups.
    f.cache.warm(defaultMode)
    f.document.visibilityState = "hidden"
    f.cache.warm(f.input, { idle: true })
    await settle()
    expect(f.open).not.toHaveBeenCalled()
  } finally {
    f.dispose()
  }
})

test("an idle warm waits for an idle period and is cancelled by destroy", async () => {
  jest.useFakeTimers()
  const f = fixture()
  try {
    f.cache.warm(f.input, { idle: true })
    expect(f.open).not.toHaveBeenCalled()
    jest.advanceTimersByTime(1_000)
    expect(f.open).toHaveBeenCalledTimes(1)
    f.cache.destroy()
    f.cache.warm(f.input, { idle: true })
    f.cache.destroy()
    jest.advanceTimersByTime(1_000)
    expect(f.open).toHaveBeenCalledTimes(1)
  } finally {
    f.dispose()
  }
})

test("releases the document after 5 idle minutes, renewed by each warm", async () => {
  jest.useFakeTimers()
  const f = fixture()
  try {
    f.cache.warm(f.input)
    await flush()
    jest.advanceTimersByTime(4 * 60_000)
    f.cache.warm(f.input)
    jest.advanceTimersByTime(4 * 60_000)
    expect(f.surface.close).not.toHaveBeenCalled()
    expect(f.open).toHaveBeenCalledTimes(1)
    jest.advanceTimersByTime(60_000)
    expect(f.surface.close).toHaveBeenCalledTimes(1)
  } finally {
    f.dispose()
  }
})

test("releases the document on pagehide and after 30 hidden seconds", async () => {
  jest.useFakeTimers()
  const f = fixture()
  try {
    f.cache.warm(f.input)
    await flush()
    f.document.visibilityState = "hidden"
    f.listeners.get("visibilitychange")?.()
    jest.advanceTimersByTime(29_000)
    f.document.visibilityState = "visible"
    f.listeners.get("visibilitychange")?.()
    jest.advanceTimersByTime(60_000)
    expect(f.surface.close).not.toHaveBeenCalled()
    f.document.visibilityState = "hidden"
    f.listeners.get("visibilitychange")?.()
    jest.advanceTimersByTime(30_000)
    expect(f.surface.close).toHaveBeenCalledTimes(1)
    // Its lifecycle listeners leave with it.
    expect(f.listeners.size).toBe(0)
  } finally {
    f.dispose()
    jest.useRealTimers()
  }
  const g = fixture()
  try {
    g.cache.warm(g.input)
    await settle()
    g.listeners.get("pagehide")?.()
    expect(g.surface.close).toHaveBeenCalledTimes(1)
    expect(await g.cache.take(g.input)).toBeUndefined()
  } finally {
    g.dispose()
  }
})

test("a request whose loading dialog cannot load here fails fast to the popup", async () => {
  const unavailable = Promise.withResolvers<never>()
  const f = fixture({ open: () => unavailable.promise })
  try {
    f.cache.warm(f.input)
    const taking = f.cache.take(f.input)
    unavailable.reject(
      new SliceWalletUserGestureRequiredError("visibility_unstable")
    )
    await expect(taking).rejects.toBeInstanceOf(
      SliceWalletUserGestureRequiredError
    )
    expect(await f.cache.take(f.input)).toBeUndefined()
  } finally {
    f.dispose()
  }
})

test("a document that never answers its activation is closed, and the request opens a fresh one", async () => {
  jest.useFakeTimers()
  const f = fixture({ acknowledge: false })
  try {
    f.cache.warm(f.input)
    await flush()
    // Its handshake completed long ago: a live document would answer at once.
    jest.advanceTimersByTime(60_000)
    const taking = f.cache.take(f.input)
    await flush()
    expect(f.surface.close).not.toHaveBeenCalled()
    jest.advanceTimersByTime(1_000)
    expect(await taking).toBeUndefined()
    expect(f.surface.close).toHaveBeenCalledTimes(1)
  } finally {
    f.dispose()
  }
})

test("a document still binding its channel gets the rest of its ready window to answer", async () => {
  jest.useFakeTimers()
  const f = fixture({ acknowledge: false })
  try {
    f.cache.warm(f.input)
    await flush()
    const taking = f.cache.take(f.input)
    await flush()
    jest.advanceTimersByTime(5_000)
    expect(f.surface.close).not.toHaveBeenCalled()
    f.ports.port2.postMessage({
      nonce: f.open.mock.calls[0]?.[0].nonce,
      type: "slice-wallet:ceremony-activated",
      version: 1
    })
    jest.useRealTimers()
    expect((await taking)?.port).toBe(f.ports.port1)
    expect(f.surface.close).not.toHaveBeenCalled()
  } finally {
    f.dispose()
  }
})

test("a reloaded document is discarded as soon as it loses its binding", async () => {
  const unbound = new AbortController()
  const f = fixture({
    open: async () => ({
      port: f.ports.port1,
      surface: Object.assign(f.surface, { unbound: unbound.signal })
    })
  })
  try {
    f.cache.warm(f.input)
    await settle()
    expect(f.surface.close).not.toHaveBeenCalled()
    unbound.abort()
    expect(f.surface.close).toHaveBeenCalledTimes(1)
    expect(await f.cache.take(f.input)).toBeUndefined()
    expect(f.received).toEqual([])
  } finally {
    f.dispose()
  }
})

test("a document that loses its binding while activating is not handed out", async () => {
  const unbound = new AbortController()
  const f = fixture({
    acknowledge: false,
    open: async () => ({
      port: f.ports.port1,
      surface: Object.assign(f.surface, { unbound: unbound.signal })
    })
  })
  try {
    f.cache.warm(f.input)
    await settle()
    const taking = f.cache.take(f.input)
    await settle()
    unbound.abort()
    expect(await taking).toBeUndefined()
    expect(f.surface.close).toHaveBeenCalledTimes(1)
  } finally {
    f.dispose()
  }
})

test("an error instead of the activation answer closes the document", async () => {
  const f = fixture({ acknowledge: false })
  try {
    f.cache.warm(f.input)
    await settle()
    const nonce = f.open.mock.calls[0]?.[0].nonce
    const taking = f.cache.take(f.input)
    await settle()
    f.ports.port2.postMessage({
      code: "invalid_request",
      message: "The root ceremony received a request before activation.",
      nonce,
      type: "slice-wallet:ceremony-error",
      version: 1
    })
    expect(await taking).toBeUndefined()
    expect(f.surface.close).toHaveBeenCalledTimes(1)
  } finally {
    f.dispose()
  }
})
