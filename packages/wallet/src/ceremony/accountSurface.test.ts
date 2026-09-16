import { expect, mock, test } from "bun:test"
import { createAccountSurfaceCache } from "./accountSurface"
import type { openSliceWalletCeremonyChannel } from "./popup"

const fixture = () => {
  const ports = new MessageChannel()
  let closed = false
  const surface = {
    close: mock(() => {
      closed = true
    }),
    get closed() {
      return closed
    },
    reveal: mock(() => {}),
    postMessage: () => {},
    source: {} as Window
  }
  const input = {
    idOrigin: "https://id.slice.so",
    path: "/ceremony/connect?chainId=8453",
    mode: "iframe" as const,
    nonce: `0x${"11".repeat(32)}` as const,
    window: {
      crypto,
      location: { protocol: "https:", origin: "https://app.example" },
      navigator: { userAgent: "Chrome" }
    } as Window,
    document: {} as Document
  }
  const open = mock(
    async (_input: Parameters<typeof openSliceWalletCeremonyChannel>[0]) => ({
      port: ports.port1,
      surface
    })
  )
  const cache = createAccountSurfaceCache(open)
  const dispose = () => {
    cache.destroy()
    ports.port1.close()
    ports.port2.close()
  }
  return { cache, open, input, surface, dispose, ports }
}

test("prewarm stays hidden, reuses only its matching channel, and is consumed once", async () => {
  const f = fixture()
  try {
    await f.cache.warm(f.input)
    await f.cache.warm(f.input)
    expect(f.open).toHaveBeenCalledTimes(1)
    expect(f.surface.reveal).not.toHaveBeenCalled()
    expect(f.open.mock.calls[0]?.[0]).toMatchObject({
      prewarm: true,
      revealOnReady: false
    })
    const taken = f.cache.take(f.input)
    expect(taken?.port).toBe(f.ports.port1)
    expect(f.cache.take(f.input)).toBeUndefined()
    expect(taken?.ready).toBe(false)
    expect(f.surface.reveal).not.toHaveBeenCalled()
  } finally {
    f.dispose()
  }
})

test("a different chain or request never consumes the warmed screen", async () => {
  const f = fixture()
  try {
    const prepare = async () => ({ status: "test" })
    await f.cache.warm(f.input, { prepare })
    expect(
      f.cache.take(f.input, { prepare: async () => ({ status: "different" }) })
    ).toBeUndefined()
    expect(f.surface.close).toHaveBeenCalledTimes(1)
  } finally {
    f.dispose()
  }
  const g = fixture()
  try {
    await g.cache.warm(g.input)
    expect(
      g.cache.take({ ...g.input, path: "/ceremony/connect?chainId=1" })
    ).toBeUndefined()
    expect(g.surface.close).toHaveBeenCalledTimes(1)
  } finally {
    g.dispose()
  }
})

test("only a nonce-bound rendered message marks the surface ready", async () => {
  const f = fixture()
  try {
    await f.cache.warm(f.input)
    f.ports.port2.postMessage({
      type: "slice-wallet:ceremony-reveal",
      version: 1,
      nonce: f.open.mock.calls[0]?.[0].nonce
    })
    await new Promise((resolve) => setTimeout(resolve, 5))
    expect(f.surface.reveal).not.toHaveBeenCalled()
    expect(f.cache.take(f.input)?.ready).toBe(true)
    expect(f.surface.reveal).toHaveBeenCalledTimes(1)
  } finally {
    f.dispose()
  }
})

test("refresh replaces stale consent during prewarm rather than discarding it on click", async () => {
  const first = fixture()
  const second = fixture()
  let opens = 0
  const cache = createAccountSurfaceCache(async (input) =>
    ++opens === 1 ? first.open(input) : second.open(input)
  )
  try {
    const prepare = async () => ({ status: "first" })
    const refreshed = async () => ({ status: "refreshed" })
    await cache.warm(first.input, { prepare })
    await cache.warm(first.input, { prepare: refreshed })
    expect(first.surface.close).toHaveBeenCalledTimes(1)
    expect(second.open).toHaveBeenCalledTimes(1)
    const taken = cache.take(first.input, { prepare: refreshed })
    expect(taken?.port).toBe(second.ports.port1)
    expect(taken?.prepared).toBe(true)
    expect(second.surface.close).not.toHaveBeenCalled()
  } finally {
    cache.destroy()
    first.dispose()
    second.dispose()
  }
})

test("popup mode never opens a speculative window", async () => {
  const f = fixture()
  try {
    await f.cache.warm({ ...f.input, mode: "popup" })
    expect(f.open).not.toHaveBeenCalled()
  } finally {
    f.dispose()
  }
})

test("a hidden dialog that requests popup fallback is discarded, not reused", async () => {
  const f = fixture()
  try {
    await f.cache.warm(f.input)
    f.ports.port2.postMessage({
      type: "slice-wallet:popup-required",
      version: 1,
      nonce: f.open.mock.calls[0]?.[0].nonce,
      reason: "capability_unsupported"
    })
    await new Promise((resolve) => setTimeout(resolve, 5))
    expect(f.surface.close).toHaveBeenCalledTimes(1)
    expect(f.cache.take(f.input)).toBeUndefined()
  } finally {
    f.dispose()
  }
})

test("cleanup closes a channel that finishes opening after unmount", async () => {
  const f = fixture()
  let release = () => {}
  const wait = new Promise<void>((resolve) => {
    release = resolve
  })
  const cache = createAccountSurfaceCache(async (input) => {
    await wait
    return f.open(input)
  })
  const warming = cache.warm(f.input)
  cache.destroy()
  release()
  await warming
  expect(f.surface.close).toHaveBeenCalledTimes(1)
  expect(cache.take(f.input)).toBeUndefined()
  f.dispose()
})
