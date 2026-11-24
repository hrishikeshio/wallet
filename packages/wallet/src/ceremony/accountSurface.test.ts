import { expect, mock, test } from "bun:test"
import { createAccountSurfaceCache } from "./accountSurface"
import { SliceWalletUserGestureRequiredError } from "./broker"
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
    expect(f.surface.reveal).toHaveBeenCalledTimes(1)
    f.ports.port2.postMessage({
      type: "slice-wallet:ceremony-reveal",
      version: 1,
      nonce: taken?.nonce
    })
    await new Promise((resolve) => setTimeout(resolve, 5))
    expect(f.surface.reveal).toHaveBeenCalledTimes(1)
  } finally {
    f.dispose()
  }
})

test("a host modal opened during a claim requires a new top-layer frame", async () => {
  const f = fixture()
  const loading = Promise.withResolvers<void>()
  const cache = createAccountSurfaceCache(async (input) => {
    await loading.promise
    return f.open(input)
  })
  const querySelector = mock((): Element | null => null)
  const input = {
    ...f.input,
    document: { querySelector } as Pick<Document, "querySelector"> as Document
  }
  try {
    const warming = cache.warm(input)
    const opening = cache.claim(input)
    querySelector.mockReturnValue({} as HTMLDialogElement)
    loading.resolve()
    await warming
    expect(await opening).toBeUndefined()
    expect(querySelector).toHaveBeenCalledWith("dialog:modal")
    expect(f.surface.close).toHaveBeenCalledTimes(1)
    expect(f.surface.reveal).not.toHaveBeenCalled()
  } finally {
    cache.destroy()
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

test("an opening that waits for rendered content still shows only on its nonce-bound reveal", async () => {
  const f = fixture()
  try {
    await f.cache.warm(f.input)
    const opened = await f.cache.claim({ ...f.input, revealOnReady: false })
    expect(opened?.ready).toBe(false)
    expect(f.surface.reveal).not.toHaveBeenCalled()
    f.ports.port2.postMessage({
      type: "slice-wallet:ceremony-reveal",
      version: 1,
      nonce: opened?.nonce
    })
    await new Promise((resolve) => setTimeout(resolve, 5))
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

test("a request adopts the prewarmed document while it still loads instead of loading another", async () => {
  const f = fixture()
  let release = () => {}
  const loading = new Promise<void>((resolve) => {
    release = resolve
  })
  const cache = createAccountSurfaceCache(async (input) => {
    await loading
    return f.open(input)
  })
  try {
    const prepare = async () => ({ status: "prepared" })
    const warming = cache.warm(f.input, { prepare })
    // A synchronous take cannot wait: it still discards a loading document.
    const claimed = cache.claim(f.input, { prepare })
    expect(f.surface.reveal).not.toHaveBeenCalled()
    // Once adopted, the loading document is no longer warm for anyone else.
    expect(await cache.claim(f.input, { prepare })).toBeUndefined()
    release()
    const taken = await claimed
    await warming
    expect(f.open).toHaveBeenCalledTimes(1)
    expect(taken?.port).toBe(f.ports.port1)
    expect(taken?.nonce).toBe(f.open.mock.calls[0]?.[0].nonce)
    // The request, not the warm, delivers the preparation.
    expect(taken?.prepared).toBe(false)
    expect(f.surface.reveal).toHaveBeenCalledTimes(1)
    expect(f.surface.close).not.toHaveBeenCalled()
    const received: unknown[] = []
    f.ports.port2.onmessage = (event) => received.push(event.data)
    await new Promise((resolve) => setTimeout(resolve, 5))
    expect(received).toEqual([
      {
        type: "slice-wallet:ceremony-activate",
        version: 1,
        nonce: taken?.nonce
      }
    ])
  } finally {
    cache.destroy()
    f.dispose()
  }
})

test("a loading document adopted by a request is closed when that request is cancelled", async () => {
  const f = fixture()
  let release = () => {}
  const loading = new Promise<void>((resolve) => {
    release = resolve
  })
  const cache = createAccountSurfaceCache(async (input) => {
    await loading
    if (input.signal?.aborted) {
      f.surface.close()
      throw new Error("aborted")
    }
    return f.open(input)
  })
  try {
    const prepare = async () => ({ status: "prepared" })
    void cache.warm(f.input, { prepare }).catch(() => {})
    const controller = new AbortController()
    const claimed = cache.claim(
      { ...f.input, signal: controller.signal },
      { prepare }
    )
    controller.abort()
    release()
    expect(await claimed).toBeUndefined()
    expect(f.surface.close).toHaveBeenCalled()
  } finally {
    cache.destroy()
    f.dispose()
  }
})

test("a loading document that cannot load in a frame fails fast to the popup", async () => {
  const f = fixture()
  let fail = (_error: Error) => {}
  const loading = new Promise<never>((_resolve, reject) => {
    fail = reject
  })
  const cache = createAccountSurfaceCache(async () => loading)
  try {
    void cache.warm(f.input).catch(() => {})
    const claimed = cache.claim(f.input)
    fail(new SliceWalletUserGestureRequiredError("visibility_unstable"))
    await expect(claimed).rejects.toBeInstanceOf(
      SliceWalletUserGestureRequiredError
    )
  } finally {
    cache.destroy()
    f.dispose()
  }
})

test("a warm document that loses its binding is discarded, never handed out", async () => {
  const f = fixture()
  const binding = new AbortController()
  const cache = createAccountSurfaceCache(async (input) => ({
    ...(await f.open(input)),
    surface: Object.assign(f.surface, { unbound: binding.signal })
  }))
  try {
    await cache.warm(f.input)
    binding.abort()
    expect(f.surface.close).toHaveBeenCalledTimes(1)
    expect(cache.take(f.input)).toBeUndefined()
    expect(await cache.claim(f.input)).toBeUndefined()
  } finally {
    cache.destroy()
    f.dispose()
  }
})
