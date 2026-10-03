import { describe, expect, it, mock } from "bun:test"
import type { SliceWalletProtocolValue } from "../protocol/index"
import { createSliceWalletCeremonyBroker } from "./broker"
import {
  openSliceWalletCeremonyChannel,
  waitForSliceWalletCeremonyMessage
} from "./popup"

const fixture = ({
  ready = true,
  blocked = false
}: {
  ready?: boolean
  blocked?: boolean
} = {}) => {
  const broker = createSliceWalletCeremonyBroker()
  const listeners = new Set<
    (event: MessageEvent<SliceWalletProtocolValue>) => void
  >()
  let responsePort: MessagePort | null = null
  const popup = Object.assign(Object.create(null) as WindowProxy, {
    closed: false,
    close: mock(() => {
      Object.assign(popup, { closed: true })
    }),
    focus: mock(() => undefined),
    location: { href: "about:blank" },
    postMessage: (
      _message: SliceWalletProtocolValue,
      _origin: string,
      transfer: Transferable[]
    ) => {
      const port = transfer[0]
      if (!(port instanceof MessagePort))
        throw new Error("Missing response port")
      responsePort = port
      port.start()
    }
  })
  const window = Object.assign(Object.create(null) as Window, {
    location: { protocol: "https:", hostname: "shop.example" },
    navigator: { userAgent: "Chrome" },
    open: mock(() => (blocked ? null : popup)),
    addEventListener: (
      _type: string,
      listener: (event: MessageEvent<SliceWalletProtocolValue>) => void
    ) => {
      listeners.add(listener)
    },
    removeEventListener: (
      _type: string,
      listener: (event: MessageEvent<SliceWalletProtocolValue>) => void
    ) => {
      listeners.delete(listener)
    }
  })
  const open = () => {
    const channel = openSliceWalletCeremonyChannel({
      ceremonyBroker: broker,
      ceremonyKind: "checkout",
      idOrigin: "https://id.slice.so",
      mode: "popup",
      nonce: `0x${"11".repeat(32)}`,
      path: "/ceremony/root",
      readyTimeoutMs: ready ? 1000 : 1,
      window
    })
    if (ready)
      queueMicrotask(() => {
        const event = Object.assign(
          {} as MessageEvent<SliceWalletProtocolValue>,
          {
            data: { type: "slice-wallet:ceremony-ready", version: 1 },
            origin: "https://id.slice.so",
            source: popup
          }
        )
        for (const listener of [...listeners]) listener(event)
      })
    return channel
  }
  return {
    broker,
    open,
    popup,
    window,
    getResponsePort: () => {
      if (responsePort === null) throw new Error("Channel has not connected")
      return responsePort
    }
  }
}

describe("active Slice ID popup", () => {
  it("tracks only the real open popup independently of deferred gestures and focuses it", async () => {
    const f = fixture()
    const states: (string | null)[] = []
    const unsubscribe = f.broker.subscribeActivePopup?.((popup) => {
      states.push(popup?.kind ?? null)
    })
    const opening = f.open()
    expect(f.broker.getPending()).toBeNull()
    expect(f.broker.getActivePopup?.()).toMatchObject({ kind: "checkout" })
    expect(f.window.open).toHaveBeenCalledTimes(1)
    const { surface, port } = await opening
    expect(f.broker.focusActivePopup?.()).toBe(true)
    expect(f.popup.focus).toHaveBeenCalledTimes(1)
    surface.close()
    expect(surface.closedByHost).toBe(true)
    expect(f.broker.getActivePopup?.()).toBeNull()
    expect(states).toEqual([null, "checkout", null])
    expect(f.broker.focusActivePopup?.()).toBe(false)
    unsubscribe?.()
    port.close()
    f.getResponsePort().close()
  })

  it("explicit Cancel marks host dismissal and rejects a queued late approval", async () => {
    const f = fixture()
    const { surface, port } = await f.open()
    const parse = mock((value: SliceWalletProtocolValue) => value)
    const result = waitForSliceWalletCeremonyMessage({
      surface,
      port,
      parse,
      timeoutMs: 1000
    })
    f.broker.cancel()
    f.getResponsePort().postMessage({ type: "late-approval", version: 1 })
    await expect(result).rejects.toMatchObject({ code: 4001 })
    expect(surface.closedByHost).toBe(true)
    expect(parse).not.toHaveBeenCalled()
    expect(f.broker.getActivePopup?.()).toBeNull()
    f.getResponsePort().close()
  })

  it("clears manual closure, bridge timeout, and blocked popup without a fake open state", async () => {
    const f = fixture()
    const { surface, port } = await f.open()
    const result = waitForSliceWalletCeremonyMessage({
      surface,
      port,
      parse: (value) => value
    })
    f.popup.close()
    await expect(result).rejects.toMatchObject({ code: 4001 })
    expect(f.broker.getActivePopup?.()).toBeNull()
    f.getResponsePort().close()
    const timedOut = fixture({ ready: false })
    await expect(timedOut.open()).rejects.toThrow("bridge timed out")
    expect(timedOut.broker.getActivePopup?.()).toBeNull()
    const blocked = fixture({ blocked: true })
    expect(blocked.open).toThrow("top-level user gesture")
    expect(blocked.broker.getActivePopup?.()).toBeNull()
  })

  it("rejects concurrent popup opens and ignores obsolete unregister tokens", async () => {
    const f = fixture()
    const { surface, port } = await f.open()
    expect(f.open).toThrow("already waiting")
    expect(f.window.open).toHaveBeenCalledTimes(1)
    surface.close()
    const cancel = mock(() => undefined)
    const previous = f.broker.trackPopup?.({
      kind: "root_sign",
      focus: () => true,
      cancel
    })
    previous?.()
    const current = f.broker.trackPopup?.({
      kind: "checkout",
      focus: () => true,
      cancel
    })
    previous?.()
    expect(f.broker.getActivePopup?.()?.kind).toBe("checkout")
    current?.()
    port.close()
    f.getResponsePort().close()
  })
})
