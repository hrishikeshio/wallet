import { describe, expect, it, mock } from "bun:test"
import type { SliceWalletProtocolValue } from "../protocol/index"
import type { SliceWalletActivePopup } from "../types"
import { createSliceWalletCeremonyBroker } from "./broker"
import {
  openSliceWalletCeremonyChannel,
  waitForSliceWalletCeremonyMessage
} from "./popup"

const fixture = ({
  ready = true,
  blocked = false,
  broker = createSliceWalletCeremonyBroker(),
  kind = "checkout"
}: {
  ready?: boolean
  blocked?: boolean
  broker?: ReturnType<typeof createSliceWalletCeremonyBroker>
  kind?: SliceWalletActivePopup["kind"]
} = {}) => {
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
      ceremonyKind: kind,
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
    listeners,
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

  it("reports sign-in and approval windows without blocking a payment window", async () => {
    const signIn = fixture({ kind: "connect" })
    const { surface: signInSurface, port: signInPort } = await signIn.open()
    expect(signIn.broker.getActivePopup?.()?.kind).toBe("connect")
    expect(signIn.broker.focusActivePopup?.()).toBe(true)
    expect(signIn.popup.focus).toHaveBeenCalledTimes(1)

    // A payment window still opens; the reported sign-in window keeps the slot.
    const payment = fixture({ broker: signIn.broker, kind: "checkout" })
    const { surface: paymentSurface, port: paymentPort } = await payment.open()
    expect(signIn.broker.getActivePopup?.()?.kind).toBe("connect")
    // A second approval window is not blocked either.
    const grant = fixture({ broker: signIn.broker, kind: "grant" })
    const { surface: grantSurface, port: grantPort } = await grant.open()

    signInSurface.close()
    expect(signIn.broker.getActivePopup?.()).toBeNull()
    paymentSurface.close()
    grantSurface.close()
    for (const port of [signInPort, paymentPort, grantPort]) port.close()
    for (const f of [signIn, payment, grant]) f.getResponsePort().close()
  })

  it("still blocks a second payment window while one is reported", async () => {
    const payment = fixture({ kind: "root_sign" })
    const { surface, port } = await payment.open()
    const signIn = fixture({ broker: payment.broker, kind: "connect" })
    const { surface: signInSurface, port: signInPort } = await signIn.open()
    expect(payment.broker.getActivePopup?.()?.kind).toBe("root_sign")
    const second = fixture({ broker: payment.broker, kind: "checkout" })
    expect(second.open).toThrow("already waiting")
    surface.close()
    signInSurface.close()
    port.close()
    signInPort.close()
    payment.getResponsePort().close()
    signIn.getResponsePort().close()
  })

  it("stops listening for a rebind once its surface closes", async () => {
    const f = fixture()
    const { surface, port } = await f.open()
    // Only the rebind listener remains once the channel is ready.
    expect(f.listeners.size).toBe(1)
    surface.close()
    expect(f.listeners.size).toBe(0)
    port.close()
    f.getResponsePort().close()

    const closedByPerson = fixture({ kind: "grant" })
    const opened = await closedByPerson.open()
    expect(closedByPerson.listeners.size).toBe(1)
    closedByPerson.popup.close()
    expect(opened.surface.closed).toBe(true)
    expect(closedByPerson.listeners.size).toBe(0)
    opened.port.close()
    closedByPerson.getResponsePort().close()
  })
})
