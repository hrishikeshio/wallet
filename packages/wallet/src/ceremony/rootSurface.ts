import type { Hex } from "viem"
import type { SliceWalletProtocolValue } from "../protocol/index"
import type {
  SliceWalletCeremonyActivateMessage,
  SliceWalletRootSurfaceCache,
  SliceWalletRootSurfaceInput
} from "../types"
import { SliceWalletUserGestureRequiredError } from "./broker"
import {
  createSliceWalletCeremonyNonce,
  openSliceWalletCeremonyChannel,
  resolveSliceWalletCeremonyMode
} from "./popup"
import {
  parseSliceWalletCeremonyActivatedMessage,
  parseSliceWalletCeremonyReadyMessage
} from "./protocol"

/** A hidden tab keeps its warm document this long. */
const hiddenLifetimeMs = 30_000
/** Without a root request or a renewing warm, the document is released. */
const idleLifetimeMs = 5 * 60_000
/** Where `requestIdleCallback` is missing (Safari), an idle warm waits this long. */
const idleFallbackDelayMs = 1_000
/**
 * A bound, waiting document answers its activation within a task; this only
 * absorbs a busy main thread before the request falls back to a fresh dialog.
 */
const minimumActivationTimeoutMs = 1_000
/** Slice ID abandons a connection its ceremony has not claimed by then. */
const defaultReadyTimeoutMs = 10_000

/** A Slice ID document announced readiness again: it was replaced. */
const isReplacedDocument = (
  event: MessageEvent<SliceWalletProtocolValue>,
  source: MessageEventSource | null | undefined,
  origin: string
) => {
  if (event.source !== source || event.origin !== origin) return false
  try {
    parseSliceWalletCeremonyReadyMessage(event.data)
    return true
  } catch {
    return false
  }
}

const hasHostModal = (document: Document | undefined) =>
  typeof document?.querySelector === "function" &&
  document.querySelector("dialog:modal") !== null

/**
 * Keeps one hidden root ceremony document ready for the next root request of
 * one account on one chain. The document loads and binds its channel ahead
 * of time, but Slice ID renders only a loading state and posts nothing until
 * `take` activates it for exactly one request; it is never reused.
 */
export const createRootSurfaceCache = (
  openChannel = openSliceWalletCeremonyChannel
): SliceWalletRootSurfaceCache => {
  type Channel = Awaited<ReturnType<typeof openSliceWalletCeremonyChannel>>
  type Entry = {
    abort: AbortController
    channel?: Channel
    detach?: () => void
    /** Why it never became ready, when its handshake failed. */
    failure?: unknown
    key: string
    /** The iframe was created in the top layer (a host modal was open). */
    modal: boolean
    nonce: Hex
    promise: Promise<Channel | undefined>
    /** When the document's handshake bound this channel. */
    readyAt?: number
  }
  let spare: Entry | undefined
  let cancelIdleWarm: (() => void) | undefined
  let idleTimer: ReturnType<typeof setTimeout> | undefined
  let hiddenTimer: ReturnType<typeof setTimeout> | undefined
  let removeLifecycle: (() => void) | undefined

  const keyOf = (input: SliceWalletRootSurfaceInput) =>
    `${new URL(input.idOrigin).origin}|${input.account.toLowerCase()}|${input.chainId}`
  const usesHostedDialog = (input: SliceWalletRootSurfaceInput) =>
    resolveSliceWalletCeremonyMode({
      brokerAvailable: input.brokerAvailable,
      document: input.document,
      mode: input.mode ?? "popup",
      path: "/ceremony/root",
      window: input.window
    }) === "iframe"
  const isClosed = ({ surface }: Channel) =>
    surface.closed || surface.source?.closed === true

  const release = () => {
    clearTimeout(idleTimer)
    clearTimeout(hiddenTimer)
    removeLifecycle?.()
    removeLifecycle = undefined
  }
  const destroy = () => {
    cancelIdleWarm?.()
    cancelIdleWarm = undefined
    release()
    const entry = spare
    spare = undefined
    if (entry === undefined) return
    entry.abort.abort()
    entry.detach?.()
    entry.channel?.port.close()
    entry.channel?.surface.close()
  }

  const renew = () => {
    clearTimeout(idleTimer)
    idleTimer = setTimeout(destroy, idleLifetimeMs)
  }
  const track = ({ document, window }: SliceWalletRootSurfaceInput) => {
    if (removeLifecycle !== undefined || document === undefined) return
    const onPageHide = () => destroy()
    const onVisibilityChange = () => {
      clearTimeout(hiddenTimer)
      if (document.visibilityState === "hidden")
        hiddenTimer = setTimeout(destroy, hiddenLifetimeMs)
    }
    window.addEventListener?.("pagehide", onPageHide)
    document.addEventListener?.("visibilitychange", onVisibilityChange)
    removeLifecycle = () => {
      window.removeEventListener?.("pagehide", onPageHide)
      document.removeEventListener?.("visibilitychange", onVisibilityChange)
    }
    onVisibilityChange()
  }

  const open = (input: SliceWalletRootSurfaceInput) => {
    const key = keyOf(input)
    if (
      spare !== undefined &&
      (spare.key !== key ||
        (spare.channel !== undefined && isClosed(spare.channel)))
    )
      destroy()
    if (spare === undefined) {
      const entry: Entry = {
        abort: new AbortController(),
        key,
        // The surface decides the same way, synchronously, when it opens.
        modal: hasHostModal(input.document),
        nonce: createSliceWalletCeremonyNonce(input.window),
        promise: Promise.resolve(undefined)
      }
      spare = entry
      entry.promise = openChannel({
        brokerAvailable: input.brokerAvailable,
        document: input.document,
        idOrigin: input.idOrigin,
        mode: input.mode ?? "popup",
        nonce: entry.nonce,
        path: `/ceremony/root?account=${encodeURIComponent(input.account)}&chainId=${input.chainId}`,
        popupName: "slice-wallet-root-sign",
        prewarm: true,
        ...(input.readyTimeoutMs === undefined
          ? {}
          : { readyTimeoutMs: input.readyTimeoutMs }),
        // Only Slice ID reveals it, after activation, for the request it validated.
        revealOnReady: false,
        signal: entry.abort.signal,
        window: input.window
      }).then(
        (channel) => {
          if (spare !== entry) {
            channel.port.close()
            channel.surface.close()
            return undefined
          }
          entry.channel = channel
          entry.readyAt = Date.now()
          // Slice ID posts nothing before activation, so any message means
          // this document failed or timed out and can no longer serve; so
          // does its end of the channel closing, where browsers report it.
          const discard = () => {
            if (spare === entry) destroy()
          }
          // A reloaded document announces readiness again, to no one: its
          // end of this channel is gone with the old document.
          const origin = new URL(input.idOrigin).origin
          const onReplaced = (
            event: MessageEvent<SliceWalletProtocolValue>
          ) => {
            if (isReplacedDocument(event, channel.surface.source, origin))
              discard()
          }
          channel.port.addEventListener("message", discard)
          channel.port.addEventListener("close", discard)
          input.window.addEventListener?.("message", onReplaced)
          entry.detach = () => {
            channel.port.removeEventListener("message", discard)
            channel.port.removeEventListener("close", discard)
            input.window.removeEventListener?.("message", onReplaced)
          }
          return channel
        },
        (error: unknown) => {
          entry.failure = error
          if (spare === entry) destroy()
          return undefined
        }
      )
      track(input)
    }
    renew()
  }

  const warm: SliceWalletRootSurfaceCache["warm"] = (input, options = {}) => {
    if (!usesHostedDialog(input)) return
    if (options.idle !== true) {
      cancelIdleWarm?.()
      cancelIdleWarm = undefined
      open(input)
      return
    }
    if (input.document?.visibilityState !== "visible") return
    if (spare?.key === keyOf(input)) {
      renew()
      return
    }
    cancelIdleWarm?.()
    const run = () => {
      cancelIdleWarm = undefined
      if (input.document?.visibilityState === "visible") open(input)
    }
    const { window } = input
    if (typeof window.requestIdleCallback === "function") {
      const handle = window.requestIdleCallback(run, { timeout: 2_000 })
      cancelIdleWarm = () => window.cancelIdleCallback(handle)
    } else {
      const handle = setTimeout(run, idleFallbackDelayMs)
      cancelIdleWarm = () => clearTimeout(handle)
    }
  }

  /**
   * Activates the document for one request and waits for its answer. A
   * document still within its handshake's ready window may still be
   * binding the channel; past it, a live one answers at once.
   */
  const activate = (
    entry: Entry,
    { port, surface }: Channel,
    input: SliceWalletRootSurfaceInput
  ) =>
    new Promise<boolean>((resolve) => {
      const origin = new URL(input.idOrigin).origin
      const readyWindow = input.readyTimeoutMs ?? defaultReadyTimeoutMs
      const elapsed = Date.now() - (entry.readyAt ?? Date.now())
      let timer: ReturnType<typeof setTimeout> | undefined
      const settle = (activated: boolean) => {
        clearTimeout(timer)
        port.removeEventListener("message", onMessage)
        input.window.removeEventListener?.("message", onReplaced)
        resolve(activated)
      }
      const onMessage = (event: MessageEvent<SliceWalletProtocolValue>) => {
        try {
          settle(
            parseSliceWalletCeremonyActivatedMessage(event.data).nonce ===
              entry.nonce
          )
        } catch {
          // Anything else is the document reporting it cannot serve.
          settle(false)
        }
      }
      const onReplaced = (event: MessageEvent<SliceWalletProtocolValue>) => {
        if (isReplacedDocument(event, surface.source, origin)) settle(false)
      }
      port.addEventListener("message", onMessage)
      input.window.addEventListener?.("message", onReplaced)
      timer = setTimeout(
        () => settle(false),
        Math.max(minimumActivationTimeoutMs, readyWindow - elapsed)
      )
      port.postMessage({
        nonce: entry.nonce,
        type: "slice-wallet:ceremony-activate",
        version: 1
      } satisfies SliceWalletCeremonyActivateMessage)
    })

  const take: SliceWalletRootSurfaceCache["take"] = async (input) => {
    const entry = spare
    if (entry === undefined) return undefined
    if (entry.key !== keyOf(input) || !usesHostedDialog(input)) {
      destroy()
      return undefined
    }
    if (entry.channel === undefined) {
      // The request's just-in-time warm is still loading: wait for it rather
      // than opening a second document, but never past its ready deadline.
      let timer: ReturnType<typeof setTimeout> | undefined
      const deadline = new Promise<undefined>((resolve) => {
        timer = setTimeout(
          () => resolve(undefined),
          input.readyTimeoutMs ?? defaultReadyTimeoutMs
        )
      })
      const channel = await Promise.race([entry.promise, deadline])
      clearTimeout(timer)
      if (channel === undefined) {
        if (spare === entry) destroy()
        // A hosted dialog that could not load here fails fast to the popup,
        // exactly as a fresh one would, instead of loading a second.
        if (entry.failure instanceof SliceWalletUserGestureRequiredError)
          throw entry.failure
        return undefined
      }
    }
    // Another request may have claimed or discarded it while it loaded.
    const { channel } = entry
    if (spare !== entry || channel === undefined) return undefined
    if (
      isClosed(channel) ||
      // A frame outside the top layer would be inert behind the host's modal.
      (!entry.modal && hasHostModal(input.document))
    ) {
      destroy()
      return undefined
    }
    spare = undefined
    entry.detach?.()
    release()
    if (!(await activate(entry, channel, input))) {
      // Replaced, crashed or never bound: it can no longer serve, and the
      // request opens a fresh dialog instead of waiting on a dead channel.
      channel.port.close()
      channel.surface.close()
      return undefined
    }
    return { ...channel, nonce: entry.nonce }
  }

  return { destroy, take, warm }
}
