import { getSliceServiceOrigin } from "@slicekit/wallet/service-origins"
import { bytesToHex, type Hex } from "viem"
import {
  sliceWalletBrokerRequiredDialogRoutes,
  sliceWalletDialogCeremonyRoutes
} from "../ceremonyRoutes"
import type { SliceWalletProtocolValue } from "../protocol/index"
import type {
  OpenSliceWalletCeremonyChannelParameters,
  SliceWalletActivePopup,
  SliceWalletCeremonyBroker,
  SliceWalletCeremonyInlineMount,
  SliceWalletCeremonyMode,
  SliceWalletCeremonySurface
} from "../types"
import { SliceWalletUserRejectedRequestError } from "../userRejectedRequest"
import { SliceWalletUserGestureRequiredError } from "./broker"
import { parseSliceWalletCeremonyReadyMessage } from "./protocol"

const ceremonyClosedPollIntervalMs = 100
// Keep this dependency-free host boundary aligned with @slicekit/ui/motion.
const ceremonyMotionDurationMs = 250
const ceremonyMotionSpringEasing =
  "linear(0, 0.062 5%, 0.191 10%, 0.338 15%, 0.475 20%, 0.692 30%, 0.829 40%, 0.908 50%, 0.952 60%, 0.976 70%, 0.988 80%, 0.995 90%, 1 100%)"

/**
 * The ceremony document no longer holds its channel: it was replaced
 * (reloaded) or could not claim its connection. The attempt restarts on a
 * fresh surface; this reaches the application only when restarts run out.
 */
export class SliceWalletCeremonyUnboundError extends Error {
  constructor() {
    super("Slice ID lost its connection to this request.")
    this.name = "SliceWalletCeremonyUnboundError"
  }
}

export const createSliceWalletCeremonyNonce = (window: Window): Hex => {
  const bytes = new Uint8Array(32)
  window.crypto.getRandomValues(bytes)
  return bytesToHex(bytes)
}

const isSafariWebKit = (window: Window) => {
  const userAgent = window.navigator.userAgent
  return (
    /iP(?:ad|hone|od)/.test(userAgent) ||
    (/Safari/.test(userAgent) &&
      !/(?:Chrome|Chromium|CriOS|Edg|FxiOS|OPiOS)/.test(userAgent))
  )
}

const isIframeCapableOrigin = (location: Location) =>
  location.protocol === "https:" ||
  (location.protocol === "http:" &&
    (location.hostname === "localhost" ||
      location.hostname === "127.0.0.1" ||
      location.hostname === "[::1]"))

/**
 * Lets the sandboxed Slice ID frame use the Storage Access API at all:
 * without it Chromium rejects `requestStorageAccess()` even where it grants
 * access silently. Slice ID requests only IndexedDB, and only where Chromium
 * grants it without a prompt (third-party cookies allowed, or an existing
 * grant), to reuse the accounts remembered on its own site. The host page's
 * storage is unaffected.
 */
const sliceWalletStorageAccessSandboxToken =
  "allow-storage-access-by-user-activation"

const dialogRoutes = new Set<string>(sliceWalletDialogCeremonyRoutes)
const brokerRequiredDialogRoutes = new Set<string>(
  sliceWalletBrokerRequiredDialogRoutes
)

const getCeremonyRoute = (path: string) => {
  const match = /^\/ceremony\/([^/]+)$/.exec(
    new URL(path, "https://slice.invalid").pathname
  )
  return match?.[1]
}

/**
 * The sheet Slice ID shows before an external wallet signs in. It holds no
 * passkey and approves nothing: the wallet shows and signs the request.
 */
const isExternalWalletSheet = (path: string) =>
  getCeremonyRoute(path) === "connect" &&
  new URL(path, "https://slice.invalid").searchParams.get("externalOnly") ===
    "1"

/**
 * Whether the browser can prove a frame visible (IntersectionObserver v2),
 * which Slice ID's frame needs before a guarded control acts.
 */
const supportsVisibilityTracking = (window: Window) => {
  const entry = Reflect.get(window, "IntersectionObserverEntry")
  return typeof entry === "function" && "isVisible" in entry.prototype
}

/**
 * A wallet on the page, as a wallet's own browser injects one before the page
 * loads: `window.ethereum`, or an EIP-6963 announcement, which wallets make
 * synchronously when asked.
 */
const hasInjectedWallet = (window: Window) => {
  if (Reflect.get(window, "ethereum") != null) return true
  let announced = false
  const onAnnounce = () => {
    announced = true
  }
  window.addEventListener("eip6963:announceProvider", onAnnounce)
  try {
    window.dispatchEvent(new Event("eip6963:requestProvider"))
  } finally {
    window.removeEventListener("eip6963:announceProvider", onAnnounce)
  }
  return announced
}

export const resolveSliceWalletCeremonyMode = ({
  brokerAvailable = false,
  document,
  mode,
  path,
  window
}: {
  brokerAvailable?: boolean
  document?: Document
  mode: SliceWalletCeremonyMode
  path?: string
  window: Window
}): Exclude<SliceWalletCeremonyMode, "auto"> => {
  let route: string | undefined
  if (path !== undefined) {
    route = getCeremonyRoute(path)
    if (route === undefined || !dialogRoutes.has(route)) return "popup"
  }
  if (mode === "popup") return mode
  if (!isIframeCapableOrigin(window.location)) return "popup"
  // A wallet's own browser opens no second window: there the external wallet
  // sheet shows in Slice ID's frame, which lets that sheet act without proof
  // of visibility where the browser can't give it. Elsewhere, without that
  // proof, the sheet opens in its own window.
  if (path !== undefined && isExternalWalletSheet(path)) {
    if (document !== undefined && hasInjectedWallet(window)) return "iframe"
    if (!supportsVisibilityTracking(window)) return "popup"
  }
  if (
    route !== undefined &&
    brokerRequiredDialogRoutes.has(route) &&
    !brokerAvailable
  ) {
    return "popup"
  }
  if (mode === "iframe") return document === undefined ? "popup" : mode
  if (
    document === undefined ||
    window.isSecureContext === false ||
    isSafariWebKit(window)
  ) {
    return "popup"
  }
  return "iframe"
}

const popupFeatures = (window: Window) => {
  const mobile =
    typeof window.matchMedia === "function" &&
    window.matchMedia("(max-width: 640px)").matches
  return mobile ? undefined : "popup,width=760,height=800"
}

/** Ends a popup's "waiting" report while its window stays open. */
const popupReleases = new WeakMap<SliceWalletCeremonySurface, () => void>()

/**
 * A finished ceremony whose window stays open for its success screen is no
 * longer waiting: hosts stop offering "Show window", and the next ceremony
 * can report its own window. The window still closes on its own.
 */
export const releaseSliceWalletCeremonyPopup = (
  surface: SliceWalletCeremonySurface
) => popupReleases.get(surface)?.()

/**
 * Payment and root-signing windows are exclusive. Every other ceremony only
 * reports its window, so the host can offer "Show window", and never blocks
 * or is blocked by another one.
 */
const exclusivePopupKinds = new Set<SliceWalletActivePopup["kind"]>([
  "checkout",
  "root_sign"
])

const createPopupSurface = ({
  ceremonyBroker,
  ceremonyKind,
  name,
  onClose,
  unbound,
  url,
  window
}: {
  ceremonyBroker?: SliceWalletCeremonyBroker
  ceremonyKind?: SliceWalletActivePopup["kind"]
  name: string
  onClose: () => void
  unbound: AbortSignal
  url: URL
  window: Window
}): SliceWalletCeremonySurface => {
  const waiting = ceremonyBroker?.getActivePopup?.() ?? null
  if (
    waiting !== null &&
    exclusivePopupKinds.has(waiting.kind) &&
    (ceremonyKind === undefined || exclusivePopupKinds.has(ceremonyKind))
  ) {
    throw new Error("Another Slice ID window is already waiting.")
  }
  // Open an inherited-origin document first so extension-owned callers retain
  // an opener bridge after Chrome navigates the popup to the web ceremony.
  const popup = window.open("", name, popupFeatures(window))
  if (popup === null) {
    throw new SliceWalletUserGestureRequiredError("popup_blocked")
  }
  popup.location.href = url.href
  let closedByHost = false
  let unregister: (() => void) | undefined
  const surface: SliceWalletCeremonySurface = {
    close: () => {
      closedByHost = true
      popup.close()
      unregister?.()
      onClose()
    },
    get closed() {
      if (popup.closed) {
        unregister?.()
        onClose()
      }
      return popup.closed
    },
    get closedByHost() {
      return closedByHost
    },
    postMessage: (message, targetOrigin, transfer) =>
      popup.postMessage(message, targetOrigin, transfer),
    reveal: () => undefined,
    source: popup,
    unbound
  }
  popupReleases.set(surface, () => unregister?.())
  // One window is tracked at a time; a later non-exclusive one goes untracked.
  if (
    ceremonyKind !== undefined &&
    ceremonyBroker?.getActivePopup?.() == null
  ) {
    unregister = ceremonyBroker?.trackPopup?.({
      kind: ceremonyKind,
      cancel: surface.close,
      focus: () => {
        if (surface.closed) return false
        popup.focus()
        return true
      }
    })
  }
  return surface
}

const createIframeSurface = ({
  document,
  onClose,
  origin,
  unbound,
  url,
  window
}: {
  document: Document
  onClose: () => void
  origin: string
  unbound: AbortSignal
  url: URL
  window: Window
}): SliceWalletCeremonySurface => {
  // Only use the top layer when a host modal would make a normal frame inert.
  const modal = document.querySelector("dialog:modal")
    ? document.createElement("dialog")
    : null
  const root = modal ?? document.createElement("div")
  root.dataset.sliceWalletDialog = ""
  root.setAttribute("aria-label", "Slice ID")
  root.setAttribute("aria-modal", "true")
  root.setAttribute("role", "dialog")
  Object.assign(root.style, {
    height: "100dvh",
    inset: "0",
    pointerEvents: "none",
    position: "fixed",
    visibility: "hidden",
    width: "100vw",
    zIndex: "2147483647"
  })

  if (modal) {
    Object.assign(modal.style, {
      display: "block",
      background: "transparent",
      border: "0",
      margin: "0",
      padding: "0",
      maxHeight: "none",
      maxWidth: "none",
      overflow: "hidden"
    })
    const style = document.createElement("style")
    style.textContent =
      "dialog[data-slice-wallet-dialog]::backdrop,dialog[data-slice-wallet-closing]::backdrop{background:transparent}"
    root.appendChild(style)
  }

  // Keep the filter off the iframe's ancestor chain: Chromium treats a
  // filtered credential surface as visually obscured during mediation.
  const backdrop = document.createElement("div")
  backdrop.dataset.sliceWalletBackdrop = ""
  Object.assign(backdrop.style, {
    backdropFilter: "blur(0px)",
    inset: "0",
    pointerEvents: "none",
    position: "fixed",
    transition: `backdrop-filter ${ceremonyMotionDurationMs}ms ${ceremonyMotionSpringEasing}`
  })
  root.appendChild(backdrop)

  const iframe = document.createElement("iframe")
  iframe.allow = [
    `publickey-credentials-create ${origin}`,
    `clipboard-write ${origin}`,
    `publickey-credentials-get ${origin}`
  ].join("; ")
  iframe.referrerPolicy = "no-referrer"
  iframe.sandbox.add(
    "allow-downloads",
    "allow-forms",
    "allow-popups",
    "allow-popups-to-escape-sandbox",
    "allow-same-origin",
    "allow-scripts",
    sliceWalletStorageAccessSandboxToken
  )
  iframe.src = url.href
  iframe.title = "Slice ID"
  Object.assign(iframe.style, {
    border: "0",
    // Match the light ceremony canvas so dark hosts don't force an opaque backdrop.
    colorScheme: "light",
    height: "100%",
    pointerEvents: "auto",
    position: "relative",
    visibility: "hidden",
    width: "100%",
    zIndex: "1"
  })
  root.appendChild(iframe)
  document.body.appendChild(root)

  const source = iframe.contentWindow
  if (source === null) {
    root.remove()
    throw new Error("Slice Wallet dialog is unavailable.")
  }

  let closed = false
  const motion = (state: "open" | "closed") =>
    source.postMessage(
      {
        type: "slice-wallet:surface-motion",
        version: 1,
        nonce: new URLSearchParams(url.hash.slice(1)).get("nonce"),
        state
      },
      origin
    )
  const close = () => {
    if (closed) return
    closed = true
    onClose()
    delete root.dataset.sliceWalletDialog
    root.dataset.sliceWalletClosing = ""
    window.removeEventListener("keydown", onKeyDown)
    root.inert = true
    backdrop.style.backdropFilter = "blur(0px)"
    backdrop.style.transitionDuration = `${ceremonyMotionDurationMs}ms`
    // Keep the exit animation visible without exposing a second active dialog.
    root.setAttribute("aria-hidden", "true")
    motion("closed")
    const remove = () => {
      modal?.close()
      root.remove()
    }
    const reduced =
      typeof window.matchMedia === "function" &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches
    if (root.style.visibility !== "visible" || reduced) remove()
    else {
      // Keep the host alive for the trusted surface's full exit spring.
      setTimeout(remove, ceremonyMotionDurationMs)
    }
  }
  const onKeyDown = (event: KeyboardEvent) => {
    if (event.key === "Escape" && root.style.visibility === "visible") close()
  }
  window.addEventListener("keydown", onKeyDown)
  modal?.addEventListener("cancel", (event) => {
    event.preventDefault()
    close()
  })

  return {
    close,
    get closed() {
      return closed
    },
    postMessage: (message, targetOrigin, transfer) =>
      source.postMessage(message, targetOrigin, transfer),
    reveal: () => {
      if (closed) return
      root.style.pointerEvents = "auto"
      root.style.visibility = "visible"
      iframe.style.visibility = "visible"
      if (modal && !modal.open) modal.showModal()
      if (
        typeof window.matchMedia === "function" &&
        window.matchMedia("(prefers-reduced-motion: reduce)").matches
      )
        backdrop.style.transitionDuration = "0ms"
      backdrop.style.backdropFilter = "blur(4px)"
      motion("open")
    },
    source,
    unbound
  }
}

const createInlineIframeSurface = ({
  document,
  mount,
  onClose,
  origin,
  unbound,
  url
}: {
  document: Document
  mount: SliceWalletCeremonyInlineMount
  onClose: () => void
  origin: string
  unbound: AbortSignal
  url: URL
}): SliceWalletCeremonySurface => {
  const root = document.createElement("div")
  root.dataset.sliceWalletCheckoutFrame = ""
  if (mount.className !== undefined) root.className = mount.className

  const iframe = document.createElement("iframe")
  iframe.allow = `publickey-credentials-get ${origin}`
  iframe.referrerPolicy = "no-referrer"
  iframe.sandbox.add(
    "allow-forms",
    "allow-popups",
    "allow-popups-to-escape-sandbox",
    "allow-same-origin",
    "allow-scripts",
    sliceWalletStorageAccessSandboxToken
  )
  iframe.src = url.href
  iframe.title = "Secure Slice checkout"
  Object.assign(iframe.style, {
    border: "0",
    display: "block",
    height: "100%",
    visibility: "hidden",
    width: "100%"
  })
  Object.assign(root.style, {
    height: `${mount.height ?? 720}px`,
    maxHeight: "100dvh",
    minWidth: "320px",
    width: "100%"
  })
  root.appendChild(iframe)
  mount.container
    .querySelector(":scope > [data-slice-wallet-checkout-frame]")
    ?.remove()
  mount.container.appendChild(root)

  const source = iframe.contentWindow
  if (source === null) {
    root.remove()
    throw new Error("Slice checkout frame is unavailable.")
  }
  let closed = false
  return {
    close: () => {
      if (closed) return
      closed = true
      onClose()
      root.inert = true
      root.remove()
    },
    get closed() {
      if (closed || root.isConnected) return closed
      onClose()
      return true
    },
    postMessage: (message, targetOrigin, transfer) =>
      source.postMessage(message, targetOrigin, transfer),
    reveal: () => {
      iframe.style.visibility = "visible"
    },
    source,
    unbound
  }
}

export const openSliceWalletCeremonyChannel = ({
  brokerAvailable = false,
  ceremonyBroker,
  ceremonyKind,
  document,
  extensionRoute,
  inlineMount,
  mode = "popup",
  nonce,
  path,
  popupName = "slice-wallet-ceremony",
  readyTimeoutMs = 10_000,
  signal,
  prewarm = false,
  revealOnReady = true,
  window
}: OpenSliceWalletCeremonyChannelParameters) => {
  signal?.throwIfAborted()
  const origin = getSliceServiceOrigin("id")
  const resolvedMode =
    inlineMount === undefined
      ? resolveSliceWalletCeremonyMode({
          brokerAvailable,
          document,
          mode,
          path,
          window
        })
      : "iframe"
  const url = new URL(path, origin)
  if (url.origin !== origin) {
    throw new Error("Slice Wallet ceremony paths must stay on Slice ID.")
  }
  if (resolvedMode === "iframe" && getCeremonyRoute(url.href) !== undefined) {
    url.pathname = url.pathname.replace(/^\/ceremony\//, "/dialog/")
  }
  url.searchParams.delete("nonce")
  const fragmentParameters = new URLSearchParams(url.hash.slice(1))
  fragmentParameters.set("nonce", nonce)
  if (prewarm) fragmentParameters.set("prewarm", "1")
  for (const [name, value] of Object.entries(
    inlineMount?.fragmentParameters ?? {}
  )) {
    if (name.startsWith("appearance.")) fragmentParameters.set(name, value)
  }
  url.hash = fragmentParameters.toString()
  const binding = new AbortController()
  const unbound = binding.signal
  // The rebind listener lives exactly as long as the surface does.
  let stopRebind = () => {}
  const onClose = () => stopRebind()
  let surface: SliceWalletCeremonySurface
  if (resolvedMode === "iframe") {
    if (document === undefined) {
      throw new Error("Slice Wallet dialog requires a document.")
    }
    surface =
      inlineMount === undefined
        ? createIframeSurface({
            document,
            onClose,
            origin,
            unbound,
            url,
            window
          })
        : createInlineIframeSurface({
            document,
            mount: inlineMount,
            onClose,
            origin,
            unbound,
            url
          })
  } else {
    surface = createPopupSurface({
      ceremonyBroker,
      ceremonyKind,
      name: popupName,
      onClose,
      unbound,
      url,
      window
    })
  }

  return new Promise<{
    port: MessagePort
    surface: SliceWalletCeremonySurface
  }>((resolve, reject) => {
    const cleanup = () => {
      clearInterval(closedPoll)
      clearTimeout(timeout)
      window.removeEventListener("message", onReady)
      signal?.removeEventListener("abort", onAbort)
    }
    const onAbort = () => {
      cleanup()
      surface.close()
      reject(new SliceWalletUserRejectedRequestError())
    }
    const timeout = setTimeout(() => {
      cleanup()
      surface.close()
      reject(
        resolvedMode === "iframe"
          ? new SliceWalletUserGestureRequiredError("visibility_unstable")
          : new Error("Slice Wallet ceremony bridge timed out.")
      )
    }, readyTimeoutMs)
    const closedPoll = setInterval(() => {
      if (!surface.closed) return
      cleanup()
      reject(new SliceWalletUserRejectedRequestError())
    }, ceremonyClosedPollIntervalMs)
    const isReady = (event: MessageEvent<SliceWalletProtocolValue>) => {
      if (event.source !== surface.source || event.origin !== origin)
        return false
      try {
        parseSliceWalletCeremonyReadyMessage(event.data)
        return true
      } catch {
        return false
      }
    }
    // A document announces readiness once per binding: a later announcement
    // means it no longer holds this channel's port, because it was replaced
    // (reloaded) or could not claim its connection. Owners then restart the
    // ceremony instead of leaving the user on a dead surface.
    const onRebind = (event: MessageEvent<SliceWalletProtocolValue>) => {
      if (surface.closed || isReady(event)) {
        window.removeEventListener("message", onRebind)
        if (!surface.closed) binding.abort()
      }
    }
    const onReady = (event: MessageEvent<SliceWalletProtocolValue>) => {
      if (!isReady(event)) return
      cleanup()
      window.addEventListener("message", onRebind)
      stopRebind = () => window.removeEventListener("message", onRebind)
      const channel = new MessageChannel()
      channel.port1.start()
      surface.postMessage(
        {
          ...(extensionRoute === undefined ? {} : { extensionRoute }),
          nonce,
          type: "slice-wallet:ceremony-connect",
          version: 1
        },
        origin,
        [channel.port2]
      )
      if (revealOnReady) surface.reveal()
      resolve({ port: channel.port1, surface })
    }
    window.addEventListener("message", onReady)
    signal?.addEventListener("abort", onAbort, { once: true })
    if (signal?.aborted) onAbort()
  })
}

export const waitForSliceWalletCeremonyMessage = <Result>({
  handleIntermediateMessage,
  retainSurface,
  parse,
  port,
  signal,
  surface,
  timeoutMs
}: {
  handleIntermediateMessage?: (value: SliceWalletProtocolValue) => boolean
  retainSurface?: (result: Result) => boolean
  parse: (value: SliceWalletProtocolValue) => Result
  port: MessagePort
  signal?: AbortSignal
  surface: SliceWalletCeremonySurface
  timeoutMs?: number
}) =>
  new Promise<Result>((resolve, reject) => {
    const cleanup = () => {
      if (timeout !== undefined) clearTimeout(timeout)
      clearInterval(closedPoll)
      port.removeEventListener("message", onMessage)
      signal?.removeEventListener("abort", onAbort)
      surface.unbound?.removeEventListener("abort", onUnbound)
    }
    const timeout =
      timeoutMs === undefined
        ? undefined
        : setTimeout(() => {
            cleanup()
            port.close()
            surface.close()
            reject(new Error("Slice Wallet ceremony timed out."))
          }, timeoutMs)
    const closedPoll = setInterval(() => {
      if (!surface.closed) return

      cleanup()
      port.close()
      reject(new SliceWalletUserRejectedRequestError())
    }, ceremonyClosedPollIntervalMs)
    const onAbort = () => {
      cleanup()
      port.close()
      surface.close()
      reject(new SliceWalletUserRejectedRequestError())
    }
    const onUnbound = () => {
      cleanup()
      port.close()
      surface.close()
      reject(new SliceWalletCeremonyUnboundError())
    }
    const onMessage = (event: MessageEvent<SliceWalletProtocolValue>) => {
      if (surface.closedByHost ?? surface.closed) {
        cleanup()
        port.close()
        reject(new SliceWalletUserRejectedRequestError())
        return
      }
      try {
        if (handleIntermediateMessage?.(event.data) === true) return
        const result = parse(event.data)
        cleanup()
        if (retainSurface?.(result)) {
          // A retained window still ends its channel once the person closes
          // it; reading `closed` also lets the broker forget the window.
          const retained = setInterval(() => {
            if (!surface.closed) return
            clearInterval(retained)
            port.close()
          }, ceremonyClosedPollIntervalMs)
        } else {
          port.close()
          surface.close()
        }
        resolve(result)
      } catch (error) {
        cleanup()
        port.close()
        surface.close()
        reject(
          error instanceof Error
            ? error
            : new Error("Slice Wallet ceremony response is invalid.")
        )
      }
    }
    port.addEventListener("message", onMessage)
    signal?.addEventListener("abort", onAbort, { once: true })
    surface.unbound?.addEventListener("abort", onUnbound, { once: true })
    if (signal?.aborted) onAbort()
    else if (surface.unbound?.aborted) onUnbound()
  })

/** How many times one request restarts a ceremony whose document lost its binding. */
const ceremonyRestartLimit = 2

/**
 * Runs one ceremony attempt, restarting it on a fresh surface whenever its
 * document lost the host binding, so the user is never left on a surface
 * that can no longer answer.
 */
export const runSliceWalletCeremonyAttempt = <Result>(
  attempt: () => Promise<Result>,
  restarts = 0
): Promise<Result> =>
  attempt().catch((error: unknown) => {
    if (
      !(error instanceof SliceWalletCeremonyUnboundError) ||
      restarts === ceremonyRestartLimit
    )
      throw error
    return runSliceWalletCeremonyAttempt(attempt, restarts + 1)
  })
