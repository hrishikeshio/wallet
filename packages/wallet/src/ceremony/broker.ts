import type {
  SliceWalletActivePopup,
  SliceWalletCeremonyBroker,
  SliceWalletCeremonyContinuationResult,
  SliceWalletPendingCeremony,
  SliceWalletPendingCeremonyKind,
  SliceWalletPopupRequiredReason
} from "../types"
import { SliceWalletUserRejectedRequestError } from "../userRejectedRequest"

export class SliceWalletUserGestureRequiredError extends Error {
  readonly reason: SliceWalletPopupRequiredReason

  constructor(reason: SliceWalletPopupRequiredReason) {
    super("Continue the Slice Wallet ceremony from a top-level user gesture.")
    this.name = "SliceWalletUserGestureRequiredError"
    this.reason = reason
  }
}

type PendingIntent = {
  metadata: SliceWalletPendingCeremony
  reject: (error: Error) => void
  resolve: (value: SliceWalletCeremonyContinuationResult) => void
  resume: () => Promise<SliceWalletCeremonyContinuationResult>
  timeout: ReturnType<typeof setTimeout> | undefined
}

export const createSliceWalletCeremonyBroker = ({
  timeoutMs = 5 * 60_000
}: {
  timeoutMs?: number
} = {}): SliceWalletCeremonyBroker => {
  let intent: PendingIntent | null = null
  let continuation: Promise<SliceWalletCeremonyContinuationResult> | null = null
  let activePopup: {
    metadata: SliceWalletActivePopup
    cancel: () => void
    focus: () => boolean
  } | null = null
  const popupListeners = new Set<
    (popup: SliceWalletActivePopup | null) => void
  >()
  const notifyPopup = () => {
    for (const listener of popupListeners)
      listener(activePopup?.metadata ?? null)
  }
  const listeners = new Set<
    (pending: SliceWalletPendingCeremony | null) => void
  >()

  const notify = () => {
    const pending = intent?.metadata ?? null
    for (const listener of listeners) listener(pending)
  }
  const clear = () => {
    if (intent === null) return null
    const current = intent
    intent = null
    continuation = null
    clearTimeout(current.timeout)
    notify()
    return current
  }
  const rejectPending = (error: Error) => {
    const popup = activePopup
    popup?.cancel()
    if (popup !== null && activePopup === popup) {
      activePopup = null
      notifyPopup()
    }
    clear()?.reject(error)
  }
  /** The approval deadline only runs while the intent waits for a gesture, not while it continues. */
  const armDeadline = (pending: PendingIntent) => {
    clearTimeout(pending.timeout)
    if (pending.metadata.kind === "connect") return
    pending.metadata = {
      ...pending.metadata,
      expiresAt: Date.now() + timeoutMs
    }
    pending.timeout = setTimeout(() => {
      if (intent !== pending) return
      rejectPending(new Error("Slice Wallet ceremony timed out."))
    }, timeoutMs)
  }

  return {
    cancel: () => {
      rejectPending(
        new SliceWalletUserRejectedRequestError(
          "Slice Wallet ceremony was cancelled."
        )
      )
    },
    trackPopup: ({ kind, cancel, focus }) => {
      if (activePopup !== null) {
        throw new Error("Another Slice ID window is already waiting.")
      }
      const popup = { metadata: { createdAt: Date.now(), kind }, cancel, focus }
      activePopup = popup
      notifyPopup()
      return () => {
        if (activePopup !== popup) return
        activePopup = null
        notifyPopup()
      }
    },
    getActivePopup: () => activePopup?.metadata ?? null,
    focusActivePopup: () => activePopup?.focus() ?? false,
    subscribeActivePopup: (listener) => {
      popupListeners.add(listener)
      listener(activePopup?.metadata ?? null)
      return () => {
        popupListeners.delete(listener)
      }
    },
    continueInPopup: () => {
      if (continuation !== null) return continuation
      const current = intent
      if (current === null) {
        return Promise.reject(new Error("No Slice Wallet ceremony is pending."))
      }
      clearTimeout(current.timeout)
      continuation = current
        .resume()
        .then((result) => {
          if (intent === current) clear()?.resolve(result)
          return result
        })
        .catch((error) => {
          continuation = null
          if (
            error instanceof SliceWalletUserGestureRequiredError &&
            intent === current
          ) {
            current.metadata = {
              ...current.metadata,
              reason: error.reason
            }
            armDeadline(current)
            notify()
          } else if (intent === current) {
            rejectPending(
              error instanceof Error
                ? error
                : new Error("Slice Wallet ceremony failed.")
            )
          }
          throw error
        })
      return continuation
    },
    defer: <Result extends SliceWalletCeremonyContinuationResult>({
      kind,
      reason,
      resume
    }: {
      kind: SliceWalletPendingCeremonyKind
      reason: SliceWalletPopupRequiredReason
      resume: () => Promise<Result>
    }) => {
      if (intent !== null) {
        return Promise.reject(
          new Error("Another Slice Wallet ceremony already requires attention.")
        )
      }
      return new Promise<Result>((resolve, reject) => {
        const pending: PendingIntent = {
          metadata: { createdAt: Date.now(), expiresAt: null, kind, reason },
          reject,
          resolve: (value) => resolve(value as Result),
          resume,
          timeout: undefined
        }
        armDeadline(pending)
        intent = pending
        notify()
      })
    },
    getPending: () => intent?.metadata ?? null,
    subscribe: (listener) => {
      listeners.add(listener)
      listener(intent?.metadata ?? null)
      return () => {
        listeners.delete(listener)
      }
    }
  }
}

export const requireSliceWalletPopupGesture = <
  Result extends SliceWalletCeremonyContinuationResult
>({
  broker,
  kind,
  reason,
  resume
}: {
  broker?: SliceWalletCeremonyBroker
  kind: SliceWalletPendingCeremonyKind
  reason: SliceWalletPopupRequiredReason
  resume: () => Promise<Result>
}) => {
  if (broker === undefined) {
    throw new SliceWalletUserGestureRequiredError(reason)
  }
  return broker.defer({ kind, reason, resume })
}
