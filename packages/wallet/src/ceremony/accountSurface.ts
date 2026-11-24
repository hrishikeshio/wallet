import type { SliceWalletProtocolValue } from "../protocol/index"
import type {
  ConnectSliceWalletAccountParameters,
  SliceWalletAccountSurfaceCache,
  SliceWalletCeremonyActivateMessage,
  SliceWalletCeremonyExtensionRequestMessage
} from "../types"
import { SliceWalletUserGestureRequiredError } from "./broker"
import {
  createSliceWalletCeremonyNonce,
  openSliceWalletCeremonyChannel,
  resolveSliceWalletCeremonyMode
} from "./popup"
import {
  parseSliceWalletCeremonyAccountResponse,
  parseSliceWalletCeremonyRevealMessage
} from "./protocol"

/** One short-lived, origin/chain/request-bound surface owned by a provider. */
export const createAccountSurfaceCache = (
  openChannel = openSliceWalletCeremonyChannel
): SliceWalletAccountSurfaceCache => {
  type Input = Parameters<typeof openSliceWalletCeremonyChannel>[0]
  type Channel = Awaited<ReturnType<typeof openSliceWalletCeremonyChannel>>
  type Entry = {
    key: string
    nonce: Input["nonce"]
    channel?: Channel
    promise: Promise<void>
    prepare?: NonNullable<
      ConnectSliceWalletAccountParameters["extension"]
    >["prepare"]
    timer?: ReturnType<typeof setTimeout>
    ready: boolean
    sent: boolean
    active: boolean
    revealOnRender?: boolean
    disposed: boolean
    abort: AbortController
  }
  let pending: Entry | undefined
  const destroy = () => {
    if (!pending) return
    pending.disposed = true
    pending.abort.abort()
    clearTimeout(pending.timer)
    pending.channel?.port.close()
    pending.channel?.surface.close()
    pending = undefined
  }
  // A frame created outside the top layer would be inert behind a host modal.
  const keyOf = ({ path, document, window }: Input) =>
    (document ?? window.document)?.querySelector?.("dialog:modal")
      ? `modal:${path}`
      : path
  const warm = async (
    input: Input,
    extension?: ConnectSliceWalletAccountParameters["extension"],
    signerReady?: Promise<void>
  ) => {
    if (
      resolveSliceWalletCeremonyMode({
        ...input,
        mode: input.mode ?? "auto"
      }) !== "iframe" ||
      input.extensionRoute
    )
      return
    if (
      pending &&
      (pending.key !== keyOf(input) ||
        pending.channel?.surface.closed ||
        (extension?.prepare &&
          pending.prepare &&
          pending.prepare !== extension.prepare))
    )
      destroy()
    if (!pending) {
      const entry: Entry = {
        key: keyOf(input),
        nonce: createSliceWalletCeremonyNonce(input.window),
        ready: false,
        sent: false,
        active: false,
        disposed: false,
        abort: new AbortController(),
        promise: Promise.resolve()
      }
      pending = entry
      entry.promise = (async () => {
        const channel = await openChannel({
          ...input,
          nonce: entry.nonce,
          prewarm: true,
          revealOnReady: false,
          signal: entry.abort.signal
        })
        if (entry.disposed) {
          channel.port.close()
          channel.surface.close()
          return
        }
        entry.channel = channel
        // A replaced or unbound document can no longer serve a request.
        channel.surface.unbound?.addEventListener(
          "abort",
          () => {
            if (pending === entry) destroy()
          },
          { once: true }
        )
        channel.port.addEventListener(
          "message",
          (event: MessageEvent<SliceWalletProtocolValue>) => {
            try {
              if (
                parseSliceWalletCeremonyRevealMessage(event.data).nonce !==
                entry.nonce
              )
                return
              if (entry.revealOnRender && !entry.ready) channel.surface.reveal()
              entry.ready = true
            } catch {
              if (entry.active) return
              // Unsupported/blocked hidden dialogs can terminate before a user
              // opens them. Discard them so the explicit attempt can use fallback.
              try {
                if (
                  parseSliceWalletCeremonyAccountResponse(event.data).nonce ===
                    entry.nonce &&
                  pending === entry
                )
                  destroy()
              } catch {
                /* Ignore unrelated messages. */
              }
            }
          }
        )
      })()
      void entry.promise.catch(() => {
        if (pending === entry) destroy()
      })
    }
    const entry = pending
    // Active providers keep the hidden surface warm; inactive owners release it.
    clearTimeout(entry.timer)
    entry.timer = setTimeout(() => {
      if (pending === entry) destroy()
    }, 60_000)
    await Promise.all([entry.promise, signerReady])
    if (
      entry.disposed ||
      !entry.channel ||
      !extension?.prepare ||
      entry.prepare
    )
      return
    entry.prepare = extension.prepare
    let request: Awaited<ReturnType<NonNullable<typeof extension.prepare>>>
    try {
      request = await extension.prepare()
    } catch (error) {
      if (!entry.active) entry.prepare = undefined
      throw error
    }
    if (entry.disposed || entry.active || !request) return
    entry.sent = true
    entry.channel.port.postMessage({
      type: "slice-wallet:ceremony-extension-request",
      status: "prepared",
      request
    } satisfies SliceWalletCeremonyExtensionRequestMessage)
  }
  const matches = (
    entry: Entry | undefined,
    input: Input,
    extension?: ConnectSliceWalletAccountParameters["extension"]
  ): entry is Entry =>
    entry !== undefined &&
    !entry.disposed &&
    entry.key === keyOf(input) &&
    entry.channel?.surface.closed !== true &&
    entry.channel?.surface.unbound?.aborted !== true &&
    (!entry.prepare || entry.prepare === extension?.prepare)
  const activate = (entry: Entry, channel: Channel, input: Input) => {
    // The handshake comes from a styled document. An explicit opening can
    // show its static card while React finishes the chooser.
    if (entry.ready || input.revealOnReady !== false) channel.surface.reveal()
    else entry.revealOnRender = true
    channel.port.postMessage({
      type: "slice-wallet:ceremony-activate",
      version: 1,
      nonce: entry.nonce
    } satisfies SliceWalletCeremonyActivateMessage)
    return {
      ...channel,
      nonce: entry.nonce,
      prepared: entry.sent,
      ready: entry.ready
    }
  }
  const take = (
    input: Input,
    extension?: ConnectSliceWalletAccountParameters["extension"]
  ) => {
    const entry = pending
    if (!matches(entry, input, extension) || !entry.channel) {
      destroy()
      return undefined
    }
    pending = undefined
    clearTimeout(entry.timer)
    entry.active = true
    return activate(entry, entry.channel, input)
  }
  const claim: SliceWalletAccountSurfaceCache["claim"] = async (
    input,
    extension
  ) => {
    const entry = pending
    if (!matches(entry, input, extension)) {
      destroy()
      return undefined
    }
    if (entry.channel) return take(input, extension)
    // The prewarmed document is still loading: adopt it for this request
    // rather than discarding its progress and loading a second one. Its
    // warm never posts a preparation once active; the request posts it.
    pending = undefined
    clearTimeout(entry.timer)
    entry.active = true
    const cancel = () => {
      entry.disposed = true
      entry.abort.abort()
    }
    input.signal?.addEventListener("abort", cancel, { once: true })
    try {
      await entry.promise
    } catch (error) {
      // A dialog that could not load here fails fast to the popup, exactly
      // as a fresh one would; otherwise the request opens a fresh one.
      if (
        error instanceof SliceWalletUserGestureRequiredError &&
        !entry.disposed
      )
        throw error
    } finally {
      input.signal?.removeEventListener("abort", cancel)
    }
    // Loading settled the entry's channel since the check above.
    const channel = (entry as { channel?: Channel }).channel
    if (
      entry.disposed ||
      entry.key !== keyOf(input) ||
      channel === undefined ||
      channel.surface.closed ||
      channel.surface.unbound?.aborted === true
    ) {
      channel?.port.close()
      channel?.surface.close()
      return undefined
    }
    return activate(entry, channel, input)
  }
  return { claim, warm, take, destroy }
}
