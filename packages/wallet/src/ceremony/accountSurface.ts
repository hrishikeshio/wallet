import type { SliceWalletProtocolValue } from "../protocol/index"
import type {
  ConnectSliceWalletAccountParameters,
  SliceWalletAccountSurfaceCache,
  SliceWalletCeremonyActivateMessage,
  SliceWalletCeremonyExtensionRequestMessage
} from "../types"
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
  const keyOf = (input: Input) => `${input.idOrigin}|${input.path}`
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
        channel.port.addEventListener(
          "message",
          (event: MessageEvent<SliceWalletProtocolValue>) => {
            try {
              if (
                parseSliceWalletCeremonyRevealMessage(event.data).nonce !==
                entry.nonce
              )
                return
              entry.ready = true
              if (entry.active) channel.surface.reveal()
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
  const take = (
    input: Input,
    extension?: ConnectSliceWalletAccountParameters["extension"]
  ) => {
    const entry = pending
    if (
      !entry ||
      entry.key !== keyOf(input) ||
      !entry.channel ||
      entry.channel.surface.closed ||
      (entry.prepare && entry.prepare !== extension?.prepare)
    ) {
      destroy()
      return undefined
    }
    pending = undefined
    clearTimeout(entry.timer)
    entry.active = true
    if (entry.ready) entry.channel.surface.reveal()
    entry.channel.port.postMessage({
      type: "slice-wallet:ceremony-activate",
      version: 1,
      nonce: entry.nonce
    } satisfies SliceWalletCeremonyActivateMessage)
    return {
      ...entry.channel,
      nonce: entry.nonce,
      prepared: entry.sent,
      ready: entry.ready
    }
  }
  return { warm, take, destroy }
}
