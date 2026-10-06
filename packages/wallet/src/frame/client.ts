import { getSliceServiceOrigin } from "@slicekit/wallet/service-origins"
import type { SliceWalletProtocolValue } from "../protocol/index"
import type {
  ConnectSliceWalletSignerFrameParameters,
  SliceWalletFrameRequest,
  SliceWalletFrameResponse,
  SliceWalletSignerFrameClient
} from "../types"
import { SliceWalletUserRejectedRequestError } from "../userRejectedRequest"
import { parseSliceWalletFrameResponse } from "./protocol"

export class SliceWalletFrameRequestError extends Error {
  readonly code: number | string

  constructor(code: number | string, message: string) {
    super(message)
    this.code = code
    this.name = "SliceWalletFrameRequestError"
  }
}

const isFrameReadyMessage = (value: SliceWalletProtocolValue) => {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false
  }
  const input = value as {
    readonly [key: string]: SliceWalletProtocolValue
  }
  return (
    Object.keys(input).length === 2 &&
    input.type === "slice-wallet:frame-ready" &&
    input.version === 1
  )
}

type SharedSignerFrame = {
  client: Promise<SliceWalletSignerFrameClient>
  references: number
}

const sharedSignerFramesSymbol = Symbol.for(
  "@slicekit/wallet/shared-signer-frames/v1"
)
type SharedSignerFrameGlobal = typeof globalThis & {
  [key: symbol]: WeakMap<Document, Map<string, SharedSignerFrame>> | undefined
}
const sharedSignerFrameGlobal = globalThis as SharedSignerFrameGlobal
const sharedSignerFrames =
  sharedSignerFrameGlobal[sharedSignerFramesSymbol] ??
  new WeakMap<Document, Map<string, SharedSignerFrame>>()
sharedSignerFrameGlobal[sharedSignerFramesSymbol] = sharedSignerFrames

/** Slice ID's signer frame, the only frame the published clients load. */
const getSliceIdSignerFrameUrl = () =>
  new URL("/frame", getSliceServiceOrigin("id")).href

const connectSignerFrame = async ({
  appOrigin,
  document,
  frameUrl,
  timeoutMs = 15_000,
  window
}: ConnectSliceWalletSignerFrameParameters & {
  frameUrl: string
}): Promise<SliceWalletSignerFrameClient> => {
  const url = new URL(frameUrl)
  const iframe = document.createElement("iframe")
  iframe.src = url.href
  iframe.title = "Slice Wallet"
  iframe.allow = ""
  iframe.style.border = "0"
  iframe.style.height = "1px"
  iframe.style.inset = "auto 16px 16px auto"
  iframe.style.position = "fixed"
  iframe.style.pointerEvents = "none"
  iframe.style.width = "1px"
  iframe.style.zIndex = "2147483647"

  const ready = new Promise<void>((resolve, reject) => {
    const timeout = setTimeout(() => {
      cleanup()
      reject(new Error("Slice wallet frame failed to become ready."))
    }, timeoutMs)
    const cleanup = () => {
      clearTimeout(timeout)
      iframe.removeEventListener("error", onError)
      window.removeEventListener("message", onReady)
    }
    const onError = () => {
      cleanup()
      reject(new Error("Slice wallet frame failed to load."))
    }
    const onReady = (event: MessageEvent<SliceWalletProtocolValue>) => {
      if (
        event.source !== iframe.contentWindow ||
        event.origin !== url.origin ||
        !isFrameReadyMessage(event.data)
      ) {
        return
      }
      cleanup()
      resolve()
    }
    iframe.addEventListener("error", onError, { once: true })
    window.addEventListener("message", onReady)
  })
  document.body.appendChild(iframe)
  try {
    await ready
  } catch (error) {
    iframe.remove()
    throw error
  }
  if (iframe.contentWindow === null)
    throw new Error("Slice wallet frame is unavailable.")

  const channel = new globalThis.MessageChannel()
  const pending = new Map<
    string,
    {
      reject: (error: Error) => void
      resolve: (
        result: Extract<
          SliceWalletFrameResponse,
          { result: object | string | null }
        >["result"]
      ) => void
      timeout: ReturnType<typeof setTimeout>
    }
  >()
  channel.port1.addEventListener(
    "message",
    (event: MessageEvent<SliceWalletProtocolValue>) => {
      if (
        typeof event.data !== "object" ||
        event.data === null ||
        Array.isArray(event.data)
      ) {
        return
      }
      const input = event.data as {
        readonly [key: string]: SliceWalletProtocolValue
      }
      if (typeof input.id !== "string") return
      const request = pending.get(input.id)
      if (request === undefined) return
      let response: SliceWalletFrameResponse
      try {
        response = parseSliceWalletFrameResponse(event.data)
      } catch {
        clearTimeout(request.timeout)
        pending.delete(input.id)
        request.reject(
          new Error("Slice wallet frame returned an invalid response.")
        )
        return
      }
      clearTimeout(request.timeout)
      pending.delete(response.id)
      if ("error" in response) {
        request.reject(
          response.error.code === 4001
            ? new SliceWalletUserRejectedRequestError(response.error.message)
            : new SliceWalletFrameRequestError(
                response.error.code,
                response.error.message
              )
        )
      } else {
        request.resolve(response.result)
      }
    }
  )
  channel.port1.start()

  const send = (
    message:
      | SliceWalletFrameRequest
      | { id: string; method: "connect"; version: 1 }
  ) =>
    new Promise<
      Extract<
        SliceWalletFrameResponse,
        { result: object | string | null }
      >["result"]
    >((resolve, reject) => {
      const timeout = setTimeout(() => {
        pending.delete(message.id)
        reject(
          new Error(`Slice wallet frame ${message.method} request timed out.`)
        )
      }, timeoutMs)
      pending.set(message.id, { reject, resolve, timeout })
      if (message.method === "connect") {
        iframe.contentWindow?.postMessage(message, url.origin, [channel.port2])
      } else {
        channel.port1.postMessage(message)
      }
    })

  await send({
    ...(appOrigin === undefined ? {} : { appOrigin }),
    id: window.crypto.randomUUID(),
    method: "connect",
    version: 1
  })

  return {
    destroy: () => {
      for (const request of pending.values()) {
        clearTimeout(request.timeout)
        request.reject(new Error("Slice wallet frame client was destroyed."))
      }
      pending.clear()
      channel.port1.close()
      iframe.remove()
    },
    request: (request) =>
      send({
        ...request,
        id: window.crypto.randomUUID(),
        version: 1
      } as SliceWalletFrameRequest)
  }
}

/** Connects a dedicated client to Slice ID's isolated signer frame. */
export const connectSliceWalletSignerFrame = ({
  appOrigin,
  document,
  timeoutMs,
  window
}: ConnectSliceWalletSignerFrameParameters): Promise<SliceWalletSignerFrameClient> =>
  connectSignerFrame({
    appOrigin,
    document,
    frameUrl: getSliceIdSignerFrameUrl(),
    timeoutMs,
    window
  })

/**
 * Leases the document's shared signer frame: Slice ID's, or the `frameUrl`
 * of the trusted environment a provider was created for (a browser
 * extension's own frame). Internal to the package: the entry points export
 * only the Slice ID clients.
 */
export const acquireSignerFrame = async ({
  appOrigin,
  document,
  frameUrl = getSliceIdSignerFrameUrl(),
  timeoutMs,
  window
}: ConnectSliceWalletSignerFrameParameters & {
  frameUrl?: string
}): Promise<SliceWalletSignerFrameClient> => {
  const normalizedFrameUrl = new URL(frameUrl).href
  const frameIdentity = `${normalizedFrameUrl}#app-origin=${appOrigin ?? "parent"}`
  let documentFrames = sharedSignerFrames.get(document)
  if (documentFrames === undefined) {
    documentFrames = new Map()
    sharedSignerFrames.set(document, documentFrames)
  }
  let shared = documentFrames.get(frameIdentity)
  if (shared === undefined) {
    let created!: SharedSignerFrame
    const client = connectSignerFrame({
      ...(appOrigin === undefined ? {} : { appOrigin }),
      document,
      frameUrl: normalizedFrameUrl,
      ...(timeoutMs === undefined ? {} : { timeoutMs }),
      window
    }).catch((error) => {
      if (documentFrames.get(frameIdentity) === created) {
        documentFrames.delete(frameIdentity)
      }
      throw error
    })
    created = { client, references: 0 }
    shared = created
    documentFrames.set(frameIdentity, shared)
  }

  const leased = shared
  leased.references += 1
  let client: SliceWalletSignerFrameClient
  try {
    client = await leased.client
  } catch (error) {
    leased.references -= 1
    throw error
  }
  let released = false
  return {
    destroy: () => {
      if (released) return
      released = true
      leased.references -= 1
      if (
        leased.references === 0 &&
        documentFrames.get(frameIdentity) === leased
      ) {
        documentFrames.delete(frameIdentity)
        client.destroy()
      }
    },
    request: (request) => client.request(request)
  }
}

/**
 * Shares Slice ID's isolated signer frame across provider and React
 * integrations in the same document. Each caller owns a lease and must
 * destroy it on teardown.
 */
export const acquireSliceWalletSignerFrame = ({
  appOrigin,
  document,
  timeoutMs,
  window
}: ConnectSliceWalletSignerFrameParameters): Promise<SliceWalletSignerFrameClient> =>
  acquireSignerFrame({ appOrigin, document, timeoutMs, window })
