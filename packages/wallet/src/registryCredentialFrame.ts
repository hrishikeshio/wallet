import { getSliceServiceOrigin } from "@slicekit/wallet/service-origins"
import { z } from "zod/mini"
import type { SliceWalletProtocolValue } from "./protocol/index"

const responseSchema = z.object({
  type: z.literal("slice-wallet:credential-result"),
  nonce: z.string(),
  status: z.number().check(z.minimum(200), z.maximum(599), z.int()),
  body: z.string().check(z.maxLength(8192))
})

/** A separate public-data frame: the signer frame retains its no-network policy. */
export const readSliceWalletCredentialThroughFrame = (
  accountAddress: string,
  credentialIdHash: string
): Promise<Response> => {
  const origin = getSliceServiceOrigin("id")
  const nonce = Array.from(crypto.getRandomValues(new Uint8Array(16)), (byte) =>
    byte.toString(16).padStart(2, "0")
  ).join("")
  const url = new URL("/credential-frame", origin)
  url.hash = new URLSearchParams({
    accountAddress,
    credentialIdHash,
    nonce,
    appOrigin: location.origin
  }).toString()
  const frame = document.createElement("iframe")
  frame.src = url.href
  frame.hidden = true
  frame.title = "Slice ID credential metadata"
  frame.referrerPolicy = "no-referrer"
  return new Promise((resolve, reject) => {
    const finish = () => {
      clearTimeout(timeout)
      window.removeEventListener("message", receive)
      frame.remove()
    }
    const receive = (event: MessageEvent<SliceWalletProtocolValue>) => {
      if (event.origin !== origin || event.source !== frame.contentWindow)
        return
      const result = responseSchema.safeParse(event.data)
      if (!result.success || result.data.nonce !== nonce) return
      finish()
      resolve(
        new Response(
          [204, 304].includes(result.data.status) ? null : result.data.body,
          {
            status: result.data.status,
            headers: { "Content-Type": "application/json" }
          }
        )
      )
    }
    const timeout = setTimeout(() => {
      finish()
      reject(new Error("Slice ID credential lookup timed out."))
    }, 20_000)
    window.addEventListener("message", receive)
    frame.addEventListener(
      "error",
      () => {
        finish()
        reject(new Error("Slice ID credential frame could not load."))
      },
      { once: true }
    )
    ;(document.body ?? document.documentElement).appendChild(frame)
  })
}
