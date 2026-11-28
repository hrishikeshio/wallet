import { getSliceServiceOrigin } from "@slicekit/wallet/service-origins"
import type { Address, Hex } from "viem"
import type {
  JsonValue,
  SliceSenderAccountFetch,
  SliceSlicerAddressResolver,
  SliceUserOperationPolicyFetch
} from "../../types/userOperation"
import { isHexString, isJsonObject } from "./sliceUserOperationPolicy"

/** Slot defined by ERC-1967 for the proxy implementation address. */
const erc1967ImplementationSlot =
  "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc" satisfies Hex

/**
 * Whether a request sent with `redirect: "manual"` (Workers take no
 * `"error"`) was answered with a redirect left unfollowed: a browser's
 * opaque one, or a 3xx elsewhere.
 */
export const isSliceRedirectResponse = ({
  type,
  status
}: {
  type: string
  status: number
}) => type === "opaqueredirect" || (status >= 300 && status < 400)

export const createSliceProxyResponse = (response: Response) => {
  const headers = new Headers()
  const contentType = response.headers.get("content-type")
  if (contentType !== null) headers.set("content-type", contentType)
  return new Response(response.body, { headers, status: response.status })
}

/** Asks the Slice API whether an address is a slicer, through `fetchSlicer`. */
export const createSliceSlicerAddressResolver = ({
  fetchSlicer
}: {
  fetchSlicer: SliceUserOperationPolicyFetch
}): SliceSlicerAddressResolver => {
  return async (address: Address) => {
    const url = `${getSliceServiceOrigin("api")}/v1/slicers/validate-address/${encodeURIComponent(address)}`
    let response: Response
    try {
      response = await fetchSlicer(url, { method: "GET" })
    } catch {
      return false
    }
    if (!response.ok) return false
    let body: JsonValue
    try {
      body = (await response.json()) as JsonValue
    } catch {
      return false
    }
    return isJsonObject(body) && body.isSlicer === true
  }
}

/** Reads sender code and its ERC-1967 implementation slot in one RPC batch. */
export const createSliceSenderAccountFetch = ({
  fetchRpc = fetch,
  rpcUrl
}: {
  fetchRpc?: SliceUserOperationPolicyFetch
  rpcUrl: string
}): SliceSenderAccountFetch => {
  return async (sender) => {
    let response: Response
    try {
      response = await fetchRpc(rpcUrl, {
        body: JSON.stringify([
          {
            jsonrpc: "2.0",
            id: 1,
            method: "eth_getCode",
            params: [sender, "latest"]
          },
          {
            jsonrpc: "2.0",
            id: 2,
            method: "eth_getStorageAt",
            params: [sender, erc1967ImplementationSlot, "latest"]
          }
        ]),
        headers: { "content-type": "application/json" },
        method: "POST"
      })
    } catch {
      return null
    }
    if (!response.ok) return null
    let body: JsonValue
    try {
      body = (await response.json()) as JsonValue
    } catch {
      return null
    }
    if (!Array.isArray(body)) return null
    const results = new Map<number, JsonValue | undefined>()
    for (const item of body) {
      if (isJsonObject(item) && typeof item.id === "number") {
        results.set(item.id, item.result)
      }
    }
    const code = results.get(1)
    const implementation = results.get(2)
    if (!isHexString(code) || !isHexString(implementation)) return null
    return { code, erc1967Implementation: implementation }
  }
}
