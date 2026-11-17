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

/** The next block's base fee in an `eth_feeHistory` answer: its last entry. */
const readNextBaseFee = (feeHistory: JsonValue | undefined) => {
  if (!isJsonObject(feeHistory) || !Array.isArray(feeHistory.baseFeePerGas))
    return undefined
  const next = feeHistory.baseFeePerGas.at(-1)
  return isHexString(next) ? BigInt(next) : undefined
}

/**
 * Reads sender code and its ERC-1967 implementation slot in one RPC batch,
 * and with `readBaseFee` the next block's base fee in the same batch
 * (`eth_feeHistory`): no request of its own. A base fee the node doesn't
 * answer is left out; the sender's state still stands.
 */
export const createSliceSenderAccountFetch = ({
  fetchRpc = fetch,
  readBaseFee = false,
  rpcUrl
}: {
  fetchRpc?: SliceUserOperationPolicyFetch
  readBaseFee?: boolean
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
          },
          ...(readBaseFee
            ? [
                {
                  jsonrpc: "2.0",
                  id: 3,
                  method: "eth_feeHistory",
                  params: ["0x1", "latest", []]
                }
              ]
            : [])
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
    const baseFeePerGas = readBaseFee
      ? readNextBaseFee(results.get(3))
      : undefined
    return {
      code,
      erc1967Implementation: implementation,
      ...(baseFeePerGas === undefined ? {} : { baseFeePerGas })
    }
  }
}
