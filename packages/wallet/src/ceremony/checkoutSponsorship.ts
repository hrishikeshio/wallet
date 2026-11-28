import { type Address, type Hex, isAddressEqual } from "viem"
import {
  createJsonRpcError,
  isSlicePaymasterSponsorshipRequest,
  isSliceRedirectResponse,
  type JsonValue,
  parseSliceChainId,
  parseSlicePaymasterRequest
} from "../protocol/execution"
import {
  getSliceWalletPaymasterUrl,
  type SliceWalletProtocolValue,
  sliceWalletEntryPoint
} from "../protocol/index"
import type { SliceWalletCheckoutPaymasterResponse } from "../types"
import {
  parseSliceWalletCheckoutPaymasterRequest,
  sliceWalletCheckoutPaymasterBodyLimit
} from "./checkoutProtocol"
import { hexValue, record } from "./validation"

/** How long the app's session route has to answer one paymaster request. */
const paymasterAnswerTimeoutMs = 10_000

const isWithinBodyLimit = (body: string) =>
  new TextEncoder().encode(body).byteLength <=
  sliceWalletCheckoutPaymasterBodyLimit

/** A request's id, where it carries a readable one. */
const readRequestId = (value: SliceWalletProtocolValue) => {
  try {
    return hexValue(record(value, "Paymaster request").id, "id", 16)
  } catch {
    return null
  }
}

/**
 * Answers Slice ID's paymaster requests for one checkout with the app's own
 * session route (`fetchSponsorshipRequest`): an ERC-7677 sponsorship request
 * for the account's operation on the checkout's chain, at Slice ID's
 * EntryPoint, is sent there exactly as Slice ID wrote it, and its answer
 * goes back under the request's id. Any other request (another method, past
 * the size bound, another sender, chain or EntryPoint) is refused unsent.
 * One request per id is in flight; a repeat of one still in flight is
 * ignored. Slice ID checks every answer itself.
 */
export const createSliceWalletCheckoutPaymasterRelay = ({
  account,
  chainId,
  fetchSponsorshipRequest,
  nonce,
  port
}: {
  account: Address
  chainId: number
  fetchSponsorshipRequest?: (request: Request) => Promise<Response>
  nonce: Hex
  port: MessagePort
}) => {
  const inFlight = new Set<Hex>()
  const answer = (
    id: Hex,
    {
      body,
      status
    }: Pick<SliceWalletCheckoutPaymasterResponse, "body" | "status">
  ) =>
    port.postMessage({
      body,
      id,
      nonce,
      status,
      type: "slice-wallet:paymaster-response",
      version: 1
    } satisfies SliceWalletCheckoutPaymasterResponse)
  const refuse = (id: Hex, status: number, message: string) =>
    answer(id, {
      body: JSON.stringify(createJsonRpcError({ code: -32000, message })),
      status
    })
  const relay = async (
    id: Hex,
    send: (request: Request) => Promise<Response>,
    url: string,
    body: string
  ) => {
    inFlight.add(id)
    try {
      const response = await send(
        new Request(url, {
          body,
          headers: { "content-type": "application/json" },
          method: "POST",
          redirect: "manual",
          signal: AbortSignal.timeout(paymasterAnswerTimeoutMs)
        })
      )
      if (isSliceRedirectResponse(response)) {
        await response.body?.cancel()
        refuse(id, 502, "The paymaster request was redirected.")
        return
      }
      const text = await response.text()
      if (!isWithinBodyLimit(text)) {
        refuse(id, 502, "The paymaster answer is too large.")
        return
      }
      answer(id, { body: text, status: response.status })
    } catch {
      refuse(id, 502, "The paymaster request failed.")
    } finally {
      inFlight.delete(id)
    }
  }
  return (value: SliceWalletProtocolValue) => {
    let message: ReturnType<typeof parseSliceWalletCheckoutPaymasterRequest>
    try {
      message = parseSliceWalletCheckoutPaymasterRequest(value)
    } catch {
      // Unreadable, or past the size bound: refused under its id, if any.
      const id = readRequestId(value)
      if (id !== null) refuse(id, 400, "The paymaster request is invalid.")
      return
    }
    if (message.nonce !== nonce)
      throw new Error("Paymaster request nonce does not match.")
    if (inFlight.has(message.id)) return
    let body: JsonValue
    try {
      body = JSON.parse(message.body) as JsonValue
    } catch {
      refuse(message.id, 400, "The paymaster request is invalid.")
      return
    }
    const rpc = parseSlicePaymasterRequest(body)
    const url = getSliceWalletPaymasterUrl(chainId)
    if (
      fetchSponsorshipRequest === undefined ||
      url === undefined ||
      rpc === null ||
      !isSlicePaymasterSponsorshipRequest(rpc) ||
      !isAddressEqual(rpc.params[0].sender, account) ||
      !isAddressEqual(rpc.params[1], sliceWalletEntryPoint.address) ||
      parseSliceChainId(rpc.params[2]) !== chainId
    ) {
      refuse(message.id, 403, "Not this checkout's paymaster request.")
      return
    }
    void relay(message.id, fetchSponsorshipRequest, url, message.body)
  }
}
