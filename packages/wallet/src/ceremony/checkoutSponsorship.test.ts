import { afterEach, expect, mock, test } from "bun:test"
import { entryPoint09Address } from "viem/account-abstraction"
import type { SliceWalletProtocolValue } from "../protocol/index"
import { sliceWalletCheckoutPaymasterBodyLimit } from "./checkoutProtocol"
import { createSliceWalletCheckoutPaymasterRelay } from "./checkoutSponsorship"

const account = "0x1111111111111111111111111111111111111111"
const nonce = `0x${"ab".repeat(32)}` as const
const id = `0x${"cd".repeat(16)}` as const
const baseRegistryPaymaster =
  "https://id-registry.slice.so/v1/wallet-rpc/8453/paymaster"

const rpcBody = ({
  chainId = "0x2105",
  entryPoint = entryPoint09Address,
  method = "pm_getPaymasterData",
  sender = account
}: {
  chainId?: string
  entryPoint?: string
  method?: string
  sender?: string
} = {}) =>
  JSON.stringify({
    id: 3,
    jsonrpc: "2.0",
    method,
    params: [
      {
        callData: "0x1234",
        callGasLimit: "0x1",
        maxFeePerGas: "0x2",
        maxPriorityFeePerGas: "0x1",
        nonce: "0x0",
        paymaster: "0x2222222222222222222222222222222222222222",
        paymasterData: "0x",
        preVerificationGas: "0x1",
        sender,
        verificationGasLimit: "0x1"
      },
      entryPoint,
      chainId
    ]
  })

const channels: MessageChannel[] = []
afterEach(() => {
  for (const channel of channels.splice(0)) {
    channel.port1.close()
    channel.port2.close()
  }
})

/** The relay on the host's end; Slice ID's end reads its answers. */
const setup = (
  fetchSponsorshipRequest?: (request: Request) => Promise<Response>
) => {
  const channel = new MessageChannel()
  channels.push(channel)
  const answers: SliceWalletProtocolValue[] = []
  channel.port2.addEventListener("message", (event) => answers.push(event.data))
  channel.port2.start()
  const relay = createSliceWalletCheckoutPaymasterRelay({
    account,
    chainId: 8453,
    ...(fetchSponsorshipRequest === undefined
      ? {}
      : { fetchSponsorshipRequest }),
    nonce,
    port: channel.port1
  })
  const answered = async (count = 1) => {
    for (let wait = 0; answers.length < count && wait < 100; wait += 1)
      await new Promise((resolve) => setTimeout(resolve, 5))
    return answers
  }
  return { answered, relay }
}

const request = (body: string, requestId: string = id) => ({
  body,
  id: requestId,
  nonce,
  type: "slice-wallet:paymaster-request",
  version: 1
})

test("sends Slice ID's paymaster request through the app's route exactly, and answers with its response", async () => {
  const answer = JSON.stringify({
    id: 3,
    jsonrpc: "2.0",
    result: {
      paymaster: "0x2222222222222222222222222222222222222222",
      paymasterData: "0x5678"
    }
  })
  const forwarded: {
    body: string
    contentType: string | null
    method: string
    redirect: RequestRedirect
    url: string
  }[] = []
  const fetchSponsorshipRequest = mock(async (sent: Request) => {
    forwarded.push({
      body: await sent.text(),
      contentType: sent.headers.get("content-type"),
      method: sent.method,
      redirect: sent.redirect,
      url: sent.url
    })
    return new Response(answer, {
      headers: { "content-type": "application/json" },
      status: 200
    })
  })
  const f = setup(fetchSponsorshipRequest)
  const body = rpcBody()
  f.relay(request(body))
  expect(await f.answered()).toEqual([
    {
      body: answer,
      id,
      nonce,
      status: 200,
      type: "slice-wallet:paymaster-response",
      version: 1
    }
  ])
  expect(forwarded).toEqual([
    {
      body,
      contentType: "application/json",
      method: "POST",
      redirect: "manual",
      url: baseRegistryPaymaster
    }
  ])
})

test("passes on the route's refusal as it is", async () => {
  const refusal = JSON.stringify({
    error: {
      code: -32000,
      message: "No Slice ID paymaster sponsors this operation"
    },
    id: 3,
    jsonrpc: "2.0"
  })
  const f = setup(async () => new Response(refusal, { status: 403 }))
  f.relay(request(rpcBody({ method: "pm_getPaymasterStubData" })))
  expect(await f.answered()).toEqual([
    {
      body: refusal,
      id,
      nonce,
      status: 403,
      type: "slice-wallet:paymaster-response",
      version: 1
    }
  ])
})

test.each([
  ["another method", rpcBody({ method: "eth_sendUserOperation" }), 403],
  [
    "the accepted tokens method",
    JSON.stringify({
      id: 3,
      jsonrpc: "2.0",
      method: "pm_getAcceptedPaymentTokens",
      params: [entryPoint09Address, "0x2105", {}]
    }),
    403
  ],
  [
    "another sender",
    rpcBody({ sender: "0x3333333333333333333333333333333333333333" }),
    403
  ],
  ["another chain", rpcBody({ chainId: "0xa" }), 403],
  [
    "another EntryPoint",
    rpcBody({ entryPoint: "0x0000000071727De22E5E9d8BAf0edAc6f37da032" }),
    403
  ],
  [
    "a body past the size bound",
    rpcBody().padEnd(sliceWalletCheckoutPaymasterBodyLimit + 1, " "),
    400
  ],
  ["a body that isn't JSON", "{", 400]
] as const)("refuses %s without sending it", async (_, body, status) => {
  const fetchSponsorshipRequest = mock(async () => Response.json({}))
  const f = setup(fetchSponsorshipRequest)
  f.relay(request(body))
  const [answer] = await f.answered()
  expect(fetchSponsorshipRequest).not.toHaveBeenCalled()
  expect(answer).toMatchObject({
    id,
    nonce,
    status,
    type: "slice-wallet:paymaster-response",
    version: 1
  })
})

test("refuses every request where the app offers no session route", async () => {
  const f = setup()
  f.relay(request(rpcBody()))
  expect(await f.answered()).toEqual([
    expect.objectContaining({ id, status: 403 })
  ])
})

test("follows no redirect from the app's route", async () => {
  const fetchSponsorshipRequest = mock(
    async () =>
      new Response(null, {
        headers: { location: "https://elsewhere.example/paymaster" },
        status: 307
      })
  )
  const f = setup(fetchSponsorshipRequest)
  f.relay(request(rpcBody()))
  expect(await f.answered()).toEqual([
    expect.objectContaining({ id, status: 502 })
  ])
  expect(fetchSponsorshipRequest).toHaveBeenCalledTimes(1)
})

test("sends one request per id while it is in flight", async () => {
  let release = () => {}
  const fetchSponsorshipRequest = mock(
    () =>
      new Promise<Response>((resolve) => {
        release = () => resolve(Response.json({ id: 3, jsonrpc: "2.0" }))
      })
  )
  const f = setup(fetchSponsorshipRequest)
  f.relay(request(rpcBody()))
  f.relay(request(rpcBody()))
  expect(fetchSponsorshipRequest).toHaveBeenCalledTimes(1)
  release()
  expect(await f.answered()).toHaveLength(1)
  // Answered, the id may be asked again.
  f.relay(request(rpcBody()))
  expect(fetchSponsorshipRequest).toHaveBeenCalledTimes(2)
})

test("throws on a request for another checkout", () => {
  const f = setup(async () => Response.json({}))
  expect(() =>
    f.relay({ ...request(rpcBody()), nonce: `0x${"00".repeat(32)}` })
  ).toThrow("Paymaster request nonce does not match.")
})
