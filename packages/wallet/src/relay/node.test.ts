import { afterEach, describe, expect, spyOn, test } from "bun:test"
import { createSliceWalletRelayNode } from "./node"

/** A node whose HTTP answers come from `answer`, each request written down. */
const nodeAnswering = (answer: () => Response) => {
  const requests: RequestInit[] = []
  const node = createSliceWalletRelayNode({
    fetch: async (_, init) => {
      requests.push(init)
      return answer()
    },
    url: "https://node.example"
  })
  return { node, requests }
}

const json = (body: object, status = 200) =>
  new Response(JSON.stringify(body), {
    headers: { "content-type": "application/json" },
    status
  })

/** Each test's spies on the global timers, restored after it. */
const spies: { mockRestore: () => void }[] = []
afterEach(() => {
  for (const spy of spies.splice(0)) spy.mockRestore()
})

describe("a relay node's answer", () => {
  test("is the node's result, or its refusal with its code", async () => {
    expect(
      await nodeAnswering(() =>
        json({ id: 1, jsonrpc: "2.0", result: "0x1" })
      ).node.request("eth_chainId", [])
    ).toEqual({ result: "0x1" })
    expect(
      await nodeAnswering(() =>
        json({
          error: { code: -32_000, message: "nonce too low" },
          id: 1,
          jsonrpc: "2.0"
        })
      ).node.request("eth_sendRawTransaction", ["0x01"])
    ).toEqual({ error: { code: -32_000, message: "nonce too low" } })
  })

  test("is no answer for an HTTP error, whatever its body says: a 429 or a 5xx refuses nothing", async () => {
    for (const status of [429, 500, 503])
      expect(
        await nodeAnswering(() =>
          json(
            {
              error: { code: -32_005, message: "rate limited" },
              id: 1,
              jsonrpc: "2.0"
            },
            status
          )
        ).node.request("eth_sendRawTransaction", ["0x01"])
      ).toEqual({ unreachable: true })
  })

  test("is no answer for the node's internal error (-32603): a transaction it answers so may have been taken", async () => {
    expect(
      await nodeAnswering(() =>
        json({
          error: { code: -32_603, message: "internal error" },
          id: 1,
          jsonrpc: "2.0"
        })
      ).node.request("eth_sendRawTransactionSync", ["0x01"])
    ).toEqual({ unreachable: true })
  })

  test("is no answer for a body that is no JSON-RPC answer", async () => {
    expect(
      await nodeAnswering(() => new Response("<html></html>")).node.request(
        "eth_chainId",
        []
      )
    ).toEqual({ unreachable: true })
    expect(
      await nodeAnswering(() => json({ id: 1, jsonrpc: "2.0" })).node.request(
        "eth_chainId",
        []
      )
    ).toEqual({ unreachable: true })
  })

  test("clears its request's timer once the answer is read, and aborts nothing", async () => {
    const set = spyOn(globalThis, "setTimeout")
    const cleared = spyOn(globalThis, "clearTimeout")
    spies.push(set, cleared)
    const { node, requests } = nodeAnswering(() =>
      json({ id: 1, jsonrpc: "2.0", result: "0x1" })
    )
    await node.request("eth_chainId", [])
    expect(set).toHaveBeenCalledTimes(1)
    expect(cleared).toHaveBeenCalledWith(set.mock.results[0]?.value)
    expect(requests[0]?.signal?.aborted).toBe(false)
  })
})
