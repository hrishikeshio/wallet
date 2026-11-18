import { afterEach, describe, expect, spyOn, test } from "bun:test"
import { getSliceWalletExecutionSafetyEnvelope } from "../executionSafety"
import type { SliceWalletRelayNode } from "../types/relay"
import type { SliceWalletRpcValue } from "../types/rpc"
import { createSliceWalletRelayNode, readSliceWalletRelayFees } from "./node"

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

/** A node answering the two fee reads; every request written down. */
const feeNode = ({
  baseFees,
  tip
}: {
  baseFees: SliceWalletRpcValue
  tip: SliceWalletRpcValue | null
}) => {
  const requests: { method: string; params: readonly SliceWalletRpcValue[] }[] =
    []
  const node: SliceWalletRelayNode = {
    request: async (method, params) => {
      requests.push({ method, params })
      if (method === "eth_feeHistory")
        return { result: { baseFeePerGas: baseFees, oldestBlock: "0x10" } }
      if (method === "eth_maxPriorityFeePerGas")
        return tip === null ? { unreachable: true } : { result: tip }
      throw new Error(`Unexpected ${method}.`)
    }
  }
  return { node, requests }
}

describe("the relayer's fees on a chain", () => {
  test("price the next block's base fee, the second of one block's history, and the node's tip", async () => {
    const { node, requests } = feeNode({
      baseFees: ["0x64", "0xc8"],
      tip: "0x5"
    })
    expect(await readSliceWalletRelayFees(node, 8453)).toEqual({
      baseFeePerGas: 200n,
      fees: { maxFeePerGas: 405n, maxPriorityFeePerGas: 5n },
      status: "priced",
      tip: 5n
    })
    expect(requests).toEqual([
      { method: "eth_feeHistory", params: ["0x1", "latest", []] },
      { method: "eth_maxPriorityFeePerGas", params: [] }
    ])
  })

  test("cut the tip to the chain's cap, and answer the node's own", async () => {
    const { maxPriorityFeePerGas } = getSliceWalletExecutionSafetyEnvelope(8453)
    const tip = maxPriorityFeePerGas + 1n
    const { node } = feeNode({
      baseFees: ["0x1", "0x1"],
      tip: `0x${tip.toString(16)}`
    })
    expect(await readSliceWalletRelayFees(node, 8453)).toEqual({
      baseFeePerGas: 1n,
      fees: {
        maxFeePerGas: 2n + maxPriorityFeePerGas,
        maxPriorityFeePerGas
      },
      status: "priced",
      tip
    })
  })

  test("are unreadable without both answers, or another history", async () => {
    for (const answers of [
      { baseFees: ["0x64", "0xc8"], tip: null },
      { baseFees: ["0x64"], tip: "0x5" },
      { baseFees: ["0x64", "0xc8", "0x12c"], tip: "0x5" },
      { baseFees: ["0x64", "200"], tip: "0x5" },
      { baseFees: null, tip: "0x5" },
      { baseFees: ["0x64", "0xc8"], tip: "5" }
    ])
      expect(
        await readSliceWalletRelayFees(feeNode(answers).node, 8453)
      ).toEqual({ status: "unreadable" })
  })

  test("are above the cap where twice the base fee and the tip pass the chain's most", async () => {
    const { maxFeePerGas } = getSliceWalletExecutionSafetyEnvelope(8453)
    const baseFee = maxFeePerGas / 2n
    const hex = (value: bigint) => `0x${value.toString(16)}`
    expect(
      await readSliceWalletRelayFees(
        feeNode({ baseFees: ["0x1", hex(baseFee)], tip: "0x0" }).node,
        8453
      )
    ).toMatchObject({ status: "priced" })
    expect(
      await readSliceWalletRelayFees(
        feeNode({ baseFees: ["0x1", hex(baseFee)], tip: "0x1" }).node,
        8453
      )
    ).toEqual({ status: "above_cap" })
  })
})
