import { describe, expect, it, mock } from "bun:test"
import { pad } from "viem"
import {
  createSliceProxyResponse,
  createSliceSenderAccountFetch,
  createSliceSlicerAddressResolver
} from "./sliceUserOperationTransport"

const sender = "0x1111111111111111111111111111111111111111"
const implementation = "0x2222222222222222222222222222222222222222"
const erc1967ImplementationSlot =
  "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"

describe("Slice user-operation transport", () => {
  it("fetches sender code and ERC-1967 state in one batch", async () => {
    const fetchRpc = mock(
      async (_input: RequestInfo | URL, _init?: RequestInit) =>
        Response.json([
          { id: 2, jsonrpc: "2.0", result: pad(implementation, { size: 32 }) },
          { id: 1, jsonrpc: "2.0", result: "0x6001" }
        ])
    )

    const snapshot = await createSliceSenderAccountFetch({
      fetchRpc,
      rpcUrl: "https://rpc.example"
    })(sender)

    expect(snapshot).toEqual({
      code: "0x6001",
      erc1967Implementation: pad(implementation, { size: 32 })
    })
    const [, init] = fetchRpc.mock.calls[0] ?? []
    expect(JSON.parse(String(init?.body))).toEqual([
      {
        id: 1,
        jsonrpc: "2.0",
        method: "eth_getCode",
        params: [sender, "latest"]
      },
      {
        id: 2,
        jsonrpc: "2.0",
        method: "eth_getStorageAt",
        params: [sender, erc1967ImplementationSlot, "latest"]
      }
    ])
  })

  it("reads the next block's base fee in the same batch when asked, and goes on without it", async () => {
    const answers = (feeHistory: object) =>
      mock(async (_input: RequestInfo | URL, _init?: RequestInit) =>
        Response.json([
          { id: 1, jsonrpc: "2.0", result: "0x6001" },
          { id: 2, jsonrpc: "2.0", result: pad(implementation, { size: 32 }) },
          { id: 3, jsonrpc: "2.0", ...feeHistory }
        ])
      )
    const fetchRpc = answers({
      result: {
        baseFeePerGas: ["0x3b9aca00", "0x4190ab00"],
        gasUsedRatio: [0.6],
        oldestBlock: "0x10"
      }
    })

    const snapshot = await createSliceSenderAccountFetch({
      fetchRpc,
      readBaseFee: true,
      rpcUrl: "https://rpc.example"
    })(sender)

    // The next block's: the last of the two.
    expect(snapshot).toEqual({
      baseFeePerGas: 1_100_000_000n,
      code: "0x6001",
      erc1967Implementation: pad(implementation, { size: 32 })
    })
    expect(fetchRpc).toHaveBeenCalledTimes(1)
    const [, init] = fetchRpc.mock.calls[0] ?? []
    expect(JSON.parse(String(init?.body))[2]).toEqual({
      id: 3,
      jsonrpc: "2.0",
      method: "eth_feeHistory",
      params: ["0x1", "latest", []]
    })
    expect(
      await createSliceSenderAccountFetch({
        fetchRpc: answers({ error: { code: -32601, message: "Not found" } }),
        readBaseFee: true,
        rpcUrl: "https://rpc.example"
      })(sender)
    ).toEqual({
      code: "0x6001",
      erc1967Implementation: pad(implementation, { size: 32 })
    })
  })

  it("resolves slicer addresses with the Slice API, fail-closed", async () => {
    const fetchSlicer = mock(
      async (_input: RequestInfo | URL, _init?: RequestInit) =>
        Response.json({ isSlicer: true })
    )
    const resolve = createSliceSlicerAddressResolver({ fetchSlicer })

    expect(await resolve(sender)).toBe(true)
    expect(fetchSlicer).toHaveBeenCalledWith(
      `https://api.slice.so/v1/slicers/validate-address/${sender}`,
      { method: "GET" }
    )
    for (const answer of [
      async () => Response.json({ isSlicer: false }),
      async () => Response.json({ isSlicer: true }, { status: 404 }),
      async () => new Response("not json"),
      async () => {
        throw new Error("offline")
      }
    ]) {
      expect(
        await createSliceSlicerAddressResolver({ fetchSlicer: answer })(sender)
      ).toBe(false)
    }
  })

  it("preserves only forwarding-safe response metadata", async () => {
    const response = createSliceProxyResponse(
      new Response("upstream", {
        headers: {
          "content-type": "application/json",
          "x-upstream-secret": "hidden"
        },
        status: 429
      })
    )

    expect(response.status).toBe(429)
    expect(response.headers.get("content-type")).toBe("application/json")
    expect(response.headers.get("x-upstream-secret")).toBeNull()
    expect(await response.text()).toBe("upstream")
  })
})
