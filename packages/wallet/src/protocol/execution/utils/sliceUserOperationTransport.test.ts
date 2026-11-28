import { describe, expect, it, mock } from "bun:test"
import { type Hex, keccak256, pad } from "viem"
import { entryPoint09Address } from "viem/account-abstraction"
import { base } from "viem/chains"
import { getSliceWalletChainPolicy } from "../../chains"
import {
  getSliceWalletAccountSnapshot,
  isAcceptedSliceWalletSenderUserOperation,
  sliceKernelSenderCode
} from "./sliceUserOperationPolicy"
import {
  createSliceProxyResponse,
  createSliceSenderAccountFetch,
  createSliceSlicerAddressResolver,
  isSliceRedirectResponse
} from "./sliceUserOperationTransport"

const sender = "0x1111111111111111111111111111111111111111"
const implementation = "0x2222222222222222222222222222222222222222"
const erc1967ImplementationSlot =
  "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"

describe("Slice user-operation transport", () => {
  it("recognizes manual redirects in browsers and Workers", () => {
    expect(isSliceRedirectResponse({ type: "opaqueredirect", status: 0 })).toBe(
      true
    )
    expect(isSliceRedirectResponse({ type: "error", status: 0 })).toBe(false)
    expect(isSliceRedirectResponse(new Response(null, { status: 307 }))).toBe(
      true
    )
    expect(isSliceRedirectResponse(new Response(null, { status: 200 }))).toBe(
      false
    )
  })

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

describe("a Slice account's state without a read", () => {
  it("is the Kernel proxy's code over Slice's Kernel implementation, which the sender check takes as the chain's", async () => {
    const snapshot = getSliceWalletAccountSnapshot(base.id)
    if (snapshot === null) throw new Error("Expected Base's Slice account.")
    expect(keccak256(snapshot.code)).toBe(sliceKernelSenderCode.codeHash)
    expect(snapshot.erc1967Implementation).toBe(
      pad(
        getSliceWalletChainPolicy(
          base.id
        ).contracts.kernelImplementation.address.toLowerCase() as Hex,
        { size: 32 }
      )
    )
    expect(
      await isAcceptedSliceWalletSenderUserOperation({
        acceptedChainIds: [base.id],
        chainId: base.id,
        entryPoint: entryPoint09Address,
        fetchSenderAccount: async () => snapshot,
        userOperation: { callData: "0x", nonce: "0x0", sender }
      })
    ).toBe(true)
    // A chain with no Slice deployment has no such account.
    expect(getSliceWalletAccountSnapshot(137)).toBeNull()
  })
})
