import { afterEach, beforeEach, describe, expect, test } from "bun:test"
import { custom, numberToHex } from "viem"
import { anvil, base } from "viem/chains"
import { sliceWalletSupportedChainIds } from "../protocol/chains"
import { createSliceWalletProvider } from "./canonicalProvider"

const serviceOriginsHook = Symbol.for("slice.serviceOrigins")

describe("canonical Slice Wallet provider", () => {
  // Anvil runs only against Slice's local services.
  beforeEach(() => {
    Reflect.set(globalThis, serviceOriginsHook, {
      id: "http://localhost:3003"
    })
  })
  afterEach(() => {
    Reflect.deleteProperty(globalThis, serviceOriginsHook)
  })

  test("passes the injected HTTP client through to RPC requests", async () => {
    const previousWindow = Object.getOwnPropertyDescriptor(globalThis, "window")
    const previousDocument = Object.getOwnPropertyDescriptor(
      globalThis,
      "document"
    )
    Object.defineProperty(globalThis, "window", {
      configurable: true,
      value: { location: { origin: "https://app.example" } }
    })
    Object.defineProperty(globalThis, "document", {
      configurable: true,
      value: {}
    })
    const requests: Request[] = []
    const fetchImpl: typeof fetch = Object.assign(
      async (input: Parameters<typeof fetch>[0], init?: RequestInit) => {
        const request = new Request(input, init)
        requests.push(request.clone())
        return Response.json({ jsonrpc: "2.0", id: 1, result: "0x2a" })
      },
      { preconnect: () => {} }
    )
    const provider = createSliceWalletProvider(
      {
        chainIds: [anvil.id],
        transports: {
          [anvil.id]: {
            rpcUrl: "http://localhost:8545",
            bundlerUrl: "http://localhost:4337"
          }
        }
      },
      { fetch: fetchImpl }
    )
    try {
      expect(await provider.request({ method: "eth_blockNumber" })).toBe("0x2a")
      expect(requests).toHaveLength(1)
      expect(await requests[0]?.json()).toMatchObject({
        method: "eth_blockNumber",
        params: []
      })
    } finally {
      provider.destroy()
      if (previousWindow)
        Object.defineProperty(globalThis, "window", previousWindow)
      else Reflect.deleteProperty(globalThis, "window")
      if (previousDocument)
        Object.defineProperty(globalThis, "document", previousDocument)
      else Reflect.deleteProperty(globalThis, "document")
    }
  })
  // An app's transport serves a production chain alone: the local chain
  // takes an explicit loopback RPC. It runs once a production chain is
  // admitted, which the root validator's deployment there awaits.
  test.skipIf(!sliceWalletSupportedChainIds.includes(base.id))(
    "reads through the app's chain transport unless the app names the chain's RPC",
    async () => {
      const previousWindow = Object.getOwnPropertyDescriptor(
        globalThis,
        "window"
      )
      const previousDocument = Object.getOwnPropertyDescriptor(
        globalThis,
        "document"
      )
      Object.defineProperty(globalThis, "window", {
        configurable: true,
        value: { location: { origin: "https://app.example" } }
      })
      Object.defineProperty(globalThis, "document", {
        configurable: true,
        value: {}
      })
      const transportMethods: string[] = []
      const appTransport = custom({
        request: async ({ method }) => {
          transportMethods.push(method)
          return "0x7"
        }
      })
      const fetchedUrls: string[] = []
      const fetchImpl: typeof fetch = Object.assign(
        async (input: Parameters<typeof fetch>[0], init?: RequestInit) => {
          fetchedUrls.push(new Request(input, init).url)
          return Response.json({ jsonrpc: "2.0", id: 1, result: "0x2a" })
        },
        { preconnect: () => {} }
      )
      const withAppTransport = createSliceWalletProvider(
        { chainIds: [base.id] },
        { chainTransports: { [base.id]: appTransport }, fetch: fetchImpl }
      )
      const withNamedRpc = createSliceWalletProvider(
        {
          chainIds: [anvil.id],
          transports: {
            [anvil.id]: {
              rpcUrl: "http://localhost:8545",
              bundlerUrl: "http://localhost:4337"
            }
          }
        },
        { chainTransports: { [anvil.id]: appTransport }, fetch: fetchImpl }
      )
      try {
        expect(
          await withAppTransport.request({ method: "eth_blockNumber" })
        ).toBe("0x7")
        expect(transportMethods).toEqual(["eth_blockNumber"])
        expect(fetchedUrls).toEqual([])
        expect(await withNamedRpc.request({ method: "eth_blockNumber" })).toBe(
          "0x2a"
        )
        expect(transportMethods).toEqual(["eth_blockNumber"])
        expect(fetchedUrls).toEqual(["http://localhost:8545/"])
      } finally {
        withAppTransport.destroy()
        withNamedRpc.destroy()
        if (previousWindow)
          Object.defineProperty(globalThis, "window", previousWindow)
        else Reflect.deleteProperty(globalThis, "window")
        if (previousDocument)
          Object.defineProperty(globalThis, "document", previousDocument)
        else Reflect.deleteProperty(globalThis, "document")
      }
    }
  )
  test("creates the provider with the resolved canonical chain config", async () => {
    const provider = createSliceWalletProvider({
      chainIds: [anvil.id],
      defaultChainId: anvil.id,
      transports: {
        [anvil.id]: {
          bundlerUrl: "http://localhost:3001/api/bundler",
          rpcUrl: "http://localhost:8545"
        }
      }
    })

    expect(await provider.request({ method: "eth_chainId" })).toBe(
      numberToHex(anvil.id)
    )
    expect(await provider.request({ method: "net_version" })).toBe(
      String(anvil.id)
    )
    expect(provider.pendingCeremony).toBeNull()

    provider.cancelPendingCeremony()
    provider.destroy()
    expect(provider.pendingCeremony).toBeNull()
  })
})
