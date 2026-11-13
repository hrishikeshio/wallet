import { describe, expect, it } from "bun:test"
import { createPublicClient, custom, type Hex, http, zeroAddress } from "viem"
import {
  entryPoint09Abi,
  entryPoint09Address,
  toSmartAccount
} from "viem/account-abstraction"
import { base } from "viem/chains"
import { createSliceWalletAccountBundler } from "./accountBundler"
import { canonicalizeSliceWalletPaymasterContext } from "./paymasterContext"

describe("account bundler paymaster context", () => {
  it("keeps canonical context byte-identical through stub, final, and repricing", async () => {
    const methods: string[] = []
    const serializedContexts: string[] = []
    const paymaster = "0x0000000000000000000000000000000000000001"
    const paymasterTransport = custom({
      request: async ({ method, params }) => {
        methods.push(method)
        serializedContexts.push(JSON.stringify(params?.[3]))
        return method === "pm_getPaymasterStubData"
          ? {
              isFinal: false,
              paymaster,
              paymasterData: "0x1234",
              paymasterPostOpGasLimit: "0x1",
              paymasterVerificationGasLimit: "0x1"
            }
          : {
              paymaster,
              paymasterData: "0x5678",
              paymasterPostOpGasLimit: "0x1",
              paymasterVerificationGasLimit: "0x1"
            }
      }
    })
    const publicClient = createPublicClient({
      chain: base,
      transport: custom({
        request: async ({ method }) => {
          if (method === "eth_getCode") return "0x01"
          throw new Error(`Unexpected node RPC: ${method}`)
        }
      })
    })
    const account = await toSmartAccount({
      client: publicClient,
      encodeCalls: async () => "0x",
      entryPoint: {
        abi: entryPoint09Abi,
        address: entryPoint09Address,
        version: "0.9"
      },
      getAddress: async () => zeroAddress,
      getFactoryArgs: async () => ({}),
      getNonce: async () => 0n,
      getStubSignature: async () => "0x",
      signMessage: async () => "0x",
      signTypedData: async () => "0x",
      signUserOperation: async () => "0x"
    })
    const context = canonicalizeSliceWalletPaymasterContext({
      policy: { id: "checkout", version: 1 },
      tags: ["buyer", "portable"]
    })
    const bundler = createSliceWalletAccountBundler({
      account,
      bundlerUrl: "https://bundler.example",
      chain: base,
      client: publicClient,
      paymasterService: { context, url: "https://paymaster.example" },
      transportForUrl: (url) =>
        url === "https://paymaster.example"
          ? paymasterTransport
          : custom({
              request: async () => {
                throw new Error("Preparing the operation must not submit it.")
              }
            })
    })
    const prepare = (maxFeePerGas: bigint) =>
      bundler.prepareUserOperation({
        callData: "0x" as Hex,
        callGasLimit: 1n,
        maxFeePerGas,
        maxPriorityFeePerGas: 1n,
        nonce: 0n,
        preVerificationGas: 1n,
        signature: "0x",
        verificationGasLimit: 1n
      })

    await prepare(2n)
    await prepare(3n)

    expect(methods).toEqual([
      "pm_getPaymasterStubData",
      "pm_getPaymasterData",
      "pm_getPaymasterStubData",
      "pm_getPaymasterData"
    ])
    expect(new Set(serializedContexts)).toEqual(
      new Set([context.canonicalJson])
    )
    expect(Object.isFrozen(context.value)).toBe(true)
  })
})

describe("account bundler sponsorship", () => {
  const sliceIdPaymaster =
    "https://id-registry.slice.so/v1/wallet-rpc/8453/paymaster"
  const appPaymaster = "https://shop.example/api/paymaster"
  const operationHash = `0x${"11".repeat(32)}` as Hex
  const setup = async () => {
    const sent: Record<string, unknown>[] = []
    const paymasterCalls: string[] = []
    const fetchFn: typeof fetch = Object.assign(
      async (input: Parameters<typeof fetch>[0], init?: RequestInit) => {
        const request = new Request(input, init)
        const body = (await request.json()) as {
          id: number
          method: string
          params: Record<string, unknown>[]
        }
        if (request.url === sliceIdPaymaster || request.url === appPaymaster) {
          paymasterCalls.push(request.url)
          return Response.json(
            {
              error: {
                code: -32000,
                message: "No Slice ID paymaster sponsors this operation"
              },
              id: body.id,
              jsonrpc: "2.0"
            },
            { status: 403 }
          )
        }
        if (body.method !== "eth_sendUserOperation")
          throw new Error(`Unexpected bundler RPC: ${body.method}`)
        sent.push(body.params[0] ?? {})
        return Response.json({
          id: body.id,
          jsonrpc: "2.0",
          result: operationHash
        })
      },
      { preconnect: () => {} }
    )
    const publicClient = createPublicClient({
      chain: base,
      transport: custom({
        request: async ({ method }) => {
          if (method === "eth_getCode") return "0x01"
          throw new Error(`Unexpected node RPC: ${method}`)
        }
      })
    })
    const account = await toSmartAccount({
      client: publicClient,
      encodeCalls: async () => "0x",
      entryPoint: {
        abi: entryPoint09Abi,
        address: entryPoint09Address,
        version: "0.9"
      },
      getAddress: async () => zeroAddress,
      getFactoryArgs: async () => ({}),
      getNonce: async () => 0n,
      getStubSignature: async () => "0x",
      signMessage: async () => "0x",
      signTypedData: async () => "0x",
      signUserOperation: async () => "0x1234"
    })
    const bundlerFor = (
      paymasterService?: Parameters<
        typeof createSliceWalletAccountBundler
      >[0]["paymasterService"]
    ) =>
      createSliceWalletAccountBundler({
        account,
        bundlerUrl: "https://id-registry.slice.so/v1/wallet-rpc/8453/bundler",
        chain: base,
        client: publicClient,
        defaultPaymasterUrl: sliceIdPaymaster,
        ...(paymasterService === undefined ? {} : { paymasterService }),
        transportForUrl: (url) => http(url, { fetchFn })
      })
    return { bundlerFor, paymasterCalls, sent }
  }
  const gas = {
    callGasLimit: 1n,
    maxFeePerGas: 2n,
    maxPriorityFeePerGas: 1n,
    preVerificationGas: 1n,
    verificationGasLimit: 1n
  }

  it("sends unsponsored where Slice ID's paymaster sponsors nothing", async () => {
    const { bundlerFor, paymasterCalls, sent } = await setup()

    expect(
      await bundlerFor().sendUserOperation({
        calls: [{ to: zeroAddress, value: 0n }],
        ...gas
      })
    ).toBe(operationHash)
    expect(paymasterCalls).toEqual([sliceIdPaymaster])
    expect(sent).toHaveLength(1)
    expect(sent[0]?.paymaster).toBeUndefined()
    expect(sent[0]?.signature).toBe("0x1234")

    const prepared = await bundlerFor({}).prepareUserOperation({
      calls: [{ to: zeroAddress, value: 0n }],
      ...gas
    })
    expect(prepared.paymaster).toBeUndefined()
    expect(paymasterCalls).toEqual([sliceIdPaymaster, sliceIdPaymaster])
  })

  it("never drops a paymaster the app names", async () => {
    const { bundlerFor, paymasterCalls, sent } = await setup()

    await expect(
      bundlerFor({ url: appPaymaster }).sendUserOperation({
        calls: [{ to: zeroAddress, value: 0n }],
        ...gas
      })
    ).rejects.toThrow()
    expect(paymasterCalls).toEqual([appPaymaster])
    expect(sent).toEqual([])
  })
})
