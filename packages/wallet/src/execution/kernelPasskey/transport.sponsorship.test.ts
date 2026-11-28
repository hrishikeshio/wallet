import { describe, expect, it, mock, spyOn } from "bun:test"
import {
  type Address,
  createPublicClient,
  type Hex,
  http,
  RpcRequestError
} from "viem"
import {
  entryPoint09Address,
  type UserOperation
} from "viem/account-abstraction"
import { base } from "viem/chains"
import { getSliceWalletPaymasterUrl } from "../../protocol/chains"
import { sliceKernelPasskeyBackend } from "../../protocol/execution"
import { createTestTransactionReceipt } from "../../test/transactionReceipt"
import type { SliceWalletKernelAccount } from "../../types/account"
import type {
  SliceKernelPasskeyBundlerClient,
  SliceKernelPasskeyPaymasterClient,
  SliceKernelPasskeySendUserOperationParameters
} from "../../types/accountClient"
import { createDefaultSliceKernelPasskeyPaymasterClient } from "./clients"
import { createSliceKernelPasskeyTransport } from "./transport"

const accountAddress: Address = "0x0000000000000000000000000000000000000001"
const call = {
  data: "0x1234",
  to: "0x0000000000000000000000000000000000000003",
  value: 0n
} satisfies { data: Hex; to: Address; value: bigint }
const userOperationHash = `0x${"aa".repeat(32)}` as Hex
const client = createPublicClient({
  chain: base,
  transport: http("https://base.test")
})
const sliceIdPaymasterUrl = getSliceWalletPaymasterUrl(base.id) ?? ""
const appPaymasterUrl = "https://shop.test/api/paymaster"
const account = { address: accountAddress } as never as SliceWalletKernelAccount
const paymaster = {
  getPaymasterData: mock(async () => ({ paymasterAndData: "0x" as Hex })),
  getPaymasterStubData: mock(async () => ({ paymasterAndData: "0x" as Hex }))
} satisfies SliceKernelPasskeyPaymasterClient
const refusedBy = (url: string, retryAfter?: number) =>
  new RpcRequestError({
    body: { id: 1, jsonrpc: "2.0", method: "pm_getPaymasterStubData" },
    error: {
      code: -32000,
      ...(retryAfter === undefined ? {} : { data: { retryAfter } }),
      message: "No Slice ID paymaster sponsors this operation"
    },
    url
  })
const request = (paymasterUrl: string) => ({
  account: accountAddress,
  backend: sliceKernelPasskeyBackend,
  calls: [call],
  chainId: base.id,
  paymasterUrl
})
const stubRequest = {
  callData: "0x1234",
  chainId: base.id,
  entryPointAddress: entryPoint09Address,
  nonce: 0n,
  sender: accountAddress
} as const
const receipt = async () => ({
  // A paymaster paid: the account paid nothing.
  actualGasCost: 0n,
  receipt: createTestTransactionReceipt(`0x${"bb".repeat(32)}`),
  success: true
})

describe("Slice account sponsorship", () => {
  it("names Slice ID's paymaster on Base", () => {
    expect(sliceIdPaymasterUrl).toStartWith("https://")
  })

  it("asks only Slice ID's paymaster through the app's session route", async () => {
    const forwarded: {
      body: { method: string }
      method: string
      url: string
    }[] = []
    const fetchSponsorshipRequest = mock(async (request: Request) => {
      forwarded.push({
        body: (await request.json()) as { method: string },
        method: request.method,
        url: request.url
      })
      return Response.json({ id: 1, jsonrpc: "2.0", result: {} })
    })
    const asked: string[] = []
    const fetch = spyOn(globalThis, "fetch").mockImplementation(
      Object.assign(
        async (
          input: Parameters<typeof globalThis.fetch>[0],
          init?: Parameters<typeof globalThis.fetch>[1]
        ) => {
          asked.push(new Request(input, init).url)
          return Response.json({ id: 1, jsonrpc: "2.0", result: {} })
        },
        { preconnect: globalThis.fetch.preconnect }
      )
    )
    const transport = createSliceKernelPasskeyTransport({
      account,
      bundlerUrl: "https://shop.test/api/bundler",
      client,
      createBundlerClient: () => ({
        sendUserOperation: async ({ paymaster }) => {
          await paymaster?.getPaymasterStubData(stubRequest)
          return userOperationHash
        },
        waitForUserOperationReceipt: receipt
      }),
      fetchSponsorshipRequest
    })
    try {
      await transport.submitCalls(request(sliceIdPaymasterUrl))
      await transport.submitCalls(request(appPaymasterUrl))
    } finally {
      fetch.mockRestore()
    }
    expect(forwarded).toEqual([
      {
        body: expect.objectContaining({ method: "pm_getPaymasterStubData" }),
        method: "POST",
        url: sliceIdPaymasterUrl
      }
    ])
    // The app's own paymaster is asked directly, never through the route.
    expect(asked).toEqual([appPaymasterUrl])
  })

  it("lets the account pay when the app's session route refuses Slice ID's paymaster", async () => {
    const fetchSponsorshipRequest = mock(async () =>
      Response.json(
        {
          error: {
            code: -32000,
            message: "No Slice ID paymaster sponsors this operation"
          },
          id: 1,
          jsonrpc: "2.0"
        },
        { status: 403 }
      )
    )
    const sendUserOperation = mock(
      async ({
        paymaster
      }: SliceKernelPasskeySendUserOperationParameters): Promise<Hex> => {
        await paymaster?.getPaymasterStubData(stubRequest)
        return userOperationHash
      }
    )
    const transport = createSliceKernelPasskeyTransport({
      account,
      bundlerUrl: "https://shop.test/api/bundler",
      client,
      createBundlerClient: () => ({
        sendUserOperation,
        waitForUserOperationReceipt: receipt
      }),
      fetchSponsorshipRequest
    })

    expect(await transport.submitCalls(request(sliceIdPaymasterUrl))).toEqual({
      executionId: userOperationHash
    })
    expect(fetchSponsorshipRequest).toHaveBeenCalledTimes(1)
    expect(sendUserOperation).toHaveBeenCalledTimes(2)
    // Sent again with no paymaster: the account pays its own gas.
    expect(sendUserOperation.mock.calls[1]?.[0]).toEqual({
      account,
      calls: [call]
    })
  })

  it("follows no redirect from the app's session route, and the account pays", async () => {
    const redirects: RequestRedirect[] = []
    const fetchSponsorshipRequest = mock(async (forwarded: Request) => {
      redirects.push(forwarded.redirect)
      return new Response(null, {
        headers: { location: "https://elsewhere.test/paymaster" },
        status: 307
      })
    })
    const sendUserOperation = mock(
      async ({
        paymaster
      }: SliceKernelPasskeySendUserOperationParameters): Promise<Hex> => {
        await paymaster?.getPaymasterStubData(stubRequest)
        return userOperationHash
      }
    )
    const transport = createSliceKernelPasskeyTransport({
      account,
      bundlerUrl: "https://shop.test/api/bundler",
      client,
      createBundlerClient: () => ({
        sendUserOperation,
        waitForUserOperationReceipt: receipt
      }),
      fetchSponsorshipRequest
    })

    expect(await transport.submitCalls(request(sliceIdPaymasterUrl))).toEqual({
      executionId: userOperationHash
    })
    // Asked once, never at the redirect's location.
    expect(fetchSponsorshipRequest).toHaveBeenCalledTimes(1)
    expect(redirects).toEqual(["manual"])
    expect(sendUserOperation).toHaveBeenCalledTimes(2)
    expect(sendUserOperation.mock.calls[1]?.[0]).toEqual({
      account,
      calls: [call]
    })
  })

  it("preserves the detached paymaster signature through the RPC client", async () => {
    const signatures: (string | undefined)[] = []
    const fields = {
      paymaster: "0x0000000000000000000000000000000000000004",
      paymasterData: "0x1234",
      paymasterVerificationGasLimit: "0x100",
      paymasterPostOpGasLimit: "0x0"
    } as const
    const fetch = spyOn(globalThis, "fetch").mockImplementation(
      Object.assign(
        async (
          input: Parameters<typeof globalThis.fetch>[0],
          init?: Parameters<typeof globalThis.fetch>[1]
        ) => {
          const rpc = (await new Request(input, init).json()) as {
            id: number
            method: string
            params: [{ paymasterSignature?: string }]
          }
          signatures.push(rpc.params[0].paymasterSignature)
          return Response.json({
            id: rpc.id,
            jsonrpc: "2.0",
            result:
              rpc.method === "pm_getPaymasterStubData"
                ? { ...fields, paymasterSignature: "0x1111" }
                : { paymasterSignature: "0x2222" }
          })
        },
        { preconnect: globalThis.fetch.preconnect }
      )
    )
    try {
      const client = createDefaultSliceKernelPasskeyPaymasterClient({
        paymasterUrl: sliceIdPaymasterUrl
      })
      const stub = await client.getPaymasterStubData(stubRequest)
      expect(stub).toMatchObject({
        paymasterSignature: "0x1111",
        paymasterVerificationGasLimit: 256n
      })
      const final = await client.getPaymasterData({ ...stubRequest, ...stub })
      expect(final.paymasterSignature).toBe("0x2222")
      expect(final).not.toHaveProperty("paymaster")
      expect(signatures).toEqual([undefined, "0x"])
    } finally {
      fetch.mockRestore()
    }
  })

  it("sends unsponsored where Slice ID's paymaster sponsors nothing", async () => {
    const sendUserOperation = mock(
      async (
        parameters: SliceKernelPasskeySendUserOperationParameters
      ): Promise<Hex> => {
        if (parameters.paymaster !== undefined)
          throw refusedBy(sliceIdPaymasterUrl)
        return userOperationHash
      }
    )
    const transport = createSliceKernelPasskeyTransport({
      account,
      bundlerUrl: "https://shop.test/api/bundler",
      client,
      createBundlerClient: () =>
        ({
          sendUserOperation,
          waitForUserOperationReceipt: receipt
        }) satisfies SliceKernelPasskeyBundlerClient,
      createPaymasterClient: () => paymaster
    })

    expect(await transport.submitCalls(request(sliceIdPaymasterUrl))).toEqual({
      executionId: userOperationHash
    })
    expect(sendUserOperation).toHaveBeenCalledTimes(2)
    expect(sendUserOperation.mock.calls[1]?.[0]).toEqual({
      account,
      calls: [call]
    })
  })

  it("prepares again without Slice ID's paymaster before signing", async () => {
    const signUserOperation = mock(async () => "0x1234" as Hex)
    const prepareUserOperation = mock(
      async (parameters: { paymaster?: unknown }) => {
        if (parameters.paymaster !== undefined)
          throw refusedBy(sliceIdPaymasterUrl)
        return {
          callData: "0x1234",
          callGasLimit: 1n,
          maxFeePerGas: 1n,
          maxPriorityFeePerGas: 1n,
          nonce: 0n,
          preVerificationGas: 1n,
          sender: accountAddress,
          signature: "0x",
          verificationGasLimit: 1n
        } satisfies UserOperation<"0.9">
      }
    )
    const sendPreparedUserOperation = mock(
      async (operation: UserOperation<"0.9">): Promise<Hex> => {
        expect(operation.paymaster).toBeUndefined()
        expect(operation.signature).toBe("0x1234")
        return userOperationHash
      }
    )
    const transport = createSliceKernelPasskeyTransport({
      account: {
        address: accountAddress,
        signUserOperation
      } as never as SliceWalletKernelAccount,
      bundlerUrl: "https://shop.test/api/bundler",
      client,
      createBundlerClient: () =>
        ({
          prepareUserOperation,
          sendPreparedUserOperation,
          sendUserOperation: async () => {
            throw new Error("Prepared submission must be used.")
          },
          waitForUserOperationReceipt: receipt
        }) satisfies SliceKernelPasskeyBundlerClient,
      createPaymasterClient: () => paymaster
    })

    expect(await transport.submitCalls(request(sliceIdPaymasterUrl))).toEqual({
      executionId: userOperationHash
    })
    expect(prepareUserOperation).toHaveBeenCalledTimes(2)
    expect(signUserOperation).toHaveBeenCalledTimes(1)
    expect(sendPreparedUserOperation).toHaveBeenCalledTimes(1)
  })

  it("asks Slice ID's paymaster when the request names none", async () => {
    const sendUserOperation = mock(
      async (
        _parameters: SliceKernelPasskeySendUserOperationParameters
      ): Promise<Hex> => userOperationHash
    )
    const createPaymasterClient = mock(
      (_parameters: { paymasterUrl: string }) => paymaster
    )
    const transport = createSliceKernelPasskeyTransport({
      account,
      bundlerUrl: "https://shop.test/api/bundler",
      client,
      createBundlerClient: () =>
        ({
          sendUserOperation,
          waitForUserOperationReceipt: receipt
        }) satisfies SliceKernelPasskeyBundlerClient,
      createPaymasterClient
    })

    const { paymasterUrl: _named, ...unnamed } = request(sliceIdPaymasterUrl)
    expect(await transport.submitCalls(unnamed)).toEqual({
      executionId: userOperationHash
    })
    expect(createPaymasterClient.mock.calls).toEqual([
      [{ paymasterUrl: sliceIdPaymasterUrl }]
    ])
    expect(sendUserOperation.mock.calls[0]?.[0]).toEqual({
      account,
      calls: [call],
      paymaster
    })
  })

  it("never drops a paymaster the app names", async () => {
    const sendUserOperation = mock(async (): Promise<Hex> => {
      throw refusedBy(appPaymasterUrl)
    })
    const transport = createSliceKernelPasskeyTransport({
      account,
      bundlerUrl: "https://shop.test/api/bundler",
      client,
      createBundlerClient: () =>
        ({
          sendUserOperation,
          waitForUserOperationReceipt: receipt
        }) satisfies SliceKernelPasskeyBundlerClient,
      createPaymasterClient: () => paymaster
    })

    await expect(
      transport.submitCalls(request(appPaymasterUrl))
    ).rejects.toThrow()
    expect(sendUserOperation).toHaveBeenCalledTimes(1)
  })
  // Last: the pause it keeps lasts a second past it.
  it("stops asking while Slice ID's paymaster says it sponsors nothing on the chain for now", async () => {
    const createPaymasterClient = mock(() => paymaster)
    const sendUserOperation = mock(
      async (
        parameters: SliceKernelPasskeySendUserOperationParameters
      ): Promise<Hex> => {
        if (parameters.paymaster !== undefined)
          throw refusedBy(sliceIdPaymasterUrl, 1)
        return userOperationHash
      }
    )
    const transport = createSliceKernelPasskeyTransport({
      account,
      bundlerUrl: "https://shop.test/api/bundler",
      client,
      createBundlerClient: () =>
        ({
          sendUserOperation,
          waitForUserOperationReceipt: receipt
        }) satisfies SliceKernelPasskeyBundlerClient,
      createPaymasterClient
    })

    for (const _ of [1, 2])
      expect(await transport.submitCalls(request(sliceIdPaymasterUrl))).toEqual(
        { executionId: userOperationHash }
      )
    // The first asks and goes unsponsored; the second doesn't ask.
    expect(createPaymasterClient).toHaveBeenCalledTimes(1)
    expect(sendUserOperation).toHaveBeenCalledTimes(3)
    expect(sendUserOperation.mock.calls[2]?.[0]).toEqual({
      account,
      calls: [call]
    })
  })
})
