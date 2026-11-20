import { describe, expect, it } from "bun:test"
import {
  createPublicClient,
  custom,
  type Hex,
  http,
  type RpcUserOperation,
  zeroAddress
} from "viem"
import {
  entryPoint09Abi,
  entryPoint09Address,
  formatUserOperation,
  getUserOperationHash,
  type SmartAccount,
  toSmartAccount
} from "viem/account-abstraction"
import { base } from "viem/chains"
import { createSliceWalletAccountBundler } from "./accountBundler"
import { sendAgainOnUsedNonce } from "./usedNonceResend"

const usedNonce = "AA25 invalid account nonce"
const operationHash = `0x${"11".repeat(32)}` as Hex
const gas = {
  callGasLimit: 1n,
  maxFeePerGas: 2n,
  maxPriorityFeePerGas: 1n,
  preVerificationGas: 1n,
  verificationGasLimit: 1n
}

const hashOf = (operation: RpcUserOperation<"0.9">) =>
  getUserOperationHash({
    chainId: base.id,
    entryPointAddress: entryPoint09Address,
    entryPointVersion: "0.9",
    userOperation: formatUserOperation(operation)
  })

/**
 * An account whose first passkey prompt stays open while another page's
 * operation runs at its nonce, and a bundler that refuses an operation at a
 * nonce that has run with `refusal`: the used-nonce answer unless given.
 */
const setup = async ({
  refusal = { code: -32500, message: usedNonce }
}: {
  refusal?: { code: number; message: string }
} = {}) => {
  let accountNonce = 0n
  let prompts = 0
  const sent: RpcUserOperation<"0.9">[] = []
  const fetchFn: typeof fetch = Object.assign(
    async (input: Parameters<typeof fetch>[0], init?: RequestInit) => {
      const body = (await new Request(input, init).json()) as {
        id: number
        method: string
        params: [RpcUserOperation<"0.9">]
      }
      if (body.method !== "eth_sendUserOperation")
        throw new Error(`Unexpected bundler RPC: ${body.method}`)
      const [operation] = body.params
      sent.push(operation)
      return Response.json(
        BigInt(operation.nonce) < accountNonce
          ? { error: refusal, id: body.id, jsonrpc: "2.0" }
          : { id: body.id, jsonrpc: "2.0", result: operationHash }
      )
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
    getNonce: async () => accountNonce,
    getStubSignature: async () => "0x",
    signMessage: async () => "0x",
    signTypedData: async () => "0x",
    signUserOperation: async () => {
      prompts += 1
      // The other page's operation runs while the first prompt is open.
      if (prompts === 1) accountNonce = 1n
      return "0x1234"
    }
  })
  const send = (signer: SmartAccount) =>
    createSliceWalletAccountBundler({
      account: signer,
      bundlerUrl: "https://id-registry.slice.so/v1/wallet-rpc/8453/bundler",
      chain: base,
      client: publicClient,
      transportForUrl: (url) => http(url, { fetchFn })
    }).sendUserOperation({
      calls: [{ to: zeroAddress, value: 0n }],
      ...gas
    })
  return { account, prompts: () => prompts, send, sent }
}

describe("sending again on a used nonce", () => {
  it("signs again on the next nonce when another operation ran at the first's", async () => {
    const { account, prompts, send, sent } = await setup()
    const receiptReads: Hex[] = []

    const hash = await sendAgainOnUsedNonce({
      account,
      chainId: base.id,
      hasReceipt: async (candidate) => {
        receiptReads.push(candidate)
        return false
      },
      send
    })

    expect(hash).toBe(operationHash)
    expect(prompts()).toBe(2)
    expect(sent.map((operation) => BigInt(operation.nonce))).toEqual([0n, 1n])
    // The refused operation's own receipt is read before the second prompt.
    expect(receiptReads).toEqual([hashOf(sent[0] as RpcUserOperation<"0.9">)])
  })

  it("answers with the refused operation where its receipt shows it ran", async () => {
    const { account, prompts, send, sent } = await setup()

    const hash = await sendAgainOnUsedNonce({
      account,
      chainId: base.id,
      hasReceipt: async () => true,
      send
    })

    expect(hash).toBe(hashOf(sent[0] as RpcUserOperation<"0.9">))
    expect(prompts()).toBe(1)
    expect(sent).toHaveLength(1)
  })

  it("leaves the refusal standing where the receipt can't be read", async () => {
    const { account, prompts, send } = await setup()

    await expect(
      sendAgainOnUsedNonce({
        account,
        chainId: base.id,
        hasReceipt: async () => {
          throw new Error("offline")
        },
        send
      })
    ).rejects.toThrow("Invalid Smart Account nonce used for User Operation.")
    expect(prompts()).toBe(1)
  })

  it("never signs again for an operation still in the mempool at the nonce", async () => {
    const { account, prompts, send, sent } = await setup({
      refusal: {
        code: -32602,
        message: `${usedNonce}: User operation already present in mempool, bump the gas price by minimum 10%`
      }
    })

    await expect(
      sendAgainOnUsedNonce({
        account,
        chainId: base.id,
        hasReceipt: async () => false,
        send
      })
    ).rejects.toThrow()
    expect(prompts()).toBe(1)
    expect(sent).toHaveLength(1)
  })
})
