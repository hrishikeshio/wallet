import { describe, expect, it } from "bun:test"
import {
  createPublicClient,
  custom,
  encodeFunctionResult,
  type Hex,
  http,
  numberToHex,
  type RpcUserOperation,
  zeroAddress,
  zeroHash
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

// The fixture's clock makes a block every 2 seconds; its chain states as much.
const blockTimeChain = { ...base, blockTime: 2_000 }
const usedNonce = "AA25 invalid account nonce"
const acceptedHash = `0x${"11".repeat(32)}` as Hex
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
 * A Base-like chain on a clock (a block every 2 seconds) where the account's
 * nonce 0 is used at `usedAt`, and a bundler in front of it. A signature is
 * the account's: a passkey prompt for a root account, none for a permission
 * account's key, which is why a second one must never follow an operation
 * that ran.
 *
 * - `otherRunsBeforeRefusal`: another operation of the account runs at the
 *   nonce while the first signature is pending, that many seconds before the
 *   bundler refuses the first.
 * - `lostAnswer`: the first operation runs, its bundler's answer is lost, and
 *   the fallback refuses it at its now used nonce. Its receipt shows
 *   `receiptDelay` seconds after it ran.
 */
const setup = async ({
  lostAnswer = false,
  otherRunsBeforeRefusal,
  readableChain = true,
  receiptDelay = 20n,
  refusal = { code: -32500, message: usedNonce }
}: {
  lostAnswer?: boolean
  otherRunsBeforeRefusal?: bigint
  readableChain?: boolean
  receiptDelay?: bigint
  refusal?: { code: number; message: string }
} = {}) => {
  let now = 10_000n
  let usedAt: bigint | null = null
  let ran: { hash: Hex; at: bigint } | null = null
  const nonceAt = (time: bigint) =>
    usedAt !== null && time >= usedAt ? 1n : 0n
  const sent: RpcUserOperation<"0.9">[] = []
  const waits: number[] = []
  let signatures = 0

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
      const refuse = () =>
        Response.json({ error: refusal, id: body.id, jsonrpc: "2.0" })
      if (lostAnswer && sent.length === 1) {
        usedAt = now
        ran = { at: now, hash: hashOf(operation) }
        return refuse()
      }
      if (BigInt(operation.nonce) < nonceAt(now)) return refuse()
      return Response.json({
        id: body.id,
        jsonrpc: "2.0",
        result: acceptedHash
      })
    },
    { preconnect: () => {} }
  )
  const client = createPublicClient({
    chain: blockTimeChain,
    transport: custom(
      {
        request: async ({
          method,
          params
        }: {
          method: string
          params: readonly unknown[]
        }) => {
          if (method === "eth_getCode") return "0x01"
          if (!readableChain) throw new Error("The chain is unavailable.")
          if (method === "eth_getBlockByNumber") {
            const tag = params[0] as Hex | "latest"
            const number = tag === "latest" ? now / 2n : BigInt(tag)
            return {
              hash: zeroHash,
              number: numberToHex(number),
              timestamp: numberToHex(number * 2n),
              transactions: []
            }
          }
          if (method === "eth_call")
            return encodeFunctionResult({
              abi: entryPoint09Abi,
              functionName: "getNonce",
              result: nonceAt(BigInt(params[1] as Hex) * 2n)
            })
          throw new Error(`Unexpected node RPC: ${method}`)
        }
      },
      { retryCount: 0 }
    )
  })
  const account = await toSmartAccount({
    client,
    encodeCalls: async () => "0x",
    entryPoint: {
      abi: entryPoint09Abi,
      address: entryPoint09Address,
      version: "0.9"
    },
    getAddress: async () => zeroAddress,
    getFactoryArgs: async () => ({}),
    getNonce: async () => nonceAt(now),
    getStubSignature: async () => "0x",
    signMessage: async () => "0x",
    signTypedData: async () => "0x",
    signUserOperation: async () => {
      signatures += 1
      if (signatures === 1 && otherRunsBeforeRefusal !== undefined) {
        // The first prompt stays open a minute.
        now += 60n
        usedAt = now - otherRunsBeforeRefusal
      }
      return "0x1234"
    }
  })
  const send = () =>
    sendAgainOnUsedNonce({
      account,
      chainId: base.id,
      client,
      readReceipt: async (hash) =>
        ran !== null && ran.hash === hash && now >= ran.at + receiptDelay
          ? { success: true }
          : null,
      send: (signer: SmartAccount) =>
        createSliceWalletAccountBundler({
          account: signer,
          bundlerUrl: "https://id-registry.slice.so/v1/wallet-rpc/8453/bundler",
          chain: blockTimeChain,
          client,
          transportForUrl: (url) => http(url, { fetchFn })
        }).sendUserOperation({
          calls: [{ to: zeroAddress, value: 0n }],
          ...gas
        }),
      wait: async (ms) => {
        waits.push(ms)
        now += BigInt(ms / 1_000)
      }
    })
  return { send, sent, signatures: () => signatures, waits }
}

describe("sending again on a used nonce", () => {
  it("keeps an operation that ran though its answer was lost, never signing another", async () => {
    // The bundler took and ran the operation, its answer was lost, and the
    // fallback refused it at the nonce it had used. Its receipt shows late.
    const { send, sent, signatures, waits } = await setup({ lostAnswer: true })

    const hash = await send()

    expect(hash).toBe(hashOf(sent[0] as RpcUserOperation<"0.9">))
    expect(signatures()).toBe(1)
    expect(sent).toHaveLength(1)
    // Its nonce was used in the last blocks: the receipt window was waited
    // out once before the receipt showed.
    expect(waits).toEqual([30_000])
  })

  it("answers with the refused operation while nothing settles it", async () => {
    const { send, sent, signatures, waits } = await setup({
      lostAnswer: true,
      readableChain: false,
      receiptDelay: 10_000n
    })

    const hash = await send()

    // Its status tells whether it ran: no other operation is signed for it.
    expect(hash).toBe(hashOf(sent[0] as RpcUserOperation<"0.9">))
    expect(signatures()).toBe(1)
    expect(sent).toHaveLength(1)
    expect(waits).toEqual([30_000])
  })

  it("signs again on the next nonce once a settled block shows another operation used it", async () => {
    const { send, sent, signatures, waits } = await setup({
      otherRunsBeforeRefusal: 45n
    })

    const hash = await send()

    expect(hash).toBe(acceptedHash)
    expect(signatures()).toBe(2)
    expect(sent.map((operation) => BigInt(operation.nonce))).toEqual([0n, 1n])
    expect(waits).toEqual([])
  })

  it("waits out the receipt window for a nonce another operation used moments before", async () => {
    const { send, sent, signatures, waits } = await setup({
      otherRunsBeforeRefusal: 5n
    })

    expect(await send()).toBe(acceptedHash)
    expect(waits).toEqual([30_000])
    expect(signatures()).toBe(2)
    expect(sent.map((operation) => BigInt(operation.nonce))).toEqual([0n, 1n])
  })

  it("never signs again for an operation still in the mempool at the nonce", async () => {
    const { send, sent, signatures } = await setup({
      otherRunsBeforeRefusal: 45n,
      refusal: {
        code: -32602,
        message: `${usedNonce}: User operation already present in mempool, bump the gas price by minimum 10%`
      }
    })

    await expect(send()).rejects.toThrow()
    expect(signatures()).toBe(1)
    expect(sent).toHaveLength(1)
  })
})
