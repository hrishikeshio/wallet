import { describe, expect, test } from "bun:test"
import {
  type Address,
  createClient,
  custom,
  encodeFunctionResult,
  type Hex,
  numberToHex,
  zeroHash
} from "viem"
import { entryPoint09Abi } from "viem/account-abstraction"
import { base } from "viem/chains"
import { isCheckoutPaymentUnincludable } from "./checkoutPaymentInclusion"

const account: Address = "0x00000000000000000000000000000000000000a1"
const head = 1_000n
// By default the fixture makes a block every 2 seconds, the block time viem's
// Base chain gives: 30 seconds behind the latest is 15 blocks.
const settled = 985n
const nonce = (5n << 64n) + 7n

const chain = ({
  nonceAt,
  timestampAt = (block) => block * 2n
}: {
  nonceAt: (block: bigint) => bigint
  timestampAt?: (block: bigint) => bigint
}) => {
  const reads: string[] = []
  const client = createClient({
    chain: base,
    transport: custom({
      request: async ({
        method,
        params
      }: {
        method: string
        params: readonly unknown[]
      }) => {
        if (method === "eth_getBlockByNumber") {
          const tag = params[0] as Hex | "latest"
          const number = tag === "latest" ? head : BigInt(tag)
          reads.push(`block:${number}`)
          return {
            hash: zeroHash,
            number: numberToHex(number),
            timestamp: numberToHex(timestampAt(number)),
            transactions: []
          }
        }
        if (method === "eth_call") {
          const block = BigInt(params[1] as Hex)
          reads.push(`nonce:${block}`)
          return encodeFunctionResult({
            abi: entryPoint09Abi,
            functionName: "getNonce",
            result: nonceAt(block)
          })
        }
        throw new Error(`Unexpected ${method}`)
      }
    })
  })
  return { client, reads }
}

describe("isCheckoutPaymentUnincludable", () => {
  test("reads the nonce at the block the bundler has had time to index", async () => {
    const { client, reads } = chain({ nonceAt: () => nonce + 1n })
    expect(
      await isCheckoutPaymentUnincludable({
        client,
        payment: { account, nonce: nonce.toString() }
      })
    ).toBe(true)
    expect(reads).toEqual([
      `block:${head}`,
      `block:${settled}`,
      `nonce:${settled}`
    ])
  })

  test("keeps a nonce consumed only in the latest blocks pending", async () => {
    const { client } = chain({
      nonceAt: (block) => (block > settled ? nonce + 1n : nonce)
    })
    expect(
      await isCheckoutPaymentUnincludable({
        client,
        payment: { account, nonce: nonce.toString() }
      })
    ).toBe(false)
  })

  test("steps back by timestamp when blocks come faster than the chain says", async () => {
    // A block every 200ms: 15 blocks back is only 3 seconds behind.
    const { client, reads } = chain({
      nonceAt: () => nonce + 1n,
      timestampAt: (block) => block / 5n
    })
    expect(
      await isCheckoutPaymentUnincludable({
        client,
        payment: { account, nonce: nonce.toString() }
      })
    ).toBe(true)
    expect(reads).toEqual([
      `block:${head}`,
      `block:${settled}`,
      "block:850",
      "nonce:850"
    ])
  })

  test("leaves the payment pending when no block is old enough", async () => {
    const { client, reads } = chain({
      nonceAt: () => nonce + 1n,
      timestampAt: () => head * 2n
    })
    expect(
      await isCheckoutPaymentUnincludable({
        client,
        payment: { account, nonce: nonce.toString() }
      })
    ).toBe(false)
    expect(reads.some((read) => read.startsWith("nonce:"))).toBe(false)
  })

  test("rules out an expired operation once its expiry is behind that block", async () => {
    const payment = (validUntil: bigint) => ({
      account,
      nonce: nonce.toString(),
      validUntil: Number(validUntil)
    })
    const { client } = chain({ nonceAt: () => nonce })
    // Past its expiry at the latest block, not yet at the settled one.
    expect(
      await isCheckoutPaymentUnincludable({
        client,
        payment: payment(settled * 2n)
      })
    ).toBe(false)
    expect(
      await isCheckoutPaymentUnincludable({
        client,
        payment: payment(settled * 2n - 1n)
      })
    ).toBe(true)
  })
})
