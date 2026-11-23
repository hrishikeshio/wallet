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
import {
  isSliceUserOperationUnincludable,
  resolveSliceUserOperations
} from "./userOperationSettlement"

const account: Address = "0x00000000000000000000000000000000000000a1"
const head = 1_000n
// By default the fixture makes a block every 2 seconds, the block time its
// chain states: 30 seconds behind the latest is 15 blocks.
const blockTimeChain = { ...base, blockTime: 2_000 }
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
    chain: blockTimeChain,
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

describe("isSliceUserOperationUnincludable", () => {
  test("reads the nonce at the block the bundler has had time to index", async () => {
    const { client, reads } = chain({ nonceAt: () => nonce + 1n })
    expect(
      await isSliceUserOperationUnincludable({
        client,
        operation: { nonce, sender: account }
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
      await isSliceUserOperationUnincludable({
        client,
        operation: { nonce, sender: account }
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
      await isSliceUserOperationUnincludable({
        client,
        operation: { nonce, sender: account }
      })
    ).toBe(true)
    expect(reads).toEqual([
      `block:${head}`,
      `block:${settled}`,
      "block:850",
      "nonce:850"
    ])
  })

  test("leaves the operation pending when no block is old enough", async () => {
    const { client, reads } = chain({
      nonceAt: () => nonce + 1n,
      timestampAt: () => head * 2n
    })
    expect(
      await isSliceUserOperationUnincludable({
        client,
        operation: { nonce, sender: account }
      })
    ).toBe(false)
    expect(reads.some((read) => read.startsWith("nonce:"))).toBe(false)
  })

  test("rules out an expired operation once its expiry is behind that block", async () => {
    const operation = (validUntil: bigint) => ({
      nonce,
      sender: account,
      validUntil: Number(validUntil)
    })
    const { client } = chain({ nonceAt: () => nonce })
    // Past its expiry at the latest block, not yet at the settled one.
    expect(
      await isSliceUserOperationUnincludable({
        client,
        operation: operation(settled * 2n)
      })
    ).toBe(false)
    expect(
      await isSliceUserOperationUnincludable({
        client,
        operation: operation(settled * 2n - 1n)
      })
    ).toBe(true)
  })
})

describe("resolveSliceUserOperations", () => {
  const first = `0x${"01".repeat(32)}` as Hex
  const second = `0x${"02".repeat(32)}` as Hex

  test("reports whichever operation at the nonce ran", async () => {
    expect(
      await resolveSliceUserOperations({
        hashes: [first, second],
        isUnincludable: async () => {
          throw new Error("No proof is read once a receipt shows.")
        },
        readReceipt: async (hash) =>
          hash === second ? { success: true } : null
      })
    ).toEqual({
      receipt: { success: true },
      status: "included",
      userOperationHash: second
    })
  })

  test("reads receipts again after the proof, which a late one may follow", async () => {
    let proven = false
    expect(
      await resolveSliceUserOperations({
        hashes: [first],
        isUnincludable: async () => {
          proven = true
          return true
        },
        readReceipt: async () => (proven ? { success: true } : null)
      })
    ).toEqual({
      receipt: { success: true },
      status: "included",
      userOperationHash: first
    })
  })

  test("drops operations only on the chain's proof, and keeps them pending without it", async () => {
    const resolve = (isUnincludable: () => Promise<boolean>) =>
      resolveSliceUserOperations({
        hashes: [first],
        isUnincludable,
        readReceipt: async () => null
      })
    expect(await resolve(async () => true)).toEqual({ status: "dropped" })
    expect(await resolve(async () => false)).toEqual({ status: "pending" })
    expect(
      await resolve(async () => {
        throw new Error("The chain is unavailable.")
      })
    ).toEqual({ status: "pending" })
  })
})
