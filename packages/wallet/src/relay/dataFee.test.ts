import { describe, expect, test } from "bun:test"
import {
  type Address,
  createClient,
  custom,
  decodeFunctionData,
  encodeAbiParameters,
  encodeFunctionResult,
  type Hex,
  multicall3Abi,
  parseAbi,
  toHex
} from "viem"
import { entryPoint09Address } from "viem/account-abstraction"
import {
  chargesSliceWalletRelayL1Gas,
  readSliceWalletRelayDataFee,
  readSliceWalletRelayDataFeePerByte,
  readSliceWalletRelayDataFees
} from "./dataFee"

const abi = parseAbi([
  "function getL1FeeUpperBound(uint256 unsignedTxSize) view returns (uint256)",
  "function gasEstimateL1Component(address to, bool contractCreation, bytes data) payable returns (uint64 gasEstimateForL1, uint256 baseFee, uint256 l1BaseFeeEstimate)"
])

/** A node answering `eth_call` from `answer`; every call is kept. */
const nodeOf = (answer: (call: { data: Hex; to: Address }) => Hex) => {
  const calls: { data: Hex; to: Address; block: string }[] = []
  const client = createClient({
    transport: custom({
      request: async ({ method, params }) => {
        if (method !== "eth_call") throw new Error(`Unexpected ${method}.`)
        const [call, block] = params as [{ data: Hex; to: Address }, string]
        calls.push({ ...call, block })
        return answer(call)
      }
    })
  })
  return { calls, client }
}

const data = toHex(new Uint8Array(1_952).fill(0xab))

describe("a chain's data fee", () => {
  test("is GasPriceOracle's upper bound for the transaction's size on OP Stack, apart from its gas", async () => {
    for (const chainId of [8453, 10]) {
      const { calls, client } = nodeOf(() =>
        encodeAbiParameters([{ type: "uint256" }], [10_939_281_113n])
      )
      expect(
        await readSliceWalletRelayDataFee({ chainId, client, data })
      ).toEqual({ feeWei: 10_939_281_113n, l1Gas: 0n })
      expect(chargesSliceWalletRelayL1Gas(chainId)).toBe(false)
      const [call] = calls
      expect(call?.to).toBe("0x420000000000000000000000000000000000000F")
      expect(call?.block).toBe("latest")
      expect(
        decodeFunctionData({ abi, data: call?.data ?? "0x" }).args
      ).toEqual([1_952n])
    }
  })

  test("is NodeInterface's gas for Ethereum, taken from the gas limit at the chain's base fee, on Arbitrum", async () => {
    const { calls, client } = nodeOf(() =>
      encodeAbiParameters(
        [{ type: "uint64" }, { type: "uint256" }, { type: "uint256" }],
        [634n, 20_000_000n, 2_950_227n]
      )
    )
    expect(
      await readSliceWalletRelayDataFee({ chainId: 42_161, client, data })
    ).toEqual({ feeWei: 634n * 20_000_000n, l1Gas: 634n })
    expect(chargesSliceWalletRelayL1Gas(42_161)).toBe(true)
    const [call] = calls
    expect(call?.to).toBe("0x00000000000000000000000000000000000000C8")
    expect(decodeFunctionData({ abi, data: call?.data ?? "0x" }).args).toEqual([
      entryPoint09Address,
      false,
      data
    ])
  })

  test("is nothing on Ethereum and the local chain, with no request", async () => {
    const { calls, client } = nodeOf(() => {
      throw new Error("Nothing is read.")
    })
    for (const chainId of [1, 31_337]) {
      expect(
        await readSliceWalletRelayDataFee({ chainId, client, data })
      ).toEqual({ feeWei: 0n, l1Gas: 0n })
      expect(chargesSliceWalletRelayL1Gas(chainId)).toBe(false)
      expect(
        await readSliceWalletRelayDataFeePerByte({ chainId, client })
      ).toBe(0n)
    }
    expect(calls).toEqual([])
  })

  test("for several transactions is one Multicall3 read on OP Stack, one read each on Arbitrum, none elsewhere", async () => {
    const sizes = [1_952, 400, 7_000]
    const several = sizes.map((bytes) => toHex(new Uint8Array(bytes).fill(1)))
    // GasPriceOracle's bound, by size, through Multicall3's aggregate3.
    const op = nodeOf(({ data: callData }) => {
      const [calls] = decodeFunctionData({
        abi: multicall3Abi,
        data: callData
      }).args as readonly [readonly { callData: Hex; target: Address }[]]
      return encodeFunctionResult({
        abi: multicall3Abi,
        functionName: "aggregate3",
        result: calls.map(({ callData: inner, target }) => {
          expect(target).toBe("0x420000000000000000000000000000000000000F")
          const [bytes] = decodeFunctionData({ abi, data: inner })
            .args as readonly [bigint]
          return {
            returnData: encodeAbiParameters(
              [{ type: "uint256" }],
              [bytes * 1_000n]
            ),
            success: true
          }
        })
      })
    })
    expect(
      await readSliceWalletRelayDataFees({
        chainId: 8453,
        client: op.client,
        data: several
      })
    ).toEqual(
      sizes.map((bytes) => ({ feeWei: BigInt(bytes) * 1_000n, l1Gas: 0n }))
    )
    expect(op.calls).toHaveLength(1)
    expect(op.calls[0]?.to).toBe("0xca11bde05977b3631167028862be2a173976ca11")
    // NodeInterface answers a direct call alone: one for each.
    const arbitrum = nodeOf(({ data: callData }) => {
      const [, , inner] = decodeFunctionData({ abi, data: callData })
        .args as readonly [Address, boolean, Hex]
      return encodeAbiParameters(
        [{ type: "uint64" }, { type: "uint256" }, { type: "uint256" }],
        [BigInt((inner.length - 2) / 2), 10n, 0n]
      )
    })
    expect(
      await readSliceWalletRelayDataFees({
        chainId: 42_161,
        client: arbitrum.client,
        data: several
      })
    ).toEqual(
      sizes.map((bytes) => ({
        feeWei: BigInt(bytes) * 10n,
        l1Gas: BigInt(bytes)
      }))
    )
    expect(arbitrum.calls.map(({ to }) => to)).toEqual(
      sizes.map(() => "0x00000000000000000000000000000000000000C8")
    )
    const none = nodeOf(() => {
      throw new Error("Nothing is read.")
    })
    expect(
      await readSliceWalletRelayDataFees({
        chainId: 1,
        client: none.client,
        data: several
      })
    ).toEqual(sizes.map(() => ({ feeWei: 0n, l1Gas: 0n })))
    expect(none.calls).toEqual([])
  })

  test("for one byte is the fee for 1,024 bytes over 1,024, rounded up", async () => {
    const { calls, client } = nodeOf(() =>
      encodeAbiParameters([{ type: "uint256" }], [10_939_281_113n])
    )
    expect(
      await readSliceWalletRelayDataFeePerByte({ chainId: 8453, client })
    ).toBe((10_939_281_113n + 1_023n) / 1_024n)
    expect(
      decodeFunctionData({ abi, data: calls[0]?.data ?? "0x" }).args
    ).toEqual([1_024n])
    // Arbitrum prices what it compresses: the sample is bytes that don't.
    const arbitrum = nodeOf(() =>
      encodeAbiParameters(
        [{ type: "uint64" }, { type: "uint256" }, { type: "uint256" }],
        [1_000n, 20_000_000n, 0n]
      )
    )
    expect(
      await readSliceWalletRelayDataFeePerByte({
        chainId: 42_161,
        client: arbitrum.client
      })
    ).toBe((1_000n * 20_000_000n + 1_023n) / 1_024n)
    const sample = decodeFunctionData({
      abi,
      data: arbitrum.calls[0]?.data ?? "0x"
    }).args[2] as Hex
    expect((sample.length - 2) / 2).toBe(1_024)
    expect(new Set(sample.slice(2).match(/../g)).size).toBeGreaterThan(200)
  })
})
