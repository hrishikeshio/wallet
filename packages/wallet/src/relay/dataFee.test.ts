import { describe, expect, test } from "bun:test"
import {
  type Address,
  createClient,
  custom,
  decodeFunctionData,
  encodeAbiParameters,
  type Hex,
  parseAbi,
  toHex
} from "viem"
import { entryPoint09Address } from "viem/account-abstraction"
import {
  chargesSliceWalletRelayL1Gas,
  readSliceWalletRelayDataFee,
  readSliceWalletRelayDataFeePerByte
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
