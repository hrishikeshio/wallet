import {
  type Address,
  decodeFunctionResult,
  encodeFunctionData,
  type Hex,
  keccak256,
  multicall3Abi,
  parseAbi,
  size,
  toHex
} from "viem"
import { entryPoint09Address } from "viem/account-abstraction"
import { arbitrum, base, optimism } from "viem/chains"
import { getSliceWalletChainPolicy } from "../protocol/chains"
import { sliceWalletSimulationMulticall } from "../protocol/constants"
import type { SliceWalletPublicClient } from "../types/account"

/** OP Stack's predeploy that prices a transaction's data on Ethereum. */
const gasPriceOracle: Address = "0x420000000000000000000000000000000000000F"
/** Arbitrum's virtual contract, served by the node's `eth_call` alone. */
const nodeInterface: Address = "0x00000000000000000000000000000000000000C8"

const dataFeeAbi = parseAbi([
  "function getL1FeeUpperBound(uint256 unsignedTxSize) view returns (uint256)",
  "function gasEstimateL1Component(address to, bool contractCreation, bytes data) payable returns (uint64 gasEstimateForL1, uint256 baseFee, uint256 l1BaseFeeEstimate)"
])

/** How a chain charges for a transaction's data, beside its gas. */
const dataFeeKindOf = (chainId: number) =>
  chainId === base.id || chainId === optimism.id
    ? ("op-stack" as const)
    : chainId === arbitrum.id
      ? ("arbitrum" as const)
      : null

const call = async (client: SliceWalletPublicClient, to: Address, data: Hex) =>
  client.request({ method: "eth_call", params: [{ data, to }, "latest"] })

/**
 * Whether a chain takes the cost of a transaction's data on Ethereum as gas,
 * out of the transaction's gas limit, before it runs (Arbitrum): a gas limit
 * there needs that gas on top of what it executes.
 */
export const chargesSliceWalletRelayL1Gas = (chainId: number) =>
  dataFeeKindOf(chainId) === "arbitrum"

/**
 * The fee a chain charges the relayer for a `handleOps` transaction's data,
 * beside what it executes, in wei (`feeWei`), and the gas the chain takes
 * for it out of the transaction's gas limit (`l1Gas`): one `eth_call` of the
 * chain's own price.
 *
 * - OP Stack (Base, OP Mainnet): `GasPriceOracle.getL1FeeUpperBound`, the
 *   most the transaction's data can cost on Ethereum, charged apart from
 *   the gas limit (`l1Gas` 0);
 * - Arbitrum: `NodeInterface.gasEstimateL1Component` for a call of these
 *   data to EntryPoint: the chain's gas for them on Ethereum (`l1Gas`),
 *   charged at the chain's base fee. A receipt's `gasUsed` there includes
 *   it, and a simulation's (`eth_simulateV1` at a base fee of 0) does not;
 * - Ethereum and the local chain: none, and nothing is read.
 */
export const readSliceWalletRelayDataFee = async ({
  chainId,
  client,
  data
}: {
  chainId: number
  client: SliceWalletPublicClient
  data: Hex
}): Promise<{ feeWei: bigint; l1Gas: bigint }> => {
  const kind = dataFeeKindOf(chainId)
  if (kind === null) return { feeWei: 0n, l1Gas: 0n }
  if (kind === "op-stack")
    return {
      feeWei: decodeFunctionResult({
        abi: dataFeeAbi,
        data: await call(
          client,
          gasPriceOracle,
          encodeFunctionData({
            abi: dataFeeAbi,
            args: [BigInt(size(data))],
            functionName: "getL1FeeUpperBound"
          })
        ),
        functionName: "getL1FeeUpperBound"
      }),
      l1Gas: 0n
    }
  const [gasEstimateForL1, baseFee] = decodeFunctionResult({
    abi: dataFeeAbi,
    data: await call(
      client,
      nodeInterface,
      encodeFunctionData({
        abi: dataFeeAbi,
        args: [entryPoint09Address, false, data],
        functionName: "gasEstimateL1Component"
      })
    ),
    functionName: "gasEstimateL1Component"
  })
  return { feeWei: gasEstimateForL1 * baseFee, l1Gas: gasEstimateForL1 }
}

/**
 * `readSliceWalletRelayDataFee` for each of several transactions' `data`,
 * in their order, in as few requests as the chain allows: on OP Stack one
 * `eth_call` of Multicall3's `aggregate3` of every transaction's
 * `getL1FeeUpperBound`; on Arbitrum one `eth_call` of `NodeInterface` for
 * each, which the node serves to a direct call alone; on Ethereum and the
 * local chain none. It throws where any read fails.
 */
export const readSliceWalletRelayDataFees = async ({
  chainId,
  client,
  data
}: {
  chainId: number
  client: SliceWalletPublicClient
  data: readonly Hex[]
}): Promise<{ feeWei: bigint; l1Gas: bigint }[]> => {
  const kind = dataFeeKindOf(chainId)
  if (kind === null || data.length === 0)
    return data.map(() => ({ feeWei: 0n, l1Gas: 0n }))
  if (kind === "arbitrum")
    return Promise.all(
      data.map((one) =>
        readSliceWalletRelayDataFee({ chainId, client, data: one })
      )
    )
  const multicall =
    getSliceWalletChainPolicy(chainId).chain.contracts?.multicall3?.address ??
    sliceWalletSimulationMulticall
  const results = decodeFunctionResult({
    abi: multicall3Abi,
    data: await call(
      client,
      multicall,
      encodeFunctionData({
        abi: multicall3Abi,
        args: [
          data.map((one) => ({
            allowFailure: false,
            callData: encodeFunctionData({
              abi: dataFeeAbi,
              args: [BigInt(size(one))],
              functionName: "getL1FeeUpperBound"
            }),
            target: gasPriceOracle
          }))
        ],
        functionName: "aggregate3"
      })
    ),
    functionName: "aggregate3"
  })
  if (results.length !== data.length)
    throw new Error("The chain didn't answer every data fee.")
  return results.map(({ returnData }) => ({
    feeWei: decodeFunctionResult({
      abi: dataFeeAbi,
      data: returnData,
      functionName: "getL1FeeUpperBound"
    }),
    l1Gas: 0n
  }))
}

/** The bytes a data-fee rate is read for: about one operation's. */
const sampleBytes = 1_024

/**
 * A chain's fee for one byte of a `handleOps` transaction's data, in wei,
 * rounded up: the fee for 1,024 bytes that compress no better than an
 * operation's (`readSliceWalletRelayDataFee`), divided by 1,024. 0 where the
 * chain has none.
 */
export const readSliceWalletRelayDataFeePerByte = async ({
  chainId,
  client
}: {
  chainId: number
  client: SliceWalletPublicClient
}) => {
  if (dataFeeKindOf(chainId) === null) return 0n
  // Bytes that look random: compressing them saves nothing.
  const words = Array.from({ length: sampleBytes / 32 }, (_, index) =>
    keccak256(toHex(index, { size: 32 })).slice(2)
  )
  const { feeWei } = await readSliceWalletRelayDataFee({
    chainId,
    client,
    data: `0x${words.join("")}`
  })
  return (feeWei + BigInt(sampleBytes) - 1n) / BigInt(sampleBytes)
}
