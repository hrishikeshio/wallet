import { type Address, type Hex, toHex } from "viem"
import type { SliceWalletPublicClient } from "../types/account"

/**
 * Runs `calls` in one block on the chain as it stands, without sending
 * them: one `eth_simulateV1` at `latest`, with no validation of fees or
 * balance, so the block's base fee is 0 (and Arbitrum takes no gas for a
 * call's data on Ethereum). Answers each call's result, in order. Throws
 * when the chain answers another simulation: another number of blocks or
 * of calls.
 */
export const simulateSliceWalletRelayCalls = async ({
  calls,
  chainId,
  client
}: {
  calls: readonly { data: Hex; from: Address; gas: bigint; to: Address }[]
  chainId: number
  client: SliceWalletPublicClient
}) => {
  const blocks = await client.request({
    method: "eth_simulateV1",
    params: [
      {
        blockStateCalls: [
          {
            calls: calls.map(({ data, from, gas, to }) => ({
              data,
              from,
              gas: toHex(gas),
              to
            }))
          }
        ],
        validation: false
      },
      "latest"
    ]
  })
  const results = blocks?.[0]?.calls
  if (blocks?.length !== 1 || results?.length !== calls.length)
    throw new Error(`Chain ${chainId} answered another simulation.`)
  return results
}

/** A simulated call's gas: it throws for a call the node answered without it. */
export const readSliceWalletRelaySimulatedGas = (
  chainId: number,
  { gasUsed }: { gasUsed?: string }
) => {
  if (typeof gasUsed !== "string" || !/^0x[0-9a-f]+$/i.test(gasUsed))
    throw new Error(`Chain ${chainId} answered a call without its gas.`)
  return BigInt(gasUsed)
}
