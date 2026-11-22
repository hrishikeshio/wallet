import { describe, expect, test } from "bun:test"
import { parseGwei } from "viem"
import type { SliceWalletAccountTarget } from "../protocol/types/accountTarget"
import {
  getSliceWalletRelayCoverGas,
  getSliceWalletRelayOperationCost
} from "../relay/cover"
import { getSliceWalletRelayQuote } from "../relay/quote"
import { prepareSliceWalletAccountChange } from "./change"
import { coverSliceWalletAccountChangeOperations } from "./changeCover"
import {
  chainWith,
  creation,
  creationCall,
  credentialOf,
  first,
  phone,
  stateFor,
  tablet,
  target,
  watch
} from "./test/accountTargetWorld"

const quoteOf = (chainId: number, baseFee: string) => {
  const quote = getSliceWalletRelayQuote({
    baseFeePerGas: parseGwei(baseFee),
    chainId,
    dataFeePerByteWei: 0n,
    maxPriorityFeePerGas: parseGwei("0.001")
  })
  if (quote === null) throw new Error(`No quote on ${chainId}.`)
  return quote
}

const addPhone: SliceWalletAccountTarget = target({
  owners: [credentialOf(first), credentialOf(phone)]
})

/** The change adding phone on Base and OP Mainnet, from their creations. */
const prepared = async () => {
  const chains = await Promise.all(
    [8453, 10].map(async (chainId) => ({
      chainId,
      quote: quoteOf(chainId, "0.01"),
      state: (
        await stateFor(chainWith([], true, chainId), addPhone, {
          passkeys: [first, phone, tablet, watch].map(credentialOf)
        })
      ).state
    }))
  )
  return prepareSliceWalletAccountChange({
    chains,
    creation: { ...creation, call: creationCall },
    previous: creation,
    signer: credentialOf(first),
    target: addPhone
  })
}

describe("a change's operations covered by another chain's", () => {
  test("charge nothing there, and the payer repays what they cost on top of its own", async () => {
    const { operations, proofLevels } = await prepared()
    const base = operations.find(({ chainId }) => chainId === 8453)
    const optimism = operations.find(({ chainId }) => chainId === 10)
    if (base === undefined || optimism === undefined)
      throw new Error("Missing operations.")
    const covered = coverSliceWalletAccountChangeOperations({
      covered: [10],
      operations,
      payer: 8453,
      proofLevels,
      quote: quoteOf(8453, "0.01")
    })
    if (covered === null) throw new Error("Nothing was covered.")
    const [paying, free] = covered
    // OP Mainnet's operation is the same but for its fees.
    expect(free).toEqual({
      chainId: 10,
      userOperation: {
        ...optimism.userOperation,
        maxFeePerGas: 0n,
        maxPriorityFeePerGas: 0n
      }
    })
    // Base's repays what OP Mainnet's costs at its own quote, as gas at
    // Base's price, beside its own.
    const repaysGas = getSliceWalletRelayCoverGas({
      costWei: getSliceWalletRelayOperationCost(optimism.userOperation),
      quote: quoteOf(8453, "0.01")
    })
    expect(paying?.repaysGas).toBe(repaysGas)
    expect(paying?.userOperation.callData).toBe(base.userOperation.callData)
    expect(
      getSliceWalletRelayOperationCost(
        paying?.userOperation ?? base.userOperation
      ) - getSliceWalletRelayOperationCost(base.userOperation)
    ).toBeGreaterThanOrEqual(
      getSliceWalletRelayOperationCost(optimism.userOperation)
    )
  })

  test("are none where the payer names a paymaster, or is one of them", async () => {
    const { operations, proofLevels } = await prepared()
    const withPaymaster = operations.map((operation) =>
      operation.chainId === 8453
        ? {
            ...operation,
            userOperation: {
              ...operation.userOperation,
              paymaster: "0x00000000000000000000000000000000000Fa1d0" as const,
              paymasterData: "0x" as const
            }
          }
        : operation
    )
    for (const [given, covered] of [
      [withPaymaster, [10]],
      [operations, [10, 8453]]
    ] as const)
      expect(
        coverSliceWalletAccountChangeOperations({
          covered,
          operations: given,
          payer: 8453,
          proofLevels,
          quote: quoteOf(8453, "0.01")
        })
      ).toBeNull()
  })
})
