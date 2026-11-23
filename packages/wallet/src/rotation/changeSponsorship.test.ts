import { describe, expect, test } from "bun:test"
import { type Address, type Hex, parseGwei } from "viem"
import type { PaymasterClient } from "viem/account-abstraction"
import type { SliceWalletAccountTarget } from "../protocol/types/accountTarget"
import { getSliceWalletRelayQuote } from "../relay/quote"
import { prepareSliceWalletAccountChange } from "./change"
import {
  priceSliceWalletAccountChangeOperation,
  sponsorSliceWalletAccountChangeOperation
} from "./changeSponsorship"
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

const quote = (() => {
  const priced = getSliceWalletRelayQuote({
    baseFeePerGas: parseGwei("0.01"),
    chainId: 8453,
    dataFeePerByteWei: 0n,
    maxPriorityFeePerGas: parseGwei("0.001")
  })
  if (priced === null) throw new Error("No quote on Base.")
  return priced
})()

const addPhone: SliceWalletAccountTarget = target({
  owners: [credentialOf(first), credentialOf(phone)]
})

/** The change adding phone on Base, prepared from the chain at the creation. */
const prepared = async () => {
  const { state } = await stateFor(chainWith([], true, 8453), addPhone, {
    passkeys: [first, phone, tablet, watch].map(credentialOf)
  })
  const change = prepareSliceWalletAccountChange({
    chains: [{ chainId: 8453, quote, state }],
    creation: { ...creation, call: creationCall },
    previous: creation,
    signer: credentialOf(first),
    target: addPhone
  })
  const [operation] = change.operations
  if (operation === undefined) throw new Error("No operation on Base.")
  return { operation, proofLevels: change.proofLevels }
}

const paymasterAddress: Address = "0x00000000000000000000000000000000000Fa1d0"
const stubData = `0x${"ab".repeat(96)}` as Hex
const finalData = `0x${"cd".repeat(96)}` as Hex

/** A paymaster answering `stub`, and `final` when asked for its data. */
const paymasterOf = (stub: object, final: object = {}) => {
  const asked: { data: object[]; stub: object[] } = { data: [], stub: [] }
  const paymaster = {
    getPaymasterData: async (parameters: object) => {
      asked.data.push(parameters)
      return { paymaster: paymasterAddress, paymasterData: finalData, ...final }
    },
    getPaymasterStubData: async (parameters: object) => {
      asked.stub.push(parameters)
      return {
        paymaster: paymasterAddress,
        paymasterData: stubData,
        paymasterPostOpGasLimit: 0n,
        paymasterVerificationGasLimit: 60_000n,
        ...stub
      }
    }
  } as unknown as Pick<
    PaymasterClient,
    "getPaymasterData" | "getPaymasterStubData"
  >
  return { asked, paymaster }
}

describe("a change's operation with a paymaster", () => {
  test("takes a final stub's fields, with their bytes priced in and nothing else changed", async () => {
    const { operation, proofLevels } = await prepared()
    const { asked, paymaster } = paymasterOf({ isFinal: true })
    const sponsored = await sponsorSliceWalletAccountChangeOperation({
      operation,
      paymaster,
      proofLevels,
      quote
    })
    expect(sponsored?.chainId).toBe(8453)
    const { userOperation } = sponsored ?? { userOperation: null }
    expect(userOperation).toMatchObject({
      callData: operation.userOperation.callData,
      callGasLimit: operation.userOperation.callGasLimit,
      maxFeePerGas: operation.userOperation.maxFeePerGas,
      maxPriorityFeePerGas: operation.userOperation.maxPriorityFeePerGas,
      nonce: operation.userOperation.nonce,
      paymaster: paymasterAddress,
      paymasterData: stubData,
      paymasterPostOpGasLimit: 0n,
      paymasterVerificationGasLimit: 60_000n,
      verificationGasLimit: operation.userOperation.verificationGasLimit
    })
    // Priced again with the paymaster's address, gas limits and data: more
    // bytes for preVerificationGas to repay.
    expect(userOperation?.preVerificationGas).toBe(
      priceSliceWalletAccountChangeOperation({
        chainId: 8453,
        limits: operation.userOperation,
        proofLevels,
        quote,
        unsigned: {
          ...operation.userOperation,
          paymaster: paymasterAddress,
          paymasterData: stubData
        }
      })?.preVerificationGas
    )
    expect(
      (userOperation?.preVerificationGas ?? 0n) >
        operation.userOperation.preVerificationGas
    ).toBe(true)
    expect(asked.data).toEqual([])
    // It asked about the operation as prepared, at its chain.
    expect(asked.stub).toEqual([
      expect.objectContaining({
        callData: operation.userOperation.callData,
        chainId: 8453,
        nonce: operation.userOperation.nonce,
        sender: operation.userOperation.sender
      })
    ])
  })

  test("asks for the paymaster's data on the operation as priced, where the stub isn't final", async () => {
    const { operation, proofLevels } = await prepared()
    const { asked, paymaster } = paymasterOf({ isFinal: false })
    const sponsored = await sponsorSliceWalletAccountChangeOperation({
      operation,
      paymaster,
      proofLevels,
      quote
    })
    expect(sponsored?.userOperation.paymasterData).toBe(finalData)
    expect(asked.data).toEqual([
      expect.objectContaining({
        callGasLimit: sponsored?.userOperation.callGasLimit,
        paymasterVerificationGasLimit: 60_000n,
        preVerificationGas: sponsored?.userOperation.preVerificationGas,
        verificationGasLimit: sponsored?.userOperation.verificationGasLimit
      })
    ])
  })

  test("stays the account's where the stub names no gas for the paymaster, or its final data outgrows what was priced", async () => {
    const { operation, proofLevels } = await prepared()
    const unnamed = paymasterOf({
      isFinal: true,
      paymasterVerificationGasLimit: undefined
    })
    expect(
      await sponsorSliceWalletAccountChangeOperation({
        operation,
        paymaster: unnamed.paymaster,
        proofLevels,
        quote
      })
    ).toBeNull()
    // Priced for the stub's 96 bytes; the final data is 97.
    const longer = paymasterOf(
      { isFinal: false },
      { paymasterData: `0x${"cd".repeat(97)}` }
    )
    expect(
      await sponsorSliceWalletAccountChangeOperation({
        operation,
        paymaster: longer.paymaster,
        proofLevels,
        quote
      })
    ).toBeNull()
    expect(longer.asked.data).toHaveLength(1)
  })

  test("stays the account's where the paymaster's gas would pass the relayer's for one operation", async () => {
    const { operation, proofLevels } = await prepared()
    const { asked, paymaster } = paymasterOf({
      paymasterVerificationGasLimit: 5_000_000n
    })
    expect(
      await sponsorSliceWalletAccountChangeOperation({
        operation,
        paymaster,
        proofLevels,
        quote
      })
    ).toBeNull()
    expect(asked.data).toEqual([])
  })
})
