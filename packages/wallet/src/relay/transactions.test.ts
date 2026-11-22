import { describe, expect, test } from "bun:test"
import {
  concat,
  decodeFunctionData,
  type Hex,
  keccak256,
  pad,
  slice,
  toFunctionSelector,
  toHex
} from "viem"
import { entryPoint09Abi, entryPoint09Address } from "viem/account-abstraction"
import { sliceWalletKernelAddresses } from "../protocol/constants"
import type { SliceWalletRelayStep } from "../types/relay"
import { getSliceWalletRelayOperationHash } from "./batch"
import { sliceWalletRelayLimits } from "./limits"
import {
  account,
  addOwnerOf,
  chainId,
  changeOf,
  changeOperation,
  creation,
  first,
  markersOf,
  second,
  storedCopyOf,
  targetAt
} from "./test/relayFixtures"
import {
  buildSliceWalletRelayTransactions,
  getSliceWalletRelayGasLimit
} from "./transactions"

const sender = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"
const copy = await storedCopyOf(first, 1)
const change = {
  ...(await changeOperation({
    by: first,
    userOperation: changeOf({
      calls: [addOwnerOf(second), ...markersOf(targetAt(1))],
      fields: {
        paymaster: "0x0000000000000000000000000000000000000Fee",
        paymasterData: "0xabcd",
        paymasterPostOpGasLimit: 30_000n,
        paymasterVerificationGasLimit: 70_000n
      },
      sequence: 1n
    })
  })),
  kind: "change" as const
}
const steps: SliceWalletRelayStep[] = [
  { kind: "deploy" },
  { kind: "operation", operation: copy, source: "copy" },
  { kind: "operation", operation: change, source: 0 }
]
const build = (given = steps, on = chainId) =>
  buildSliceWalletRelayTransactions({
    account,
    chainId: on,
    creation,
    sender,
    steps: given
  })

const packedOf = (data: Hex) => {
  const decoded = decodeFunctionData({ abi: entryPoint09Abi, data })
  if (decoded.functionName !== "handleOps") throw new Error("No handleOps.")
  return decoded.args
}

describe("the relayer's transactions", () => {
  test("are a deployment and each operation's handleOps, in the plan's order", () => {
    const [deploy, copied, own, ...more] = build()
    expect(more).toEqual([])
    expect(deploy).toMatchObject({
      data: creation.call.factoryData,
      gas: sliceWalletRelayLimits.deploymentGas,
      kind: "deploy",
      subject: pad(account, { size: 32 }),
      to: sliceWalletKernelAddresses.factory
    })
    expect(copied).toMatchObject({
      // The relay's signed gas and EntryPoint's overhead.
      gas: 800_000n + 1_000_000n + 200_000n,
      kind: "operation",
      subject: getSliceWalletRelayOperationHash({
        chainId,
        userOperation: copy.userOperation
      }),
      to: entryPoint09Address
    })
    expect(own).toMatchObject({
      // What the passkey signed, its paymaster's limits and EntryPoint's.
      gas: 300_000n + 400_000n + 70_000n + 30_000n + 200_000n,
      kind: "operation",
      subject: getSliceWalletRelayOperationHash({
        chainId,
        userOperation: change.userOperation
      }),
      to: entryPoint09Address
    })
    // Nothing carries value: a transaction has a target, data and gas.
    for (const transaction of build())
      expect(Object.keys(transaction).sort()).toEqual([
        "data",
        "fingerprint",
        "gas",
        "kind",
        "subject",
        "to"
      ])
  })

  test("send each operation as signed, its paymaster packed, the relayer its beneficiary", () => {
    const [, copied, own] = build()
    if (copied === undefined || own === undefined)
      throw new Error("No operations.")
    expect(slice(own.data, 0, 4)).toBe(
      toFunctionSelector(
        "handleOps((address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes)[],address)"
      )
    )
    const [[packed, ...others], beneficiary] = packedOf(own.data)
    const { userOperation } = change
    expect(others).toEqual([])
    expect(beneficiary).toBe(sender)
    expect(packed).toEqual({
      // Verification gas, then call gas: sixteen bytes each.
      accountGasLimits: concat([
        toHex(userOperation.verificationGasLimit, { size: 16 }),
        toHex(userOperation.callGasLimit, { size: 16 })
      ]),
      callData: userOperation.callData,
      gasFees: concat([
        toHex(userOperation.maxPriorityFeePerGas, { size: 16 }),
        toHex(userOperation.maxFeePerGas, { size: 16 })
      ]),
      initCode: "0x",
      nonce: userOperation.nonce,
      paymasterAndData: concat([
        "0x0000000000000000000000000000000000000fee",
        toHex(70_000n, { size: 16 }),
        toHex(30_000n, { size: 16 }),
        "0xabcd"
      ]),
      preVerificationGas: userOperation.preVerificationGas,
      sender: account,
      // The approval of several operations, as signed.
      signature: userOperation.signature
    })
    // The copy charges no fee, deploys nothing and names no paymaster.
    const [[packedCopy]] = packedOf(copied.data)
    expect(packedCopy).toMatchObject({
      gasFees: toHex(0n, { size: 32 }),
      initCode: "0x",
      paymasterAndData: "0x",
      signature: copy.userOperation.signature
    })
  })

  test("have one fingerprint for a step on a chain", () => {
    const first = build()
    expect(build()).toEqual(first)
    for (const { data, fingerprint, to } of first)
      expect(fingerprint).toBe(
        keccak256(concat([toHex(chainId, { size: 32 }), to, data]))
      )
    const elsewhere = build(steps, 10)
    const all = [...first, ...elsewhere].map(({ fingerprint }) => fingerprint)
    expect(new Set(all).size).toBe(all.length)
    // Another relayer account is another beneficiary, so another operation.
    const other = buildSliceWalletRelayTransactions({
      account,
      chainId,
      creation,
      sender: "0xa0Ee7A142d267C1f36714E4a8F75612F20a79720",
      steps
    })
    expect(other[0]?.fingerprint).toBe(first[0]?.fingerprint as Hex)
    expect(other[2]?.fingerprint).not.toBe(first[2]?.fingerprint as Hex)
  })

  test("need the creation for a deployment, and refuse more gas than a relay sends", () => {
    expect(() =>
      buildSliceWalletRelayTransactions({
        account,
        chainId,
        creation: null,
        sender,
        steps: [{ kind: "deploy" }]
      })
    ).toThrow("creation")
    expect(() =>
      build([
        {
          kind: "operation",
          operation: {
            ...change,
            userOperation: {
              ...change.userOperation,
              callGasLimit: 1_500_001n
            }
          },
          source: 0
        }
      ])
    ).toThrow("more gas")
  })
})

describe("the gas a transaction is sent with", () => {
  test("is a deployment's simulated gas and a quarter more, at most its cap, and an operation's signed limits", () => {
    const [deploy, , own] = build()
    if (deploy === undefined || own === undefined)
      throw new Error("No transactions.")
    expect(
      getSliceWalletRelayGasLimit({
        gasUsed: 400_000n,
        l1Gas: 0n,
        transaction: deploy
      })
    ).toBe(500_000n)
    expect(
      getSliceWalletRelayGasLimit({
        gasUsed: 1_300_000n,
        l1Gas: 0n,
        transaction: deploy
      })
    ).toBe(sliceWalletRelayLimits.deploymentGas)
    // An operation's limit follows what was signed, whatever it used.
    expect(
      getSliceWalletRelayGasLimit({
        gasUsed: 90_000n,
        l1Gas: 0n,
        transaction: own
      })
    ).toBe(1_000_000n)
  })

  test("adds the gas a chain takes for its data, and a quarter more, beside the cap", () => {
    const [deploy, , own] = build()
    if (deploy === undefined || own === undefined)
      throw new Error("No transactions.")
    // Arbitrum takes 3,000,000 gas for the data at a low base fee: more
    // than any cap, and the caps bound only what the transaction executes.
    const l1Gas = 3_000_000n
    expect(
      getSliceWalletRelayGasLimit({
        gasUsed: 1_300_000n,
        l1Gas,
        transaction: deploy
      })
    ).toBe(sliceWalletRelayLimits.deploymentGas + 3_750_000n)
    expect(
      getSliceWalletRelayGasLimit({
        gasUsed: 90_000n,
        l1Gas,
        transaction: own
      })
    ).toBe(1_000_000n + 3_750_000n)
    // A quarter more, rounded up: 1.25 is 2.
    expect(
      getSliceWalletRelayGasLimit({
        gasUsed: 90_000n,
        l1Gas: 1n,
        transaction: own
      })
    ).toBe(1_000_002n)
  })
})
