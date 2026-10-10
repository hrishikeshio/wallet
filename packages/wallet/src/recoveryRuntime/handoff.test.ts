import { describe, expect, it, mock } from "bun:test"
import {
  type Chain,
  createPublicClient,
  custom,
  decodeFunctionData,
  encodeFunctionResult,
  type Hex
} from "viem"
import { base, mainnet } from "viem/chains"
import { encodeKernelCalls } from "../kernel/execution"
import {
  getKernelReplayableRootNonceKey,
  kernelEntryPointNonceAbi
} from "../protocol/kernel"
import { buildRecoveryRotationCalls } from "../recovery"
import { parseSliceWalletUncompressedPublicKey } from "../rootValidator"
import type { SliceWalletPendingIdHandoff } from "../types/recoveryRuntime"
import type { SliceWalletReplayableUserOperation } from "../types/rotation"
import { SliceWalletRecoveryIncompleteError } from "./errors"
import { resumeSliceWalletRecoveryHandoff } from "./handoff"

const account = "0x1000000000000000000000000000000000000001" as const
const recoveredPublicKey = `0x04${"22".repeat(64)}` as const
const publicKey = `0x04${"33".repeat(64)}` as const
const callData = encodeKernelCalls(
  buildRecoveryRotationCalls({
    publicKey,
    credentialIdHash: `0x${"44".repeat(32)}`
  })
)
const nonceKey = getKernelReplayableRootNonceKey()

const createChain = (chain: Chain, sequence: bigint) => {
  let root = parseSliceWalletUncompressedPublicKey(recoveredPublicKey)
  let failed = false
  let next = sequence
  const submitted: SliceWalletReplayableUserOperation[] = []
  const publicClient = createPublicClient({
    chain,
    transport: custom({
      request: async ({ method, params }) => {
        if (method !== "eth_call")
          throw new Error(`Unexpected method: ${method}.`)
        const [input] = params as [{ data: Hex }]
        const decoded = decodeFunctionData({
          abi: kernelEntryPointNonceAbi,
          data: input.data
        })
        expect(decoded.args).toEqual([account, nonceKey])
        return encodeFunctionResult({
          abi: kernelEntryPointNonceAbi,
          functionName: "getNonce",
          result: (nonceKey << 64n) | next
        })
      }
    })
  })
  return {
    chain,
    chainId: chain.id,
    publicClient,
    readRootPublicKey: async () => root,
    advance: () => {
      next += 1n
    },
    changeRoot: () => {
      root = { x: 1n, y: 2n }
    },
    failNext: () => {
      failed = true
    },
    submitted,
    payer: {
      submit: async (operation: SliceWalletReplayableUserOperation) => {
        if (failed) {
          failed = false
          throw new Error("Network unavailable.")
        }
        expect(operation.nonce).toBe((nonceKey << 64n) | next)
        expect(operation.callData).toBe(callData)
        submitted.push(operation)
        next += 1n
        root = parseSliceWalletUncompressedPublicKey(publicKey)
        return {
          success: true,
          transactionHash: `0x${"55".repeat(32)}` as const
        }
      }
    }
  }
}

describe("recovery handover authorization", () => {
  it("resumes partial handover and signs a fresh advanced nonce only on the unfinished chain", async () => {
    const chains = [createChain(mainnet, 0n), createChain(base, 3n)]
    let rotations: NonNullable<SliceWalletPendingIdHandoff["rotations"]> = []
    const sign = mock(async (_hash: Hex) => "0x1234" as const)
    const run = () =>
      resumeSliceWalletRecoveryHandoff({
        account,
        callData,
        chains,
        publicKey,
        recoveredPublicKey,
        rotations,
        save: (next) => {
          rotations = next
        },
        sign
      })
    chains[1]?.failNext()
    await expect(run()).rejects.toBeInstanceOf(
      SliceWalletRecoveryIncompleteError
    )
    expect(sign).toHaveBeenCalledTimes(2)
    expect(rotations.map(({ chainIds }) => chainIds)).toEqual([
      [mainnet.id],
      [base.id]
    ])
    chains[1]?.advance()
    await run()
    expect(sign).toHaveBeenCalledTimes(3)
    expect(sign.mock.calls[2]?.[0]).not.toBe(sign.mock.calls[1]?.[0])
    expect(chains.map(({ submitted }) => submitted.length)).toEqual([1, 1])
    expect(rotations.map(({ chainIds }) => chainIds)).toEqual([[base.id]])
  })

  it("replaces unrelated saved bytes and refuses a chain whose recovered root changed", async () => {
    const chain = createChain(base, 0n)
    let rotations: NonNullable<SliceWalletPendingIdHandoff["rotations"]> = []
    const sign = mock(async (_hash: Hex) => "0x1234" as const)
    const run = () =>
      resumeSliceWalletRecoveryHandoff({
        account,
        callData,
        chains: [chain],
        publicKey,
        recoveredPublicKey,
        rotations,
        save: (next) => {
          rotations = next
        },
        sign
      })
    chain.failNext()
    await expect(run()).rejects.toBeInstanceOf(
      SliceWalletRecoveryIncompleteError
    )
    rotations = rotations.map((rotation) => ({
      ...rotation,
      userOperation: { ...rotation.userOperation, callData: "0x1234" }
    }))
    await run()
    expect(sign).toHaveBeenCalledTimes(2)
    expect(chain.submitted).toHaveLength(1)
    chain.changeRoot()
    await expect(run()).rejects.toThrow("The recovered root changed")
    expect(sign).toHaveBeenCalledTimes(2)
    expect(chain.submitted).toHaveLength(1)
  })

  it("keeps an unchanged chain's signature when a shared group splits before a reload", async () => {
    const chains = [createChain(mainnet, 0n), createChain(base, 0n)]
    let rotations: NonNullable<SliceWalletPendingIdHandoff["rotations"]> = []
    let interrupt = false
    const sign = mock(async (_hash: Hex) => "0x1234" as const)
    const run = () =>
      resumeSliceWalletRecoveryHandoff({
        account,
        callData,
        chains,
        publicKey,
        recoveredPublicKey,
        rotations,
        sign,
        save: (next) => {
          rotations = next
          if (interrupt) {
            interrupt = false
            throw new Error("Reload after checkpoint.")
          }
        }
      })
    for (const chain of chains) chain.failNext()
    await expect(run()).rejects.toBeInstanceOf(
      SliceWalletRecoveryIncompleteError
    )
    expect(sign).toHaveBeenCalledTimes(1)
    const originalSignature = rotations[0]?.userOperation
    chains[0]?.advance()
    interrupt = true
    await expect(run()).rejects.toThrow("Reload after checkpoint")
    expect(rotations.map(({ chainIds }) => chainIds)).toEqual([
      [mainnet.id],
      [base.id]
    ])
    expect(rotations[1]?.userOperation).toEqual(originalSignature)
    await run()
    expect(sign).toHaveBeenCalledTimes(2)
    expect(chains.map(({ submitted }) => submitted.length)).toEqual([1, 1])
  })
})
