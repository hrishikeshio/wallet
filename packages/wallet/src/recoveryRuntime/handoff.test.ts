import { describe, expect, it, mock } from "bun:test"
import { iEntryPointAbi } from "@slicekit/abi/wallet"
import {
  type Address,
  type Chain,
  createPublicClient,
  custom,
  decodeFunctionData,
  encodeFunctionResult,
  type Hex
} from "viem"
import { base, mainnet } from "viem/chains"
import { encodeKernelCalls } from "../kernel/execution"
import { getKernelReplayableRootNonceKey } from "../protocol/kernel"
import { getSliceWalletP256SignerId } from "../protocol/p256Server"
import { getSliceWalletRootInstallHash } from "../protocol/weightedRoot"
import { buildRecoveryRotationCalls } from "../recovery"
import type { SliceWalletPendingIdHandoff } from "../types/recoveryRuntime"
import type { SliceWalletReplayableUserOperation } from "../types/rotation"
import { SliceWalletRecoveryIncompleteError } from "./errors"
import { resumeSliceWalletRecoveryHandoff } from "./handoff"

const account = "0x1000000000000000000000000000000000000001" as const
const recoveredPublicKey = `0x04${"22".repeat(64)}` as const
const publicKey = `0x04${"33".repeat(64)}` as const
const handoverSalt = `0x${"5a".repeat(32)}` as const
const callData = encodeKernelCalls(
  buildRecoveryRotationCalls({
    credential: { credentialIdHash: `0x${"44".repeat(32)}`, publicKey },
    salt: handoverSalt
  })
)
const nonceKey = getKernelReplayableRootNonceKey()

/** The root a chain holds: `key`'s passkey alone, under `salt`. */
const rootOf = (key: Hex, salt: Hex) => ({
  installHash: getSliceWalletRootInstallHash({
    owners: [{ publicKey: key }],
    salt
  }),
  owners: [getSliceWalletP256SignerId(key)]
})

const createChain = (
  chain: Chain,
  sequence: bigint,
  recoveredSalt: Hex = `0x${"6b".repeat(32)}`
) => {
  let root = rootOf(recoveredPublicKey, recoveredSalt)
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
          abi: iEntryPointAbi,
          data: input.data
        })
        expect(decoded.args).toEqual([account, nonceKey])
        return encodeFunctionResult({
          abi: iEntryPointAbi,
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
    /** The root as a read naming `owners` answers it: those it holds. */
    readRoot: async (owners: readonly Address[]) => {
      // The handover names the Slice ID passkey and the recovered one.
      expect(owners).toEqual([
        getSliceWalletP256SignerId(publicKey),
        getSliceWalletP256SignerId(recoveredPublicKey)
      ])
      return {
        installHash: root.installHash,
        owners: owners.filter((owner) => root.owners.includes(owner))
      }
    },
    advance: () => {
      next += 1n
    },
    changeRoot: () => {
      root = rootOf(`0x04${"99".repeat(64)}`, recoveredSalt)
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
        root = rootOf(publicKey, handoverSalt)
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

  it("signs once per install hash, even at the same nonce", async () => {
    const chains = [
      createChain(mainnet, 0n),
      createChain(base, 0n, `0x${"7c".repeat(32)}`)
    ]
    let rotations: NonNullable<SliceWalletPendingIdHandoff["rotations"]> = []
    const sign = mock(
      async (_hash: Hex, _installHash: Hex) => "0x1234" as const
    )
    await resumeSliceWalletRecoveryHandoff({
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
    // One operation, at one nonce, but the recovered root's approval binds
    // each chain's install hash: two signatures.
    expect(sign).toHaveBeenCalledTimes(2)
    expect(sign.mock.calls[0]?.[0]).toBe(sign.mock.calls[1]?.[0] as Hex)
    expect(sign.mock.calls.map(([, installHash]) => installHash)).toEqual(
      chains.map(
        ({ chainId }) =>
          rootOf(
            recoveredPublicKey,
            chainId === mainnet.id
              ? `0x${"6b".repeat(32)}`
              : `0x${"7c".repeat(32)}`
          ).installHash
      )
    )
    // Each chain's saved handover names the install hash it was signed under.
    expect(
      rotations.map(({ chainIds, installHash }) => [chainIds, installHash])
    ).toEqual([
      [
        [mainnet.id],
        rootOf(recoveredPublicKey, `0x${"6b".repeat(32)}`).installHash
      ],
      [
        [base.id],
        rootOf(recoveredPublicKey, `0x${"7c".repeat(32)}`).installHash
      ]
    ])
    expect(chains.map(({ submitted }) => submitted.length)).toEqual([1, 1])
  })

  it("keeps an unchanged chain's signature when chains signed together split before a reload", async () => {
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
