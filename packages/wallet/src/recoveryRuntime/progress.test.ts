import { describe, expect, test } from "bun:test"
import type {
  SliceWalletPendingRecovery,
  SliceWalletRecoveryChainStatus,
  SliceWalletRecoveryRuntimeStatus
} from "../types/recoveryRuntime"
import {
  canExecuteSliceWalletRecoveryProposal,
  combineSliceWalletRecoveryTiming,
  countSliceWalletRecoveryStepOperations,
  formatSliceWalletRecoveryDuration,
  getSliceWalletRecoveryPollDelayMs,
  getSliceWalletRecoveryStage,
  getSliceWalletRecoveryStepFunding,
  getSliceWalletRecoveryWaitProgress,
  planSliceWalletRecoveryStart
} from "./progress"

const account = "0x0000000000000000000000000000000000000001" as const
/** Ethereum, where sign-ins are recorded, and Base for the wallet. */
const chain = (
  chainId: number,
  overrides: Partial<SliceWalletRecoveryChainStatus> = {}
): SliceWalletRecoveryChainStatus => ({
  authorization: chainId === 1,
  balance: 0n,
  blockTimestamp: 100n,
  chainId,
  chainName: chainId === 1 ? "Ethereum" : "Base",
  config: {
    delaySec: 100,
    expirationSec: 200,
    guardian: account,
    initialized: true
  },
  deployed: true,
  funding: {
    depositShortfall: 0n,
    maxFeePerGas: 1n,
    maxPriorityFeePerGas: 1n,
    operationGas: {
      callGasLimit: 1n,
      preVerificationGas: 1n,
      verificationGasLimit: 1n
    },
    requiredEoaBalance: 100n
  },
  proposal: null,
  recovered: false,
  ...overrides
})
const status = (
  overrides: Partial<SliceWalletRecoveryRuntimeStatus> = {}
): SliceWalletRecoveryRuntimeStatus => ({
  authorizationInvalidationConfirmed: false,
  blockTimestamp: 100n,
  chains: [chain(1), chain(8453)],
  completed: false,
  config: { delaySec: 100, initialized: true },
  pending: null,
  proposal: null,
  recoveredRoot: null,
  recoverySignerAddress: account,
  signer: "key",
  ...overrides
})
const pending = {
  account,
  credentialId: "replacement",
  credentialPublicKey: "0x34",
  proposals: [1, 8453].map((chainId) => ({
    callData: "0x12" as const,
    chainId,
    nonce: "1",
    permissionId: "0x56" as const,
    submissionHash: "0x78" as const
  }))
} satisfies SliceWalletPendingRecovery

describe("recovery progress", () => {
  test("execution respects EntryPoint's exact timelock and expiry boundaries", () => {
    const proposal = {
      status: "pending",
      validAfter: 100n,
      validUntil: 200n
    } as const
    expect(canExecuteSliceWalletRecoveryProposal(proposal, 99n)).toBe(false)
    expect(canExecuteSliceWalletRecoveryProposal(proposal, 100n)).toBe(false)
    expect(canExecuteSliceWalletRecoveryProposal(proposal, 101n)).toBe(true)
    expect(canExecuteSliceWalletRecoveryProposal(proposal, 200n)).toBe(true)
    expect(canExecuteSliceWalletRecoveryProposal(proposal, 201n)).toBe(false)
    expect(
      canExecuteSliceWalletRecoveryProposal(
        { ...proposal, validUntil: 0n },
        999n
      )
    ).toBe(true)
    expect(canExecuteSliceWalletRecoveryProposal(null, 150n)).toBe(false)
  })

  test("an observed executed proposal can restore a missing local checkpoint", () => {
    expect(
      canExecuteSliceWalletRecoveryProposal(
        { status: "executed", validAfter: 100n, validUntil: 200n },
        300n
      )
    ).toBe(true)
  })

  test("the chain decides the step: start, wait, finish or done", () => {
    expect(getSliceWalletRecoveryStage(status())).toBe("start")
    const waiting = status({
      pending,
      proposal: { status: "pending", validAfter: 200n, validUntil: 400n }
    })
    expect(getSliceWalletRecoveryStage(waiting)).toBe("wait")
    // A pending proposal past its expiry, or a cancelled one, starts again.
    expect(
      getSliceWalletRecoveryStage({ ...waiting, blockTimestamp: 401n })
    ).toBe("start")
    expect(
      getSliceWalletRecoveryStage({
        ...waiting,
        proposal: { status: "cancelled", validAfter: 200n, validUntil: 400n }
      })
    ).toBe("start")
    expect(
      getSliceWalletRecoveryStage({
        ...waiting,
        proposal: { status: "executed", validAfter: 200n, validUntil: 400n }
      })
    ).toBe("finish")
    expect(getSliceWalletRecoveryStage(status({ completed: true }))).toBe(
      "done"
    )
  })

  test("a visual countdown never bypasses EntryPoint’s exclusive timelock boundary", () => {
    const timing = {
      blockTimestamp: 200n,
      config: { delaySec: 100 },
      proposal: { status: "pending", validAfter: 200n, validUntil: 400n }
    } as const
    expect(getSliceWalletRecoveryWaitProgress(timing)).toEqual({
      percent: 99,
      readyAt: 201n,
      remainingSec: 1n,
      startedAt: 100n
    })
    expect(
      getSliceWalletRecoveryWaitProgress(timing, 10_000).remainingSec
    ).toBe(0n)
    expect(
      getSliceWalletRecoveryWaitProgress({ ...timing, blockTimestamp: 100n })
        .percent
    ).toBe(0)
  })

  test("checks rarely during the wait and every 15 seconds near its end", () => {
    const waiting = (blockTimestamp: bigint) => ({
      blockTimestamp,
      config: { delaySec: 259_200 },
      proposal: {
        status: "pending" as const,
        validAfter: 259_200n,
        validUntil: 0n
      }
    })
    expect(getSliceWalletRecoveryPollDelayMs(waiting(0n))).toBe(300_000)
    // The wait ends one second after validAfter.
    expect(getSliceWalletRecoveryPollDelayMs(waiting(259_201n - 200n))).toBe(
      80_000
    )
    expect(getSliceWalletRecoveryPollDelayMs(waiting(259_201n - 60n))).toBe(
      15_000
    )
    expect(getSliceWalletRecoveryPollDelayMs(waiting(259_201n))).toBe(300_000)
  })

  test("formats real waiting periods with their units", () => {
    expect(formatSliceWalletRecoveryDuration(259_200n)).toBe("3 days")
    expect(formatSliceWalletRecoveryDuration(187_200n)).toBe("2 days, 4 hours")
    expect(formatSliceWalletRecoveryDuration(3_601n)).toBe("1 hour")
    expect(formatSliceWalletRecoveryDuration(1n)).toBe("1 second")
  })

  test("funds every transaction a step sends from the payer's address, per chain", () => {
    expect(
      getSliceWalletRecoveryStepFunding({
        chain: chain(1, { balance: 150n }),
        operations: 2
      })
    ).toEqual({ operations: 2, required: 200n, shortfall: 50n })
    expect(
      getSliceWalletRecoveryStepFunding({
        chain: chain(8453, { balance: 150n }),
        operations: 1
      }).shortfall
    ).toBe(0n)
    const proposal = {
      status: "pending",
      validAfter: 50n,
      validUntil: 0n
    } as const
    const ready = status({
      chains: [chain(1, { proposal }), chain(8453, { proposal })],
      pending,
      proposal
    })
    const count = (
      signOutEveryApp: boolean,
      value: SliceWalletRecoveryRuntimeStatus,
      completionOperations?: (chainId: number) => number
    ) =>
      countSliceWalletRecoveryStepOperations({
        completionOperations,
        signOutEveryApp,
        stage: "finish",
        status: value
      }).map(({ chain: { chainId }, operations }) => [chainId, operations])
    // A rotation on each chain; signing apps out only on Ethereum.
    expect(count(true, ready)).toEqual([
      [1, 2],
      [8453, 1]
    ])
    expect(count(false, ready)).toEqual([
      [1, 1],
      [8453, 1]
    ])
    // A landed rotation and a confirmed sign-out send nothing more.
    const executed = { ...proposal, status: "executed" } as const
    expect(
      count(
        true,
        {
          ...ready,
          authorizationInvalidationConfirmed: true,
          chains: [chain(1, { proposal: executed }), chain(8453, { proposal })]
        },
        (chainId) => (chainId === 8453 ? 2 : 1)
      )
    ).toEqual([
      [1, 1],
      [8453, 3]
    ])
    // Starting proposes on both chains.
    expect(
      countSliceWalletRecoveryStepOperations({
        signOutEveryApp: true,
        stage: "start",
        status: status()
      }).map(({ operations }) => operations)
    ).toEqual([1, 1])
  })

  test("one waiting period: executable once every chain's proposal is", () => {
    // Ethereum's clock reads 1000, Base's 1004; 30s and 60s remain.
    const timing = combineSliceWalletRecoveryTiming([
      {
        blockTimestamp: 1_000n,
        config: { delaySec: 100 },
        proposal: { status: "pending", validAfter: 1_030n, validUntil: 2_000n }
      },
      {
        blockTimestamp: 1_004n,
        config: { delaySec: 100 },
        proposal: { status: "pending", validAfter: 1_064n, validUntil: 1_900n }
      }
    ])
    expect(timing).toEqual({
      blockTimestamp: 1_004n,
      config: { delaySec: 100 },
      proposal: { status: "pending", validAfter: 1_064n, validUntil: 1_900n }
    })
    expect(canExecuteSliceWalletRecoveryProposal(timing.proposal, 1_064n)).toBe(
      false
    )
    expect(canExecuteSliceWalletRecoveryProposal(timing.proposal, 1_065n)).toBe(
      true
    )
    // A chain already executed waits for nothing.
    expect(
      combineSliceWalletRecoveryTiming([
        {
          blockTimestamp: 1_000n,
          config: { delaySec: 100 },
          proposal: { status: "executed", validAfter: 900n, validUntil: 0n }
        },
        {
          blockTimestamp: 1_000n,
          config: { delaySec: 100 },
          proposal: { status: "pending", validAfter: 990n, validUntil: 0n }
        }
      ]).proposal
    ).toEqual({ status: "pending", validAfter: 990n, validUntil: 0n })
    // A chain without a proposal makes it unstarted; a cancelled one ends it.
    const base = {
      blockTimestamp: 1_000n,
      config: { delaySec: 100 },
      proposal: { status: "pending", validAfter: 990n, validUntil: 0n }
    } as const
    expect(
      combineSliceWalletRecoveryTiming([base, { ...base, proposal: null }])
        .proposal?.status
    ).toBe("none")
    expect(
      combineSliceWalletRecoveryTiming([
        base,
        { ...base, proposal: { ...base.proposal, status: "cancelled" } }
      ]).proposal?.status
    ).toBe("cancelled")
    expect(
      combineSliceWalletRecoveryTiming([
        { ...base, proposal: null },
        { ...base, proposal: null }
      ]).proposal
    ).toBeNull()
  })

  test("starting resumes the chains a recovery hasn't reached, and restarts an ended one everywhere", () => {
    const live = {
      blockTimestamp: 100n,
      chainId: 1,
      proposal: { status: "pending", validAfter: 200n, validUntil: 400n }
    } as const
    expect(
      planSliceWalletRecoveryStart([
        live,
        { ...live, chainId: 8453, proposal: null }
      ])
    ).toEqual({ chainIds: [8453], resume: true })
    expect(
      planSliceWalletRecoveryStart([
        { ...live, proposal: { ...live.proposal, status: "cancelled" } },
        { ...live, chainId: 8453, proposal: null }
      ])
    ).toEqual({ chainIds: [1, 8453], resume: false })
    expect(
      planSliceWalletRecoveryStart([
        { ...live, blockTimestamp: 401n },
        { ...live, chainId: 8453, proposal: null }
      ])
    ).toEqual({ chainIds: [1, 8453], resume: false })
    expect(
      planSliceWalletRecoveryStart([
        { ...live, proposal: null },
        { ...live, chainId: 8453, proposal: null }
      ])
    ).toEqual({ chainIds: [1, 8453], resume: false })
  })
})
