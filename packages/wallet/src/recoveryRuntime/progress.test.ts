import { describe, expect, test } from "bun:test"
import type { SliceWalletRecoveryRuntimeStatus } from "../types/recoveryRuntime"
import {
  canExecuteSliceWalletRecoveryProposal,
  countSliceWalletRecoveryFinishOperations,
  formatSliceWalletRecoveryDuration,
  getSliceWalletRecoveryPollDelayMs,
  getSliceWalletRecoveryStage,
  getSliceWalletRecoveryStepFunding,
  getSliceWalletRecoveryWaitProgress
} from "./progress"

const account = "0x0000000000000000000000000000000000000001" as const
const status = (
  overrides: Partial<SliceWalletRecoveryRuntimeStatus> = {}
): SliceWalletRecoveryRuntimeStatus => ({
  authorizationInvalidationConfirmed: false,
  balance: 0n,
  blockTimestamp: 100n,
  canSignOutApps: true,
  completed: false,
  config: {
    delaySec: 100,
    expirationSec: 200,
    guardian: account,
    initialized: true
  },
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
  pending: null,
  proposal: null,
  recoveredRoot: null,
  recoverySignerAddress: account,
  signer: "key",
  ...overrides
})
const pending = {
  account,
  callData: "0x12",
  credentialId: "replacement",
  credentialPublicKey: "0x34",
  nonce: "1",
  permissionId: "0x56",
  submissionHash: "0x78"
} as const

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

  test("funds every transaction a step sends from the recovery key's address", () => {
    expect(
      getSliceWalletRecoveryStepFunding({
        operations: 2,
        status: status({ balance: 150n })
      })
    ).toEqual({ operations: 2, required: 200n, shortfall: 50n })
    expect(
      getSliceWalletRecoveryStepFunding({
        operations: 1,
        status: status({ balance: 150n })
      }).shortfall
    ).toBe(0n)
    const ready = status({
      pending,
      proposal: { status: "pending", validAfter: 50n, validUntil: 0n }
    })
    expect(
      countSliceWalletRecoveryFinishOperations({
        signOutEveryApp: true,
        status: ready
      })
    ).toBe(2)
    expect(
      countSliceWalletRecoveryFinishOperations({
        signOutEveryApp: false,
        status: ready
      })
    ).toBe(1)
    // Off the authorization chain the sign-out is never sent.
    expect(
      countSliceWalletRecoveryFinishOperations({
        signOutEveryApp: true,
        status: { ...ready, canSignOutApps: false }
      })
    ).toBe(1)
    // A landed rotation and a confirmed sign-out send nothing more.
    expect(
      countSliceWalletRecoveryFinishOperations({
        completionOperations: 2,
        signOutEveryApp: true,
        status: {
          ...ready,
          authorizationInvalidationConfirmed: true,
          proposal: { status: "executed", validAfter: 50n, validUntil: 0n }
        }
      })
    ).toBe(2)
  })
})
