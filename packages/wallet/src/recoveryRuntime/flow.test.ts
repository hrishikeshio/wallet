import { describe, expect, mock, test } from "bun:test"
import type { Address, Hex } from "viem"
import type {
  SliceWalletPendingRecovery,
  SliceWalletRecoveryChainStatus,
  SliceWalletRecoveryFlowState,
  SliceWalletRecoveryRuntimeStatus
} from "../types/recoveryRuntime"
import {
  createSliceWalletRecoveryFlow,
  createSliceWalletRecoveryNotice,
  createSliceWalletRecoveryUnavailableNotice,
  describeSliceWalletRecoveryEndedProposal,
  describeSliceWalletRecoveryError,
  isSliceWalletRecoveryPollDue
} from "./flow"

const account = "0x0000000000000000000000000000000000000001" satisfies Address
const key = "0x1234" satisfies Hex
const pending = {
  account,
  credentialId: "replacement-passkey",
  credentialPublicKey: key,
  proposals: [
    { chainIds: [1, 8453], callData: key, nonce: "1", permissionId: key }
  ]
} satisfies SliceWalletPendingRecovery
const root = {
  account,
  credentialId: "replacement-passkey",
  credentialPublicKey: key
} as const
/** Ethereum, where sign-ins are recorded, and Base for the wallet. */
const chain = (
  chainId: number,
  overrides: Partial<SliceWalletRecoveryChainStatus> = {}
): SliceWalletRecoveryChainStatus => ({
  authorization: chainId === 1,
  balance: 1_000_000_000_000_000n,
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
    maxFeePerGas: 1n,
    operationGas: {
      callGasLimit: 1n,
      preVerificationGas: 1n,
      verificationGasLimit: 1n
    },
    requiredEoaBalance: 100n
  },
  proposal: null,
  recovered: false,
  request: null,
  ...overrides
})
const initial = (): SliceWalletRecoveryRuntimeStatus => ({
  authorizationInvalidationConfirmed: false,
  blockTimestamp: 100n,
  cancelled: false,
  chains: [chain(1), chain(8453)],
  completed: false,
  config: { delaySec: 100, initialized: true },
  pending: null,
  proposal: null,
  recoveredRoot: null,
  guardianAddress: account,
  payerAddress: account,
  signer: "key"
})
const ready = (): SliceWalletRecoveryRuntimeStatus => ({
  ...initial(),
  blockTimestamp: 201n,
  pending,
  proposal: { status: "pending", validAfter: 200n, validUntil: 400n }
})
const fixture = (value = initial()) => {
  let status = value
  const getStatus = mock(async () => status)
  const propose = mock(async () => {
    status = {
      ...status,
      pending,
      proposal: { status: "pending", validAfter: 200n, validUntil: 400n }
    }
    return pending
  })
  const execute = mock(async () => {
    status = {
      ...status,
      proposal: { status: "executed", validAfter: 200n, validUntil: 400n },
      recoveredRoot: root
    }
  })
  const invalidateAuthorizations = mock(async () => {
    status = { ...status, authorizationInvalidationConfirmed: true }
    return 1
  })
  const complete = mock(async () => {
    status = {
      ...status,
      completed: true,
      pending: null,
      proposal: null,
      recoveredRoot: null
    }
  })
  const runtime = { execute, getStatus, invalidateAuthorizations, propose }
  const changes: SliceWalletRecoveryFlowState[] = []
  const flow = createSliceWalletRecoveryFlow({
    complete,
    messages: { complete: "Completing…", start: "Starting…" },
    onChange: (state) => changes.push(state),
    runtime
  })
  return {
    changes,
    complete,
    flow,
    runtime,
    setStatus: (next: SliceWalletRecoveryRuntimeStatus) => {
      status = next
    }
  }
}

describe("guided recovery flow", () => {
  test("starts only an installed inactive recovery and resumes the actual pending wait", async () => {
    const { changes, flow, runtime } = fixture()
    await flow.refresh()
    expect(flow.getState().stage).toBe("start")
    await flow.start()
    expect(changes.some(({ message }) => message === "Starting…")).toBe(true)
    expect(runtime.propose).toHaveBeenCalledTimes(1)
    expect(flow.getState().stage).toBe("wait")
    expect(flow.getState().status?.proposal?.validAfter).toBe(200n)
    await flow.start()
    expect(runtime.propose).toHaveBeenCalledTimes(1)
    // Without recovery on Ethereum, sign-ins would stay with the lost
    // passkey: recovery starts on every chain or on none.
    const unavailable = fixture({
      ...initial(),
      chains: [
        chain(1, {
          config: { ...chain(1).config, initialized: false },
          deployed: false
        }),
        chain(8453)
      ],
      config: { delaySec: 100, initialized: false }
    })
    await unavailable.flow.start()
    expect(unavailable.runtime.propose).not.toHaveBeenCalled()
    expect(unavailable.flow.getState().error?.message).toBe(
      "Recovery isn’t set up on Ethereum for this account, so it can’t be recovered with this key or wallet."
    )
  })

  test("never finishes before the exclusive timelock boundary", async () => {
    const { complete, flow, runtime } = fixture({
      ...ready(),
      blockTimestamp: 200n
    })
    await flow.reviewFinish()
    expect(flow.getState().stage).toBe("wait")
    await flow.finish()
    expect(runtime.execute).not.toHaveBeenCalled()
    expect(complete).not.toHaveBeenCalled()
    expect(flow.getState().stage).not.toBe("done")
  })

  test("default sign-out verifies rotation, epoch invalidation and completion before Done", async () => {
    const { complete, flow, runtime } = fixture(ready())
    expect(flow.getState().signOutEveryApp).toBe(true)
    await flow.reviewFinish()
    expect(flow.getState().stage).toBe("finish")
    await flow.finish()
    expect(runtime.execute).toHaveBeenCalledTimes(1)
    expect(runtime.invalidateAuthorizations).toHaveBeenCalledTimes(1)
    expect(complete).toHaveBeenCalledTimes(1)
    expect(flow.getState().status?.authorizationInvalidationConfirmed).toBe(
      true
    )
    expect(flow.getState().status?.completed).toBe(true)
    expect(flow.getState().stage).toBe("done")
  })

  test("does not complete or claim Done when requested sign-out is unconfirmed", async () => {
    const { complete, flow, runtime } = fixture(ready())
    runtime.invalidateAuthorizations.mockImplementation(async () => 1)
    await flow.finish()
    expect(complete).not.toHaveBeenCalled()
    expect(flow.getState().stage).toBe("finish")
    expect(flow.getState().readable).toBe(false)
    expect(flow.getState().error?.detail).toContain(
      "invalidation could not be confirmed"
    )
    flow.dismissError()
    expect(flow.getState().error).toBeNull()
  })

  test("an unchecked choice and completed reload retain actual sign-out state", async () => {
    const { flow, runtime } = fixture(ready())
    flow.setSignOutEveryApp(false)
    await flow.finish()
    expect(runtime.invalidateAuthorizations).not.toHaveBeenCalled()
    expect(flow.getState().status?.authorizationInvalidationConfirmed).toBe(
      false
    )
    expect(flow.getState().stage).toBe("done")
    const restored = fixture({ ...initial(), completed: true })
    await restored.flow.refresh()
    expect(restored.flow.getState().stage).toBe("done")
    expect(
      restored.flow.getState().status?.authorizationInvalidationConfirmed
    ).toBe(false)
    expect(restored.runtime.propose).not.toHaveBeenCalled()
  })

  test("a failed or unconfirmed completion never produces a completed screen", async () => {
    for (const confirms of [false, true]) {
      const { complete, flow, runtime } = fixture({
        ...ready(),
        authorizationInvalidationConfirmed: true,
        recoveredRoot: root
      })
      complete.mockImplementation(async () => {
        if (!confirms) throw new Error("Network confirmation unavailable")
      })
      await flow.finish()
      expect(runtime.execute).not.toHaveBeenCalled()
      expect(runtime.invalidateAuthorizations).not.toHaveBeenCalled()
      expect(flow.getState().stage).not.toBe("done")
      expect(flow.getState().error).not.toBeNull()
    }
  })

  test("unavailable onchain state and concurrent clicks cannot launch recovery mutations", async () => {
    const { flow, runtime } = fixture()
    runtime.getStatus.mockImplementation(async () => {
      throw new Error("RPC unavailable")
    })
    await Promise.all([flow.start(), flow.start()])
    expect(runtime.propose).not.toHaveBeenCalled()
    expect(flow.getState().readable).toBe(false)
    expect(flow.getState().error?.message).toContain(
      "network could not be reached"
    )
  })

  test("background checks stay quiet and never overwrite a newer action", async () => {
    const { changes, flow, runtime, setStatus } = fixture(ready())
    await flow.refresh()
    expect(flow.getState().stage).toBe("wait")
    changes.length = 0
    setStatus({
      ...ready(),
      proposal: { status: "cancelled", validAfter: 200n, validUntil: 400n }
    })
    await flow.poll()
    expect(changes.every(({ busy, message }) => !busy && message === "")).toBe(
      true
    )
    expect(flow.getState().stage).toBe("start")
    const status = flow.getState().status
    if (status === null) throw new Error("Expected a status.")
    expect(describeSliceWalletRecoveryEndedProposal(status)).toContain(
      "cancelled"
    )
    // A failed background check keeps the last status and reports nothing.
    runtime.getStatus.mockImplementationOnce(async () => {
      throw new Error("RPC unavailable")
    })
    changes.length = 0
    await flow.poll()
    expect(changes).toEqual([])
    expect(flow.getState().error).toBeNull()
    // An action that starts meanwhile wins over the earlier check.
    const stale = Promise.withResolvers<SliceWalletRecoveryRuntimeStatus>()
    runtime.getStatus.mockImplementationOnce(() => stale.promise)
    const polling = flow.poll()
    setStatus(ready())
    await flow.refresh()
    stale.resolve({ ...ready(), pending: null, proposal: null })
    await polling
    expect(flow.getState().stage).toBe("wait")
    expect(flow.getState().status?.proposal?.status).toBe("pending")
  })

  test("a background check is due only during a quiet wait", () => {
    const waiting = (
      blockTimestamp: bigint
    ): SliceWalletRecoveryRuntimeStatus => ({
      ...ready(),
      blockTimestamp,
      proposal: { status: "pending", validAfter: 259_200n, validUntil: 0n }
    })
    const state: SliceWalletRecoveryFlowState = {
      busy: false,
      error: null,
      message: "",
      readable: true,
      signOutEveryApp: true,
      stage: "wait",
      status: waiting(0n)
    }
    const due = (
      overrides: Partial<SliceWalletRecoveryFlowState>,
      now = 300_000
    ) =>
      isSliceWalletRecoveryPollDue({
        now,
        observedAt: 0,
        polledAt: 0,
        state: { ...state, ...overrides }
      })
    expect(due({})).toBe(true)
    expect(due({}, 299_999)).toBe(false)
    expect(due({ busy: true })).toBe(false)
    expect(due({ error: { detail: "x", message: "x" } })).toBe(false)
    expect(due({ stage: "finish" })).toBe(false)
    expect(due({ status: waiting(259_201n - 60n) }, 14_999)).toBe(false)
    expect(due({ status: waiting(259_201n - 60n) }, 15_000)).toBe(true)
  })

  test("explains a proposal that was cancelled or expired instead of silently restarting", () => {
    expect(describeSliceWalletRecoveryEndedProposal(ready())).toBeNull()
    expect(describeSliceWalletRecoveryEndedProposal(initial())).toBeNull()
    expect(
      describeSliceWalletRecoveryEndedProposal({
        ...ready(),
        proposal: { status: "cancelled", validAfter: 200n, validUntil: 400n }
      })
    ).toContain("cancelled")
    expect(
      describeSliceWalletRecoveryEndedProposal({
        ...ready(),
        blockTimestamp: 401n
      })
    ).toContain("expired")
    // A burned nonce ends it too, with no proposal state to show it.
    expect(
      describeSliceWalletRecoveryEndedProposal({
        ...ready(),
        cancelled: true,
        proposal: { status: "none", validAfter: 0n, validUntil: 0n }
      })
    ).toContain("cancelled")
  })

  test("starts over only once a recovery ended, and says so", async () => {
    const ended = fixture({ ...ready(), cancelled: true, proposal: null })
    await ended.flow.start()
    expect(ended.runtime.propose).toHaveBeenCalledWith({ restart: true })
    const fresh = fixture()
    await fresh.flow.start()
    expect(fresh.runtime.propose).toHaveBeenCalledWith(undefined)
    expect(
      createSliceWalletRecoveryUnavailableNotice([
        "Ethereum",
        "OP Mainnet",
        "Base"
      ]).message
    ).toBe(
      "Recovery isn’t set up on Ethereum, OP Mainnet and Base for this account, so it can’t be recovered with this key or wallet."
    )
  })

  test("reports passkey cancellations and timeouts as cancellations, not network failures", () => {
    const notAllowed = new DOMException(
      "The operation either timed out or was not allowed.",
      "NotAllowedError"
    )
    const wrapped = new Error(
      "Failed to create credential.\n\nDetails: The operation either timed out or was not allowed.",
      { cause: notAllowed }
    )
    // A sign-out whose passkey prompt was dismissed keeps the cause.
    const invalidation = new Error(
      "Authorization invalidation failed. Retry invalidating app authorizations.",
      { cause: notAllowed }
    )
    for (const error of [
      notAllowed,
      wrapped,
      invalidation,
      new Error("Slice Wallet ceremony timed out."),
      new Error("Slice Wallet ceremony was cancelled.")
    ])
      expect(describeSliceWalletRecoveryError(error).message).toContain(
        "passkey request was cancelled"
      )
    for (const detail of [
      "RPC unavailable",
      "The request took too long to respond.",
      "HTTP request failed."
    ])
      expect(
        describeSliceWalletRecoveryError(new Error(detail)).message
      ).toContain("network could not be reached")
    expect(
      describeSliceWalletRecoveryError(
        new Error("Fund 0x1 with at least 0.01 ETH.")
      ).message
    ).toContain("needs more ETH")
    expect(
      describeSliceWalletRecoveryError(
        new Error("Fund 0x1 with at least 0.01 ETH on Ethereum.")
      ).message
    ).toBe(
      "The address that pays for recovery needs more ETH for network fees on Ethereum. Add the amount shown, then try again."
    )
    expect(
      describeSliceWalletRecoveryError(
        new Error("Recovery code checksum does not match. Check for a typo.")
      ).message
    ).toContain("could not be unlocked")
    const notice = createSliceWalletRecoveryNotice(
      "Connect the wallet you set up for recovery."
    )
    expect(describeSliceWalletRecoveryError(notice).message).toBe(
      "Connect the wallet you set up for recovery."
    )
    // A wallet that declines is not a passkey that was cancelled.
    for (const declined of [
      Object.assign(new Error("User rejected the request."), {
        name: "UserRejectedRequestError"
      }),
      new Error("Request failed.", {
        cause: Object.assign(new Error("MetaMask Tx Signature: User denied."), {
          code: 4001
        })
      })
    ])
      expect(describeSliceWalletRecoveryError(declined).message).toContain(
        "declined in your wallet"
      )
  })
})
