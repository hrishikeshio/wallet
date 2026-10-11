import { describe, expect, test } from "bun:test"
import { getSliceWalletDevicePermissionId } from "../deviceValidator"
import type { SliceWalletRotationEntry } from "../types/rotation"
import {
  resolveSliceWalletAccountChangeReference,
  syncSliceWalletAccountChanges
} from "./accountChanges"
import { getSliceWalletRotationNonceKey } from "./operation"
import {
  getSliceWalletAccountChangeScope,
  isSameSliceWalletAccountState,
  readSliceWalletAccountState
} from "./state"
import {
  type AccountChain,
  account,
  createChains,
  creation,
  device,
  first,
  include,
  recoveryAuthority,
  rootAuthority,
  signChange
} from "./test/accountChangeFixtures"

const read = async (
  chains: readonly AccountChain[],
  entries: readonly SliceWalletRotationEntry[] = []
) => {
  const scope = getSliceWalletAccountChangeScope({
    account,
    creation,
    entries,
    permissionIds: [getSliceWalletDevicePermissionId(first.credentialIdHash)]
  })
  const states = await Promise.all(
    chains.map(({ chainId, client }) =>
      readSliceWalletAccountState({ account, chainId, client, scope })
    )
  )
  const reference = resolveSliceWalletAccountChangeReference({
    anchorChainIds: chains.map(({ chainId }) => chainId),
    scope,
    states
  })
  if (reference === null) throw new Error("missing reference")
  return { reference, scope, states }
}

const align = async ({
  chains,
  entries = [],
  pending = [],
  unpaid = false
}: {
  chains: readonly AccountChain[]
  entries?: readonly SliceWalletRotationEntry[]
  pending?: readonly SliceWalletRotationEntry[]
  unpaid?: boolean
}) => {
  const current = await read(chains, [...entries, ...pending])
  const outcomes = await syncSliceWalletAccountChanges({
    account,
    creation,
    pending,
    reference: current.reference,
    scope: current.scope,
    targets: chains.map((chain, index) => {
      const state = current.states[index]
      if (state === undefined) throw new Error("missing state")
      return {
        chainId: chain.chainId,
        client: chain.client,
        payer: unpaid ? null : chain.payer,
        state
      }
    })
  })
  return { ...current, outcomes }
}

const rootKey = getSliceWalletRotationNonceKey(rootAuthority)
const recoveryKey = getSliceWalletRotationNonceKey(recoveryAuthority)

describe("alignment follows current security state", () => {
  test("equal configuration with unequal root and recovery counters needs no payer or replay", async () => {
    const chains = createChains()
    const counters = [
      [3n, 0n],
      [0n, 5n],
      [1n, 1n]
    ] as const
    for (const [index, chain] of chains.entries()) {
      const pair = counters[index]
      if (pair === undefined) throw new Error("missing counters")
      chain.model.mutate(({ nonces }) => {
        nonces.set(rootKey, pair[0])
        nonces.set(recoveryKey, pair[1])
      })
    }
    const { outcomes, reference, states } = await align({
      chains,
      unpaid: true
    })
    expect(reference.chainId).toBe(chains[0]?.chainId)
    expect(new Set(states.map(({ digest }) => digest)).size).toBe(1)
    expect(outcomes.map(({ status }) => status)).toEqual([
      "synced",
      "synced",
      "synced"
    ])
    for (const chain of chains) {
      expect(chain.sentCount()).toBe(0)
      expect(chain.methods()).toEqual(["eth_call"])
    }
    const [left, right] = states
    if (left === undefined || right === undefined)
      throw new Error("missing state")
    expect(isSameSliceWalletAccountState(left, right)).toBe(false)
  })

  test("equal configuration with crossing device counters retains the first reference", async () => {
    const chains = createChains()
    const phone = device(0x22)
    const installed = await signChange({
      calls: phone.install,
      sequence: 0n,
      signer: first
    })
    const key = getSliceWalletRotationNonceKey(phone.authority)
    for (const [index, chain] of chains.entries()) {
      include(chain, installed)
      chain.model.mutate(({ nonces }) => {
        nonces.set(rootKey, index === 0 ? 4n : 1n)
        nonces.set(key, index === 0 ? 0n : 3n)
      })
    }
    const { outcomes, reference } = await align({
      chains,
      entries: [installed]
    })
    expect(reference.chainId).toBe(chains[0]?.chainId)
    expect(outcomes.every(({ status }) => status === "synced")).toBe(true)
    for (const chain of chains) expect(chain.methods()).toEqual(["eth_call"])
  })

  test("equal configuration prefers a clear nonce dominator", async () => {
    const chains = createChains()
    chains[1]?.model.mutate(({ nonces }) => {
      nonces.set(rootKey, 2n)
      nonces.set(recoveryKey, 3n)
    })
    const { outcomes, reference } = await align({ chains })
    expect(reference.chainId).toBe(chains[1]?.chainId)
    expect(outcomes.every(({ status }) => status === "synced")).toBe(true)
    expect(chains.map((chain) => chain.sentCount())).toEqual([0, 0, 0])
  })

  test("a root change preserves each chain's unrelated recovery and device counters", async () => {
    const chains = createChains()
    const phone = device(0x22)
    const key = getSliceWalletRotationNonceKey(phone.authority)
    const installed = await signChange({
      calls: phone.install,
      sequence: 0n,
      signer: first
    })
    for (const [index, chain] of chains.entries()) {
      include(chain, installed)
      chain.model.mutate(({ nonces }) => {
        nonces.set(recoveryKey, BigInt(index))
        nonces.set(key, BigInt(2 - index))
      })
    }
    const pending = await signChange({
      calls: device(0x33).install,
      sequence: 1n,
      signer: first
    })
    const { outcomes } = await align({
      chains,
      entries: [installed],
      pending: [pending]
    })
    expect(outcomes.map(({ status }) => status)).toEqual([
      "synced",
      "synced",
      "synced"
    ])
    for (const [index, { state }] of outcomes.entries()) {
      expect(state.nonces.get(rootKey)).toBe(2n)
      expect(state.nonces.get(recoveryKey)).toBe(BigInt(index))
      expect(state.nonces.get(key)).toBe(BigInt(2 - index))
    }
    for (const chain of chains) {
      expect(chain.sentCount()).toBe(1)
      expect(chain.methods()).toEqual(["eth_call", "eth_call"])
    }
  })

  test("a device change does not require root counters to match", async () => {
    const chains = createChains()
    const phone = device(0x22)
    const key = getSliceWalletRotationNonceKey(phone.authority)
    const installed = await signChange({
      calls: phone.install,
      sequence: 0n,
      signer: first
    })
    for (const [index, chain] of chains.entries()) {
      include(chain, installed)
      chain.model.mutate(({ nonces }) => {
        nonces.set(rootKey, BigInt(index + 1))
      })
    }
    const pending = await signChange({
      authority: phone.authority,
      calls: device(0x33).install,
      sequence: 0n,
      signer: phone.credential
    })
    const { outcomes } = await align({
      chains,
      entries: [installed],
      pending: [pending]
    })
    expect(outcomes.every(({ status }) => status === "synced")).toBe(true)
    for (const [index, { state }] of outcomes.entries()) {
      expect(state.nonces.get(rootKey)).toBe(BigInt(index + 1))
      expect(state.nonces.get(key)).toBe(1n)
    }
    expect(chains.map((chain) => chain.sentCount())).toEqual([1, 1, 1])
  })

  test("an aligned target with another acting nonce is sent no signed operation", async () => {
    const chains = createChains()
    chains[0]?.model.mutate(({ nonces }) => nonces.set(rootKey, 1n))
    const pending = await signChange({
      calls: device(0x22).install,
      sequence: 1n,
      signer: first
    })
    const { outcomes } = await align({ chains, pending: [pending] })
    expect(outcomes.map(({ status }) => status)).toEqual([
      "synced",
      "diverged",
      "diverged"
    ])
    expect(outcomes[1]?.error).toContain(
      "at sequence 1 where its key stands at 0"
    )
    expect(chains.map((chain) => chain.sentCount())).toEqual([1, 0, 0])
    expect(chains[1]?.methods()).toEqual(["eth_call"])
  })
})
