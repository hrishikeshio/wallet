import { describe, expect, test } from "bun:test"
import type { SliceWalletRotationEntry } from "../types/rotation"
import { syncSliceWalletAccountChanges } from "./accountChanges"
import { getSliceWalletRotationNonceKey } from "./operation"
import {
  getSliceWalletAccountChangeScope,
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
  own,
  passkey,
  recoveryAuthority,
  rootAuthority,
  signChange
} from "./test/accountChangeFixtures"

/** The caller picks the intended chain from its completed change journal. */
const sync = async ({
  chains,
  entries,
  referenceChainId = 1
}: {
  chains: readonly AccountChain[]
  entries: readonly SliceWalletRotationEntry[]
  referenceChainId?: number
}) => {
  const scope = getSliceWalletAccountChangeScope({ account, creation, entries })
  const states = await Promise.all(
    chains.map(({ chainId, client }) =>
      readSliceWalletAccountState({ account, chainId, client, scope })
    )
  )
  const reference = states.find(({ chainId }) => chainId === referenceChainId)
  if (reference === undefined) throw new Error("missing reference")
  return syncSliceWalletAccountChanges({
    account,
    candidates: own(entries),
    creation,
    reference,
    scope,
    targets: chains.map((chain, index) => {
      const state = states[index]
      if (state === undefined) throw new Error("missing state")
      return {
        chainId: chain.chainId,
        client: chain.client,
        payer: chain.payer,
        state
      }
    })
  })
}

const rootKey = getSliceWalletRotationNonceKey(rootAuthority)
const recoveryKey = getSliceWalletRotationNonceKey(recoveryAuthority)

describe("replay aligns security state at the target's actual nonce", () => {
  test("skips other nonce cohorts and accepts a higher-counter target", async () => {
    const chains = createChains()
    const sequences = [7n, 2n, 11n]
    const phone = device(0x22)
    const entries = await Promise.all(
      sequences.map((sequence) =>
        signChange({ calls: phone.install, sequence, signer: first })
      )
    )
    for (const [index, chain] of chains.entries()) {
      const sequence = sequences[index]
      if (sequence === undefined) throw new Error("missing nonce")
      chain.model.mutate(({ nonces }) => nonces.set(rootKey, sequence))
    }
    const [reference, , higher] = chains
    const [completed] = entries
    if (
      reference === undefined ||
      higher === undefined ||
      completed === undefined
    )
      throw new Error("missing fixture")
    expect(include(reference, completed).success).toBe(true)
    const outcomes = await sync({ chains, entries })
    expect(outcomes.map(({ status }) => status)).toEqual([
      "synced",
      "synced",
      "synced"
    ])
    expect(outcomes.map(({ state }) => state.nonces.get(rootKey))).toEqual([
      8n,
      3n,
      12n
    ])
    expect(chains.map((chain) => chain.sentCount())).toEqual([0, 1, 1])
    for (const chain of chains.slice(1))
      expect(chain.methods()).toEqual([
        "eth_call",
        "eth_simulateV1",
        "eth_call"
      ])
  })

  test("equal counters with different state can accept a fresh authorized change", async () => {
    const chains = createChains()
    const phone = device(0x22)
    const installed = await signChange({
      calls: phone.install,
      sequence: 0n,
      signer: first
    })
    const fresh = await signChange({
      calls: phone.install,
      sequence: 1n,
      signer: first
    })
    for (const [index, chain] of chains.entries()) {
      if (index === 1)
        chain.model.mutate(({ nonces }) => nonces.set(rootKey, 1n))
      else include(chain, installed)
    }
    const outcomes = await sync({ chains, entries: [installed, fresh] })
    expect(outcomes.every(({ status }) => status === "synced")).toBe(true)
    expect(outcomes.map(({ state }) => state.nonces.get(rootKey))).toEqual([
      1n,
      2n,
      1n
    ])
    expect(chains.map((chain) => chain.sentCount())).toEqual([0, 1, 0])
  })

  test("crossing counters cannot block a validated configuration match", async () => {
    const chains = createChains()
    const phone = device(0x22)
    const completed = await signChange({
      calls: phone.install,
      sequence: 0n,
      signer: first
    })
    const [reference, crossing] = chains
    if (reference === undefined || crossing === undefined)
      throw new Error("missing chain")
    include(reference, completed)
    reference.model.mutate(({ nonces }) => nonces.set(rootKey, 5n))
    crossing.model.mutate(({ nonces }) => nonces.set(recoveryKey, 9n))
    const outcomes = await sync({ chains, entries: [completed] })
    expect(outcomes.every(({ status }) => status === "synced")).toBe(true)
    expect(outcomes[1]?.state.nonces.get(rootKey)).toBe(1n)
    expect(outcomes[1]?.state.nonces.get(recoveryKey)).toBe(9n)
    expect(chains.map((chain) => chain.sentCount())).toEqual([0, 1, 1])
  })

  test("stops at the matching prefix before a later signed change alters the target", async () => {
    const chains = createChains()
    const phone = device(0x22)
    const installed = await signChange({
      calls: phone.install,
      sequence: 0n,
      signer: first
    })
    const unused = await signChange({
      calls: phone.uninstall,
      sequence: 1n,
      signer: first
    })
    const [reference] = chains
    if (reference === undefined) throw new Error("missing chain")
    include(reference, installed)
    const outcomes = await sync({ chains, entries: [installed, unused] })
    expect(outcomes.every(({ status }) => status === "synced")).toBe(true)
    for (const { state } of outcomes) {
      expect(state.nonces.get(rootKey)).toBe(1n)
      expect(
        state.permissions.get(phone.permissionId.toLowerCase())?.installed
      ).toBe(true)
    }
    expect(chains.map((chain) => chain.sentCount())).toEqual([0, 1, 1])
    // What the reference is past is tried first: the later change, which
    // it isn't past, is never simulated.
    expect(chains[1]?.methods()).toEqual([
      "eth_call",
      "eth_simulateV1",
      "eth_call"
    ])
  })

  test("never sends an invalid later signature when an earlier prefix aligns", async () => {
    const chains = createChains()
    const installed = await signChange({
      calls: device(0x22).install,
      sequence: 0n,
      signer: first
    })
    const invalid = await signChange({
      calls: device(0x33).install,
      sequence: 1n,
      signer: passkey(0x77)
    })
    const [reference] = chains
    if (reference === undefined) throw new Error("missing chain")
    include(reference, installed)
    const outcomes = await sync({ chains, entries: [installed, invalid] })
    expect(outcomes.every(({ status }) => status === "synced")).toBe(true)
    expect(outcomes.map(({ state }) => state.nonces.get(rootKey))).toEqual([
      1n,
      1n,
      1n
    ])
    expect(chains.map((chain) => chain.sentCount())).toEqual([0, 1, 1])
    for (const { state } of outcomes)
      expect(
        state.permissions.get(device(0x33).permissionId.toLowerCase())
          ?.installed
      ).toBe(false)
  })

  test("checks a matching prefix before a later nonce's alternatives exhaust its budget", async () => {
    const chains = createChains()
    const installed = await signChange({
      calls: device(0x22).install,
      sequence: 0n,
      signer: first
    })
    const invalid = await Promise.all(
      Array.from({ length: 8 }, (_, index) =>
        signChange({
          calls: device(0x33).install,
          fees: BigInt(index + 1),
          sequence: 1n,
          signer: passkey(0x77)
        })
      )
    )
    const [reference] = chains
    if (reference === undefined) throw new Error("missing chain")
    include(reference, installed)
    const outcomes = await sync({ chains, entries: [installed, ...invalid] })
    expect(outcomes.every(({ status }) => status === "synced")).toBe(true)
    expect(chains.map((chain) => chain.sentCount())).toEqual([0, 1, 1])
    expect(
      chains[1]?.methods().filter((method) => method === "eth_simulateV1")
    ).toHaveLength(1)
  })

  test("leaves a later signed change out when the counters alone can't tell it never ran", async () => {
    const chains = createChains()
    const phone = device(0x22)
    const installed = await signChange({
      calls: phone.install,
      sequence: 0n,
      signer: first
    })
    const unused = await signChange({
      calls: phone.uninstall,
      sequence: 1n,
      signer: first
    })
    const [reference] = chains
    if (reference === undefined) throw new Error("missing chain")
    include(reference, installed)
    // The reference moved past the later change's nonce another way.
    reference.model.mutate(({ nonces }) => nonces.set(rootKey, 2n))
    const outcomes = await sync({ chains, entries: [installed, unused] })
    expect(outcomes.every(({ status }) => status === "synced")).toBe(true)
    for (const { state } of outcomes)
      expect(
        state.permissions.get(phone.permissionId.toLowerCase())?.installed
      ).toBe(true)
    expect(chains.map((chain) => chain.sentCount())).toEqual([0, 1, 1])
    // Both, which ends elsewhere; then without the last.
    expect(
      chains[1]?.methods().filter((method) => method === "eth_simulateV1")
    ).toHaveLength(2)
  })
})
