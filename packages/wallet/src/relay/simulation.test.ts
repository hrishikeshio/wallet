import { describe, expect, test } from "bun:test"
import { type Address, createPublicClient, custom, type Hex, toHex } from "viem"
import { getSliceWalletAccountTargetRoot } from "../accountTarget"
import { sliceWalletSimulationMulticall } from "../protocol/constants"
import type { SliceWalletPublicClient } from "../types/account"
import type {
  SliceWalletRelayOperation,
  SliceWalletRelayStep
} from "../types/relay"
import { getSliceWalletRelayScope } from "./scope"
import {
  showsSliceWalletRelayEffect,
  simulateSliceWalletRelay
} from "./simulation"
import {
  account,
  addOwnerOf,
  chainId,
  chainWith,
  changeOf,
  changeOperation,
  createRelayChainNode,
  creation,
  first,
  markersOf,
  ownerOf,
  readState,
  requestKeyOf,
  rowOf,
  second,
  signedCopy,
  signStop,
  storedCopyOf,
  storedRow,
  targetAt,
  third
} from "./test/relayFixtures"
import { buildSliceWalletRelayTransactions } from "./transactions"

const sender = "0x23618e81E3f5cdF7f54C3d65f7FBc0aBf5B21E8f" as Address
const passkeys = [rowOf(first), rowOf(second), rowOf(third)]
const row = storedRow(targetAt(3), await signedCopy({ by: second, version: 3 }))
const copies = await Promise.all([
  storedCopyOf(first, 1),
  storedCopyOf(first, 2),
  storedCopyOf(second, 3)
])

/** One simulation of `steps` on `chain`, through the relay's scope. */
const simulate = async ({
  chain,
  steps,
  stops = []
}: {
  chain: ReturnType<typeof chainWith>
  steps: readonly SliceWalletRelayStep[]
  stops?: Parameters<typeof getSliceWalletRelayScope>[0]["stops"]
}) => {
  const transactions = buildSliceWalletRelayTransactions({
    account,
    chainId,
    creation,
    sender,
    steps
  })
  // Each operation's event names its hash, as EntryPoint's does.
  const hashes = new Map<bigint, Hex>(
    steps.flatMap((step, index) =>
      step.kind === "operation"
        ? [
            [
              step.operation.userOperation.nonce,
              transactions[index]?.subject ?? "0x"
            ] as const
          ]
        : []
    )
  )
  const node = createRelayChainNode(chain, hashes)
  const client: SliceWalletPublicClient = createPublicClient({
    transport: custom({
      request: ({ method, params }) => node.request(method, params ?? [])
    })
  })
  const scope = getSliceWalletRelayScope({
    creation,
    passkeys,
    row,
    ...(stops === undefined ? {} : { stops })
  })
  const result = await simulateSliceWalletRelay({
    account,
    chainId,
    client,
    scope,
    sender,
    steps,
    transactions
  })
  return { node, result, scope, transactions }
}

const copySteps = (versions: readonly number[]): SliceWalletRelayStep[] =>
  versions.map((version) => {
    const copy = copies[version - 1]
    if (copy === undefined) throw new Error(`No copy of ${version}.`)
    return { kind: "operation", operation: copy, source: "copy" }
  })

describe("simulating a chain's plan", () => {
  test("is one request, every call from the relayer's account with its gas, the state read after", async () => {
    const chain = chainWith({ deployed: false })
    const steps = [{ kind: "deploy" } as const, ...copySteps([1, 2, 3])]
    const { node, result, transactions } = await simulate({ chain, steps })
    expect(result.ok).toBe(true)
    if (!result.ok) return
    expect(node.requests.map(({ method }) => method)).toEqual([
      "eth_simulateV1"
    ])
    const [request] = node.requests
    if (request === undefined) throw new Error("No simulation.")
    const [{ blockStateCalls, validation }] = request.params as [
      {
        blockStateCalls: [{ calls: { from: Address; gas: Hex; to: Address }[] }]
        validation: boolean
      }
    ]
    expect(validation).toBe(false)
    expect(blockStateCalls[0].calls.map(({ from, to }) => [from, to])).toEqual([
      ...transactions.map(({ to }) => [sender, to]),
      [sender, sliceWalletSimulationMulticall]
    ])
    expect(blockStateCalls[0].calls.slice(0, -1).map(({ gas }) => gas)).toEqual(
      transactions.map(({ gas }) => toHex(gas))
    )
    expect(result.gasUsed).toEqual([100_000n, 200_000n, 300_000n, 400_000n])
    // The account stands as the stored target says: the creation's passkey
    // removed, the two added ones its owners.
    expect(
      getSliceWalletAccountTargetRoot({ creation, state: result.state })
    ).toMatchObject({
      complete: true,
      owners: [ownerOf(second), ownerOf(third)]
        .map((owner) => owner.toLowerCase())
        .sort()
    })
    expect(
      result.state.root.removed.map((owner) => owner.toLowerCase())
    ).toEqual([ownerOf(first).toLowerCase()])
    // The last operation's event.
    expect(result.operation?.userOperationHash).toBe(
      transactions[3]?.subject as Hex
    )
    // Nothing was sent: the chain is as it was.
    expect(chain.model.deployed).toBe(false)
  })

  test("runs a chain's own change after the copies it lacks", async () => {
    const chain = chainWith({ added: [second], copied: true, version: 1 })
    const own: SliceWalletRelayOperation = {
      ...(await changeOperation({
        by: first,
        userOperation: changeOf({
          calls: [addOwnerOf(third), ...markersOf(targetAt(2))],
          sequence: 1n
        })
      })),
      kind: "change"
    }
    const { result, transactions } = await simulate({
      chain,
      steps: [{ kind: "operation", operation: own, source: 0 }]
    })
    expect(result.ok && result.operation?.userOperationHash).toBe(
      transactions[0]?.subject as Hex
    )
    // At a nonce the chain-bound key doesn't stand at: the call fails.
    const early: SliceWalletRelayOperation = {
      ...own,
      userOperation: {
        ...own.userOperation,
        nonce: own.userOperation.nonce + 1n
      }
    }
    expect(
      (
        await simulate({
          chain,
          steps: [{ kind: "operation", operation: early, source: 0 }]
        })
      ).result
    ).toEqual({ failed: 0, ok: false, reason: "call_failed" })
  })

  test("refuses a copy whose calls revert: its effect is missing", async () => {
    // `second` is an owner already: copy 1's addition reverts, its nonce spent.
    const chain = chainWith({ added: [second] })
    expect((await simulate({ chain, steps: copySteps([1]) })).result).toEqual({
      failed: 0,
      ok: false,
      reason: "effect_missing"
    })
  })

  test("reads the state just before a stop, and shows its two burns", async () => {
    const stop = await signStop({ by: first })
    const operation: SliceWalletRelayOperation = {
      chainIds: [chainId],
      kind: "stop",
      request: stop.request,
      signer: stop.signer,
      userOperation: stop.userOperation
    }
    const chain = chainWith()
    const { node, result } = await simulate({
      chain,
      steps: [{ kind: "operation", operation, source: 0 }],
      stops: [stop]
    })
    expect(result.ok && result.state.nonces.get(requestKeyOf())).toBe(2n)
    const [request] = node.requests
    if (request === undefined) throw new Error("No simulation.")
    const [{ blockStateCalls }] = request.params as [
      { blockStateCalls: [{ calls: { to: Address }[] }] }
    ]
    expect(blockStateCalls[0].calls.map(({ to }) => to)).toEqual([
      sliceWalletSimulationMulticall,
      expect.any(String),
      sliceWalletSimulationMulticall
    ])
  })

  test("takes each step with its own transaction", async () => {
    const chain = chainWith()
    const client: SliceWalletPublicClient = createPublicClient({
      transport: custom({ request: async () => [] })
    })
    const scope = getSliceWalletRelayScope({ creation, passkeys, row })
    for (const [steps, transactions] of [
      [[], []],
      [copySteps([1]), []]
    ] as const)
      await expect(
        simulateSliceWalletRelay({
          account,
          chainId,
          client,
          scope,
          sender,
          steps,
          transactions
        })
      ).rejects.toThrow("each step with its transaction")
    // An answer that is not this simulation's.
    await expect(
      simulateSliceWalletRelay({
        account,
        chainId,
        client,
        scope,
        sender,
        steps: copySteps([1]),
        transactions: buildSliceWalletRelayTransactions({
          account,
          chainId,
          creation,
          sender,
          steps: copySteps([1])
        })
      })
    ).rejects.toThrow("another simulation")
    expect(chain.model.deployed).toBe(true)
  })
})

describe("a step's effect", () => {
  test("is the account's code for a deployment, an operation's event, and a stop's two burns", async () => {
    const chain = chainWith()
    const scope = getSliceWalletRelayScope({ creation, passkeys, row })
    const state = await readState(chain, scope)
    const step = copySteps([1])[0]
    if (step === undefined) throw new Error("No step.")
    expect(
      showsSliceWalletRelayEffect({ state, step: { kind: "deploy" } })
    ).toBe(true)
    const event = {
      actualGasCost: 0n,
      actualGasUsed: 1n,
      nonce: 0n,
      sender: account,
      success: true,
      userOperationHash: `0x${"11".repeat(32)}` as Hex
    }
    expect(showsSliceWalletRelayEffect({ event, state, step })).toBe(true)
    expect(
      showsSliceWalletRelayEffect({
        event: { ...event, success: false },
        state,
        step
      })
    ).toBe(false)
    // No event, no effect: a call's success says nothing.
    expect(showsSliceWalletRelayEffect({ state, step })).toBe(false)
    const stop = await signStop({ by: first })
    const stopStep: SliceWalletRelayStep = {
      kind: "operation",
      operation: {
        chainIds: [chainId],
        kind: "stop",
        request: stop.request,
        signer: stop.signer,
        userOperation: stop.userOperation
      },
      source: "stop"
    }
    expect(showsSliceWalletRelayEffect({ state, step: stopStep })).toBe(false)
  })
})
