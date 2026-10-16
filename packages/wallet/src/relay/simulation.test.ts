import { describe, expect, test } from "bun:test"
import {
  type Address,
  createPublicClient,
  custom,
  type Hex,
  isAddressEqual,
  toHex
} from "viem"
import { sliceWalletSimulationMulticall } from "../protocol/constants"
import {
  encodeSliceWalletDeviceApprovalBurnCall,
  getSliceWalletDevicePermissionData,
  getSliceWalletDevicePermissionId,
  sliceWalletDeviceApprovalLimit
} from "../protocol/devicePermission"
import {
  encodeKernelPermissionUninstallCalls,
  splitKernelNonce
} from "../protocol/kernel"
import type { SliceWalletAccountTargetRow } from "../protocol/types/accountTarget"
import { buildRecoveryRotationCalls } from "../recovery"
import { readSliceWalletAccountState } from "../rotation/state"
import type { SliceWalletPublicClient } from "../types/account"
import type { SliceWalletRelayStep } from "../types/relay"
import type { SliceWalletAccountChangeScope } from "../types/rotation"
import { sliceWalletRelayLimits } from "./limits"
import { parseSliceWalletRelayOperation } from "./operation"
import { getSliceWalletRelayScope, planSliceWalletRelay } from "./plan"
import {
  showsSliceWalletRelayEffect,
  simulateSliceWalletRelay
} from "./simulation"
import {
  account,
  approve,
  chainId,
  chainWith,
  createRelayChainNode,
  creation,
  credentialOf,
  idOrigin,
  installOf,
  laterMain,
  main,
  markersOf,
  phone,
  readState,
  rowOf,
  spare,
  storedRow,
  targetOf,
  targetOperation
} from "./test/relayFixtures"
import { buildSliceWalletRelayTransactions } from "./transactions"

type Chain = ReturnType<typeof chainWith>

const sender = "0x23618e81E3f5cdF7f54C3d65f7FBc0aBf5B21E8f" as Address
const target = targetOf()
const byPhone = await targetOperation({ by: phone, kind: "device", target })
const row = storedRow(target, byPhone)
const approval = await approve(main, phone)
const passkeys = [rowOf(main), rowOf(phone, { approvals: [approval] })]
const scope = getSliceWalletRelayScope({ creation, passkeys, row })

const deployStep = { kind: "deploy" } as const
const installStep = {
  approval,
  credential: credentialOf(phone),
  kind: "install"
} as const
const operationStep = {
  kind: "operation",
  operation: { ...byPhone, kind: "target" },
  source: 0
} as const
const steps: SliceWalletRelayStep[] = [deployStep, installStep, operationStep]
/** What each step's transaction does to the chain when it runs. */
const effects = [
  (chain: Chain) => chain.deploy(),
  (chain: Chain) => {
    chain.execute([installOf(phone)])
  },
  (chain: Chain) => {
    chain.execute(markersOf(target))
  }
]

type Request = {
  blockStateCalls: [
    { calls: { data: Hex; from: Address; gas: Hex; to: Address }[] }
  ]
  validation: boolean
}

/**
 * A node that answers one simulation of `chain`: each transaction does what
 * `does` says (nothing, when left out) unless it is among `failing`, and a
 * state read answers the chain as the calls before it left it.
 */
const nodeOf = (
  chain: Chain,
  {
    answer = (calls) => calls,
    does = effects,
    failing = []
  }: {
    answer?: (calls: object[]) => unknown
    does?: readonly (((chain: Chain) => void) | undefined)[]
    failing?: readonly number[]
  } = {}
) => {
  const requests: { method: string; params: [Request, string] }[] = []
  const client: SliceWalletPublicClient = createPublicClient({
    transport: custom({
      async request({ method, params }) {
        requests.push({ method, params })
        if (method !== "eth_simulateV1")
          throw new Error(`Unexpected request: ${method}`)
        const saved = chain.model.snapshot()
        let transaction = 0
        try {
          return [
            {
              baseFeePerGas: "0x0",
              calls: answer(
                (params as [Request])[0].blockStateCalls[0].calls.map(
                  ({ data, to }) => {
                    if (isAddressEqual(to, sliceWalletSimulationMulticall))
                      return {
                        gasUsed: "0x5208",
                        returnData: chain.model.read(data),
                        status: "0x1"
                      }
                    const index = transaction
                    transaction += 1
                    if (failing.includes(index))
                      return {
                        gasUsed: "0x5208",
                        returnData: "0x",
                        status: "0x0"
                      }
                    does[index]?.(chain)
                    return {
                      gasUsed: toHex(100_000 * (index + 1)),
                      returnData: "0x",
                      status: "0x1"
                    }
                  }
                )
              )
            }
          ]
        } finally {
          // A simulation changes nothing.
          chain.model.restore(saved)
        }
      }
    })
  })
  return { client, requests }
}

const simulate = (
  client: SliceWalletPublicClient,
  of: readonly SliceWalletRelayStep[] = steps,
  given: {
    row?: SliceWalletAccountTargetRow | null
    scope?: SliceWalletAccountChangeScope
  } = {}
) =>
  simulateSliceWalletRelay({
    account,
    chainId,
    client,
    creation,
    idOrigin,
    row,
    scope,
    sender,
    steps: of,
    transactions: buildSliceWalletRelayTransactions({
      account,
      chainId,
      creation,
      sender,
      steps: of
    }),
    ...given
  })

describe("simulating a chain's plan", () => {
  test("is one request, every call from the relayer's account with its gas, the state read after", async () => {
    const chain = chainWith([], false)
    const { client, requests } = nodeOf(chain)
    const outcome = await simulate(client)
    expect(outcome).toMatchObject({
      gasUsed: [100_000n, 200_000n, 300_000n],
      ok: true
    })
    expect(outcome.ok && outcome.state.deployed).toBe(true)
    // Nothing was sent, and nothing changed.
    expect(chain.model.deployed).toBe(false)

    expect(requests.map(({ method }) => method)).toEqual(["eth_simulateV1"])
    const [request, block] = requests[0]?.params ?? []
    expect(block).toBe("latest")
    expect(Object.keys(request ?? {}).sort()).toEqual([
      "blockStateCalls",
      "validation"
    ])
    expect(request?.validation).toBe(false)
    // No balance and no deposit is given to the account.
    expect(Object.keys(request?.blockStateCalls[0] ?? {})).toEqual(["calls"])
    const calls = request?.blockStateCalls[0].calls ?? []
    expect(calls.every(({ from }) => from === sender)).toBe(true)
    const transactions = buildSliceWalletRelayTransactions({
      account,
      chainId,
      creation,
      sender,
      steps
    })
    // The state is read before an operation that follows other steps, and
    // at the end.
    expect(calls.map(({ to }) => to)).toEqual([
      transactions[0]?.to,
      transactions[1]?.to,
      sliceWalletSimulationMulticall,
      transactions[2]?.to,
      sliceWalletSimulationMulticall
    ] as Address[])
    expect(calls.map(({ gas }) => BigInt(gas))).toEqual([
      sliceWalletRelayLimits.deploymentGas,
      sliceWalletRelayLimits.installationGas,
      sliceWalletRelayLimits.readGas,
      2_000_000n,
      sliceWalletRelayLimits.readGas
    ])
    expect(calls[2]?.data).toBe(calls[4]?.data as Hex)
  })

  test("reads the state once when no operation follows other steps", async () => {
    const alone = nodeOf(chainWith([phone]), {
      does: [(chain) => chain.execute(markersOf(target))]
    })
    expect((await simulate(alone.client, [operationStep])).ok).toBe(true)
    const without = nodeOf(chainWith([], false))
    expect((await simulate(without.client, steps.slice(0, 2))).ok).toBe(true)
    for (const { requests } of [alone, without])
      expect(
        requests[0]?.params[0].blockStateCalls[0].calls.filter(({ to }) =>
          isAddressEqual(to, sliceWalletSimulationMulticall)
        )
      ).toHaveLength(1)
  })

  test("refuses a plan one of whose calls fails", async () => {
    for (const failed of [0, 1, 2])
      expect(
        await simulate(
          nodeOf(chainWith([], false), { failing: [failed] }).client
        )
      ).toEqual({ failed, ok: false, reason: "call_failed" })
  })

  test("refuses a plan whose calls all succeed and whose effect is missing", async () => {
    // A deployment that leaves no code.
    expect(
      await simulate(
        nodeOf(chainWith([], false), { does: [] }).client,
        steps.slice(0, 1)
      )
    ).toEqual({ failed: 0, ok: false, reason: "effect_missing" })
    // An installation the chain did not take.
    expect(
      await simulate(
        nodeOf(chainWith([], false), { does: [effects[0]] }).client,
        steps.slice(0, 2)
      )
    ).toEqual({ failed: 1, ok: false, reason: "effect_missing" })
    // An operation EntryPoint took whose calls reverted: the signer's nonce
    // would be spent and nothing changed.
    expect(
      await simulate(
        nodeOf(chainWith([], false), { does: effects.slice(0, 2) }).client
      )
    ).toEqual({ failed: 2, ok: false, reason: "effect_missing" })
    // The version alone is not the target.
    const [version] = markersOf(target)
    expect(
      await simulate(
        nodeOf(chainWith([phone]), {
          does: [(chain) => chain.execute([version])]
        }).client,
        [operationStep]
      )
    ).toEqual({ failed: 0, ok: false, reason: "effect_missing" })
    // A chain that held this target once and moved on: the operation's
    // calls revert, and the target's own marker still stands.
    const moved = chainWith([phone])
    moved.execute(markersOf(target))
    moved.execute(markersOf({ ...target, recovery: null, version: 2 }))
    expect(
      await simulate(nodeOf(moved, { does: [] }).client, [operationStep])
    ).toEqual({ failed: 0, ok: false, reason: "effect_missing" })
    // Another target's markers than the stored row's.
    const other = { ...row, target: { ...target, recovery: null } }
    expect(
      await simulate(
        nodeOf(chainWith([phone]), {
          does: [(chain) => chain.execute(markersOf(target))]
        }).client,
        [operationStep],
        {
          row: other,
          scope: getSliceWalletRelayScope({ creation, passkeys, row: other })
        }
      )
    ).toEqual({ failed: 0, ok: false, reason: "effect_missing" })
    expect(
      await simulate(
        nodeOf(chainWith([phone]), {
          does: [(chain) => chain.execute(markersOf(target))]
        }).client,
        [operationStep],
        { row: null }
      )
    ).toEqual({ failed: 0, ok: false, reason: "effect_missing" })
  })

  test("refuses an operation that marks a chain its calls leave behind the target", async () => {
    // The spare is installed here and its approval unused: the removal's
    // target is applied only once it is uninstalled and its key burned.
    const removal = targetOf({
      removed: [
        {
          credentialIdHash: spare.credentialIdHash,
          version: 1
        }
      ]
    })
    const removing = await targetOperation({ by: main, target: removal })
    const removed = storedRow(removal, removing)
    const given = {
      row: removed,
      scope: getSliceWalletRelayScope({ creation, passkeys, row: removed })
    }
    const removalStep = {
      kind: "operation",
      operation: { ...removing, kind: "target" },
      source: 0
    } as const
    const uninstall = encodeKernelPermissionUninstallCalls(
      account,
      getSliceWalletDevicePermissionData(credentialOf(spare))
    )
    const burns = Array.from(
      { length: sliceWalletDeviceApprovalLimit },
      (_, approvalIndex) =>
        encodeSliceWalletDeviceApprovalBurnCall({
          account,
          approvalIndex,
          permissionId: getSliceWalletDevicePermissionId(spare.credentialIdHash)
        })
    )
    const burn = burns[0]
    if (burn === undefined) throw new Error("No burn")
    const simulated = (calls: Parameters<Chain["execute"]>[0]) =>
      simulate(
        nodeOf(chainWith([spare]), {
          does: [
            (chain) => {
              if (!chain.execute(calls)) throw new Error("The batch reverted.")
            }
          ]
        }).client,
        [removalStep],
        given
      )
    const missing = { failed: 0, ok: false, reason: "effect_missing" } as const
    // Both markers set, and nothing of the chain's own steps: the markers
    // say a batch carrying them ran, never that the chain is in line.
    expect(await simulated(markersOf(removal))).toEqual(missing)
    // One step of the two.
    expect(await simulated([burn, ...markersOf(removal)])).toEqual(missing)
    expect(await simulated([...uninstall, ...markersOf(removal)])).toEqual(
      missing
    )
    // Every step and no marker: nothing shows the operation's batch ran.
    expect(await simulated([...uninstall, burn])).toEqual(missing)
    expect(
      await simulated([...uninstall, ...burns, ...markersOf(removal)])
    ).toMatchObject({ ok: true })
  })

  test("judges an installation by the state before the operation it serves", async () => {
    // The signer's own operation makes it the root and uninstalls its
    // device permission: the installation still did what it was for.
    const promotion = targetOf({ root: credentialOf(laterMain) })
    const operation = await targetOperation({
      by: laterMain,
      kind: "device",
      target: promotion
    })
    const promoted = storedRow(promotion, operation)
    const laterApproval = await approve(main, laterMain)
    const chain = chainWith()
    const plan = [
      {
        approval: laterApproval,
        credential: credentialOf(laterMain),
        kind: "install"
      },
      {
        kind: "operation",
        operation: { ...operation, kind: "target" },
        source: 0
      }
    ] satisfies SliceWalletRelayStep[]
    const { client } = nodeOf(chain, {
      does: [
        (of) => of.execute([installOf(laterMain)]),
        (of) =>
          of.execute([
            ...buildRecoveryRotationCalls(credentialOf(laterMain)),
            ...encodeKernelPermissionUninstallCalls(
              account,
              getSliceWalletDevicePermissionData(credentialOf(laterMain))
            ),
            ...markersOf(promotion)
          ])
      ]
    })
    expect(
      await simulateSliceWalletRelay({
        account,
        chainId,
        client,
        creation,
        idOrigin,
        row: promoted,
        scope: getSliceWalletRelayScope({
          creation,
          passkeys: [rowOf(laterMain, { approvals: [laterApproval] })],
          row: promoted
        }),
        sender,
        steps: plan,
        transactions: buildSliceWalletRelayTransactions({
          account,
          chainId,
          creation,
          sender,
          steps: plan
        })
      })
    ).toMatchObject({ ok: true })
  })

  test("shows a whole plan's effects on a chain that runs its transactions", async () => {
    // From the read to the simulation, as a relay goes: the account has no
    // code, the phone is only approved, and its operation marks the target.
    const chain = chainWith([], false)
    const node = createRelayChainNode(chain)
    const client: SliceWalletPublicClient = createPublicClient({
      transport: custom({
        request: ({ method, params }) => node.request(method, params)
      })
    })
    const parsed = parseSliceWalletRelayOperation({
      account,
      idOrigin,
      operation: byPhone,
      passkeys,
      row
    })
    if (!("operation" in parsed)) throw new Error("The operation is refused.")
    const plan = planSliceWalletRelay({
      account,
      chainId,
      creation,
      idOrigin,
      operation: { operation: parsed.operation, source: 0 },
      passkeys,
      row,
      state: await readSliceWalletAccountState({
        account,
        chainId,
        client,
        scope
      })
    })
    if (plan.status !== "planned") throw new Error("Nothing is planned.")
    expect(plan.steps.map(({ kind }) => kind)).toEqual([
      "deploy",
      "install",
      "operation"
    ])
    const outcome = await simulate(client, plan.steps)
    expect(outcome).toMatchObject({ ok: true })
    expect(node.requests.map(({ method }) => method)).toEqual([
      "eth_call",
      "eth_simulateV1"
    ])
    expect(chain.model.deployed).toBe(false)
    // The same operation where the chain is past its nonce: EntryPoint
    // refuses it, and the simulation says which call failed.
    chain.deploy()
    chain.execute([installOf(phone)])
    chain.model.mutate(({ nonces }) =>
      nonces.set(splitKernelNonce(byPhone.userOperation.nonce).key, 1n)
    )
    expect(await simulate(client, [operationStep])).toEqual({
      failed: 0,
      ok: false,
      reason: "call_failed"
    })
  })

  test("throws for an answer that is not this simulation's", async () => {
    const answers: ((calls: object[]) => unknown)[] = [
      // Another number of answers than calls.
      (calls) => calls.slice(1),
      (calls) => [...calls, calls[0]],
      () => [],
      // A call without the gas it used.
      (calls) => calls.map((call) => ({ ...call, gasUsed: undefined })),
      // A state read that fails.
      (calls) => [
        ...calls.slice(0, -1),
        { gasUsed: "0x1", returnData: "0x", status: "0x0" }
      ]
    ]
    for (const answer of answers)
      await expect(
        simulate(nodeOf(chainWith([], false), { answer }).client)
      ).rejects.toThrow()
    // Two blocks, or none.
    for (const blocks of [[], [{ calls: [] }, { calls: [] }], null]) {
      const client: SliceWalletPublicClient = createPublicClient({
        transport: custom({ request: async () => blocks })
      })
      await expect(simulate(client)).rejects.toThrow("another simulation")
    }
  })

  test("takes each step with its own transaction", async () => {
    const { client, requests } = nodeOf(chainWith([], false))
    const transactions = buildSliceWalletRelayTransactions({
      account,
      chainId,
      creation,
      sender,
      steps
    })
    for (const given of [
      { steps: [], transactions: [] },
      { steps, transactions: transactions.slice(1) },
      { steps, transactions: transactions.toReversed() }
    ])
      await expect(
        simulateSliceWalletRelay({
          account,
          chainId,
          client,
          creation,
          idOrigin,
          row,
          scope,
          sender,
          ...given
        })
      ).rejects.toThrow("each step with its transaction")
    expect(requests).toEqual([])
  })
})

describe("a step's effect", () => {
  const shown = async (chain: Chain, step: SliceWalletRelayStep) =>
    showsSliceWalletRelayEffect({
      account,
      creation,
      idOrigin,
      row,
      state: await readState(chain, scope),
      step
    })

  test("is read from the account's state, never from a call's success", async () => {
    const [deploy, install, operation] = [
      deployStep,
      installStep,
      operationStep
    ]
    expect(await shown(chainWith([], false), deploy)).toBe(false)
    expect(await shown(chainWith(), deploy)).toBe(true)
    expect(await shown(chainWith(), install)).toBe(false)
    expect(await shown(chainWith([phone]), install)).toBe(true)
    // Another key under the same credential is not that passkey.
    expect(
      await shown(chainWith([phone]), {
        ...install,
        credential: { ...install.credential, publicKey: main.publicKey }
      })
    ).toBe(false)
    const marked = chainWith([phone])
    expect(await shown(marked, operation)).toBe(false)
    marked.execute(markersOf(target))
    expect(await shown(marked, operation)).toBe(true)
    // A kind whose effect is not known shows none.
    expect(
      await shown(marked, {
        ...operation,
        operation: { ...operation.operation, kind: "stop" as never }
      })
    ).toBe(false)
    expect(await shown(marked, { kind: "burn" } as never)).toBe(false)
  })

  test("of a target operation is the chain in line by its state, with the operation's markers", async () => {
    // The main passkey changed: the target's root is the later one.
    const promotion = targetOf({ root: credentialOf(laterMain) })
    const promoting = await targetOperation({
      by: laterMain,
      target: promotion
    })
    const promoted = storedRow(promotion, promoting)
    const shownOn = async (chain: Chain) =>
      showsSliceWalletRelayEffect({
        account,
        creation,
        idOrigin,
        row: promoted,
        state: await readState(
          chain,
          getSliceWalletRelayScope({ creation, passkeys, row: promoted })
        ),
        step: {
          kind: "operation",
          operation: { ...promoting, kind: "target" },
          source: 0
        }
      })
    // Marked with the target by a batch that left the root as it was: a
    // chain is in line only when its state shows every field applied.
    const marked = chainWith()
    marked.execute(markersOf(promotion))
    expect(await shownOn(marked)).toBe(false)
    // The root set and no marker: nothing says the operation's batch ran.
    const rotated = chainWith()
    rotated.execute(buildRecoveryRotationCalls(credentialOf(laterMain)))
    expect(await shownOn(rotated)).toBe(false)
    rotated.execute(markersOf(promotion))
    expect(await shownOn(rotated)).toBe(true)
  })
})
