import { describe, expect, test } from "bun:test"
import { keccak256, toHex } from "viem"
import { buildSliceWalletAccountTargetMarkerCalls } from "../protocol/accountTargetMarkers"
import {
  getKernelStakerFactoryArgs,
  resolveSliceWalletDeployment
} from "../protocol/kernel"
import { sliceWalletChainRotationNonceKey } from "../protocol/rotationNonce"
import type { SliceWalletAccountTargetRow } from "../protocol/types/accountTarget"
import type { SliceWalletRecoveryStop } from "../types/recoveryStop"
import type {
  SliceWalletRelayOperation,
  SliceWalletRelayPlan
} from "../types/relay"
import { sliceWalletRelayLimits } from "./limits"
import {
  getSliceWalletRelayOperationFor,
  listSliceWalletRelaySteps,
  planSliceWalletRelay
} from "./plan"
import { getSliceWalletRelayScope } from "./scope"
import {
  account,
  addOwnerOf,
  chainId,
  chainWith,
  changeOf,
  changeOperation,
  creation,
  first,
  markersOf,
  readState,
  removeOwnerOf,
  requestKeyOf,
  rowOf,
  second,
  signedCopy,
  signStop,
  stopKeyOf,
  storedCopyOf,
  storedRow,
  targetAt,
  third
} from "./test/relayFixtures"

const passkeys = [rowOf(first), rowOf(second), rowOf(third)]

/** The account's row at `version`, proven by that version's copy. */
const rowAt = async (version: number) =>
  storedRow(
    targetAt(version),
    await signedCopy({ by: version === 3 ? second : first, version })
  )

/** Every stored copy up to `version`, each signed by an owner of its time. */
const copiesTo = async (version: number) =>
  Promise.all(
    Array.from({ length: version }, (_, index) =>
      storedCopyOf(index === 2 ? second : first, index + 1)
    )
  )

/** A chain's plan from one read through the relay's scope. */
const planOn = async ({
  chain,
  copies = [],
  operation = null,
  row,
  sponsored = true,
  stops = []
}: {
  chain: ReturnType<typeof chainWith>
  copies?: Awaited<ReturnType<typeof copiesTo>>
  operation?: SliceWalletRelayOperation | null
  row: SliceWalletAccountTargetRow | null
  sponsored?: boolean
  stops?: readonly SliceWalletRecoveryStop[]
}): Promise<SliceWalletRelayPlan> => {
  const scope = getSliceWalletRelayScope({
    creation,
    passkeys,
    row,
    stops: [...(operation?.kind === "stop" ? [operation] : []), ...stops]
  })
  return planSliceWalletRelay({
    account,
    copies,
    creation,
    operation: operation === null ? null : { operation, source: 0 },
    row,
    sponsored,
    state: await readState(chain, scope),
    stops
  })
}

/** The steps of a plan, by kind and what each operation is. */
const stepsOf = (plan: SliceWalletRelayPlan) =>
  plan.status === "planned"
    ? plan.steps.map((step) =>
        step.kind === "deploy"
          ? "deploy"
          : step.operation.kind === "copy"
            ? `copy ${step.operation.version}`
            : step.operation.kind
      )
    : plan

const ownAddition = async ({
  by = first,
  sequence = 0n,
  version = 1
}: {
  by?: typeof first
  sequence?: bigint
  version?: number
} = {}): Promise<SliceWalletRelayOperation> => ({
  ...(await changeOperation({
    by,
    userOperation: changeOf({
      calls: [
        addOwnerOf(version === 1 ? second : third),
        ...markersOf(targetAt(version))
      ],
      sequence
    })
  })),
  kind: "change"
})

describe("a chain's own operation", () => {
  test("runs as the chain stands where its signer is an owner there", async () => {
    const row = await rowAt(1)
    const chain = chainWith()
    expect(
      stepsOf(await planOn({ chain, operation: await ownAddition(), row }))
    ).toEqual(["change"])
    // Signed by a passkey the chain doesn't hold as an owner.
    expect(
      await planOn({ chain, operation: await ownAddition({ by: third }), row })
    ).toEqual({ reason: "signer_without_authority", status: "refused" })
    // At a sequence the chain-bound key is past, or one no copy reaches.
    chain.model.mutate(({ nonces }) =>
      nonces.set(sliceWalletChainRotationNonceKey, 1n)
    )
    expect(
      await planOn({ chain, operation: await ownAddition(), row })
    ).toEqual({ reason: "nonce_mismatch", status: "refused" })
    // A deployment of the relayer's own before it, with no copy, is no
    // catch-up: only on a chain Slice sponsors.
    const fresh = chainWith({ deployed: false })
    expect(
      stepsOf(
        await planOn({ chain: fresh, operation: await ownAddition(), row })
      )
    ).toEqual(["deploy", "change"])
    expect(
      await planOn({
        chain: fresh,
        operation: await ownAddition(),
        row,
        sponsored: false
      })
    ).toEqual({ reason: "no_code", status: "refused" })
  })

  test("follows the copies a chain brought up by copies lacks", async () => {
    const row = await rowAt(3)
    const copies = await copiesTo(3)
    // Brought up by the first copy: `second` added, marked 1, both keys at 1.
    const chain = chainWith({ added: [second], copied: true, version: 1 })
    const removal: SliceWalletRelayOperation = {
      ...(await changeOperation({
        by: second,
        userOperation: changeOf({
          calls: [removeOwnerOf(first), ...markersOf(targetAt(3))],
          sequence: 2n
        })
      })),
      kind: "change"
    }
    expect(
      stepsOf(await planOn({ chain, copies, operation: removal, row }))
    ).toEqual(["copy 2", "change"])
    // On a chain Slice doesn't sponsor too: the change repays the copy.
    expect(
      stepsOf(
        await planOn({
          chain,
          copies,
          operation: removal,
          row,
          sponsored: false
        })
      )
    ).toEqual(["copy 2", "change"])
    // Without the copy that fills the gap.
    expect(
      await planOn({
        chain,
        copies: copies.filter(({ version }) => version !== 2),
        operation: removal,
        row
      })
    ).toEqual({ reason: "nonce_mismatch", status: "refused" })
    // Its markers must be above the version the chain stands at.
    const stale: SliceWalletRelayOperation = {
      ...(await changeOperation({
        by: second,
        userOperation: changeOf({
          calls: [addOwnerOf(third), ...markersOf(targetAt(2))],
          sequence: 2n
        })
      })),
      kind: "change"
    }
    expect(
      await planOn({
        chain: chainWith({ added: [second, third], copied: true, version: 2 }),
        operation: stale,
        row: await rowAt(2)
      })
    ).toEqual({ reason: "not_above_version", status: "refused" })
  })

  test("goes behind the deployment and the copies a chain without code lacks, all the way to the stored target", async () => {
    const row = await rowAt(3)
    const copies = await copiesTo(3)
    const chain = chainWith({ deployed: false })
    // Second removes first after the two copies that add second and third:
    // the account pays for all of it, on a chain Slice sponsors nothing on.
    const removal: SliceWalletRelayOperation = {
      ...(await changeOperation({
        by: second,
        userOperation: changeOf({
          calls: [removeOwnerOf(first), ...markersOf(targetAt(3))],
          sequence: 2n
        })
      })),
      kind: "change"
    }
    expect(
      stepsOf(
        await planOn({
          chain,
          copies,
          operation: removal,
          row,
          sponsored: false
        })
      )
    ).toEqual(["deploy", "copy 1", "copy 2", "change"])
    // A change that leaves the fresh account short of the stored target.
    const short: SliceWalletRelayOperation = {
      ...(await changeOperation({
        by: second,
        userOperation: changeOf({
          calls: [addOwnerOf(third), ...markersOf(targetAt(2))],
          sequence: 1n
        })
      })),
      kind: "change"
    }
    expect(
      await planOn({ chain, copies, operation: short, row, sponsored: false })
    ).toEqual({ reason: "behind", status: "refused" })
  })

  test("goes behind no more copies than a plan sends, each a step a status read names", async () => {
    const row = await rowAt(1)
    const [stored] = await copiesTo(1)
    if (stored === undefined) throw new Error("No copy.")
    const { copies: most, statusSteps } = sliceWalletRelayLimits
    // A copy at every version the gap needs; the plan reads their versions.
    const copies = Array.from({ length: most + 1 }, (_, index) => ({
      ...stored,
      version: index + 1
    }))
    const behind = async (gap: number): Promise<SliceWalletRelayOperation> => ({
      ...(await changeOperation({
        by: first,
        userOperation: changeOf({
          calls: [
            addOwnerOf(second),
            ...buildSliceWalletAccountTargetMarkerCalls({
              account,
              targetHash: keccak256(toHex(gap)),
              version: gap + 1
            })
          ],
          sequence: BigInt(gap)
        })
      })),
      kind: "change"
    })
    const chain = chainWith()
    const planned = stepsOf(
      await planOn({ chain, copies, operation: await behind(most), row })
    )
    expect(planned).toEqual([
      ...copies.slice(0, most).map(({ version }) => `copy ${version}`),
      "change"
    ])
    // With the deployment, the most steps a chain's plan sends.
    expect(statusSteps).toBe(most + 2)
    expect(
      await planOn({ chain, copies, operation: await behind(most + 1), row })
    ).toEqual({ reason: "nonce_mismatch", status: "refused" })
  })

  test("deploys the account itself where it has no code, and nowhere else", async () => {
    const row = await rowAt(1)
    const { staker } = resolveSliceWalletDeployment({ chainId })
    if (staker === null) throw new Error("No Staker on the local chain.")
    const deploying: SliceWalletRelayOperation = {
      ...(await changeOperation({
        by: first,
        userOperation: changeOf({
          calls: [addOwnerOf(second), ...markersOf(targetAt(1))],
          fields: getKernelStakerFactoryArgs({
            factory: creation.call.factory,
            factoryData: creation.call.factoryData,
            staker
          })
        })
      })),
      kind: "change"
    }
    // No deployment of the relayer's own: the operation deploys it, paid by
    // the account, on a chain Slice pays nothing on.
    expect(
      stepsOf(
        await planOn({
          chain: chainWith({ deployed: false }),
          operation: deploying,
          row,
          sponsored: false
        })
      )
    ).toEqual(["change"])
    expect(
      await planOn({ chain: chainWith(), operation: deploying, row })
    ).toEqual({ reason: "nonce_mismatch", status: "refused" })
  })
})

describe("what charges no fee where Slice doesn't sponsor the chain", () => {
  test("a chain's own change with no fee is planned, and a copy a request names is refused", async () => {
    const row = await rowAt(1)
    const chain = chainWith()
    const free: SliceWalletRelayOperation = {
      ...(await changeOperation({
        by: first,
        userOperation: changeOf({
          calls: [addOwnerOf(second), ...markersOf(targetAt(1))],
          fields: { maxFeePerGas: 0n, maxPriorityFeePerGas: 0n }
        })
      })),
      kind: "change"
    }
    // Another chain's operation pays for it: whether it does is the
    // relay's to check.
    expect(
      stepsOf(await planOn({ chain, operation: free, row, sponsored: false }))
    ).toEqual(["change"])
    const [copy] = await copiesTo(1)
    if (copy === undefined) throw new Error("No copy.")
    expect(
      await planOn({ chain, operation: copy, row, sponsored: false })
    ).toEqual({ reason: "not_sponsored", status: "refused" })
  })
})

describe("copies alone", () => {
  test("bring a chain without the account up from its creation, every one of them", async () => {
    const row = await rowAt(3)
    const copies = await copiesTo(3)
    const chain = chainWith({ deployed: false })
    expect(stepsOf(await planOn({ chain, copies, row }))).toEqual([
      "deploy",
      "copy 1",
      "copy 2",
      "copy 3"
    ])
    // Copies that stop short would leave the fresh account with a removed
    // owner: nothing is deployed.
    expect(await planOn({ chain, copies: copies.slice(0, 2), row })).toEqual({
      reason: "behind",
      status: "refused"
    })
    // Copies alone, with nothing after them to repay them, only where Slice
    // sponsors the chain.
    expect(await planOn({ chain, copies, row, sponsored: false })).toEqual({
      reason: "not_sponsored",
      status: "refused"
    })
  })

  test("follow a chain's own operations no more, and a chain in line is current", async () => {
    const row = await rowAt(2)
    const copies = await copiesTo(2)
    // The first change came by the chain's own operation: copies no
    // longer line up there.
    const own = chainWith({ added: [second], version: 1 })
    expect(await planOn({ chain: own, copies, row })).toEqual({
      reason: "behind",
      status: "refused"
    })
    // On the copy track, the copy it lacks; then nothing.
    const copied = chainWith({ added: [second], copied: true, version: 1 })
    expect(stepsOf(await planOn({ chain: copied, copies, row }))).toEqual([
      "copy 2"
    ])
    const inLine = chainWith({
      added: [second, third],
      copied: true,
      version: 2
    })
    expect(await planOn({ chain: inLine, copies, row })).toEqual({
      status: "current"
    })
    // Under a raised floor no copy is sent.
    copied.model.mutate(({ setInstallFloor }) => setInstallFloor(1n))
    expect(await planOn({ chain: copied, copies, row })).toEqual({
      reason: "floor_raised",
      status: "refused"
    })
  })
})

describe("stops", () => {
  test("run alone where the account has code and holds their signer", async () => {
    const stop = await signStop({ by: first })
    const operation: SliceWalletRelayOperation = {
      chainIds: [chainId],
      kind: "stop",
      request: stop.request,
      signer: stop.signer,
      userOperation: stop.userOperation
    }
    expect(
      stepsOf(await planOn({ chain: chainWith(), operation, row: null }))
    ).toEqual(["stop"])
    expect(
      await planOn({
        chain: chainWith({ deployed: false }),
        operation,
        row: null
      })
    ).toEqual({ reason: "no_code", status: "refused" })
    // Signed by a passkey the chain doesn't hold.
    const byThird = await signStop({ by: third })
    expect(
      await planOn({
        chain: chainWith(),
        operation: {
          ...operation,
          signer: byThird.signer,
          userOperation: byThird.userOperation
        },
        row: null
      })
    ).toEqual({ reason: "signer_without_authority", status: "refused" })
    // A request whose key stands at 2 is over: nothing to send.
    const ended = chainWith()
    ended.model.mutate(({ nonces }) => nonces.set(requestKeyOf(), 2n))
    expect(await planOn({ chain: ended, operation, row: null })).toEqual({
      status: "current"
    })
    // Its own key past it: these bytes can't run, the request not ended.
    const spent = chainWith()
    spent.model.mutate(({ nonces }) => nonces.set(stopKeyOf(), 1n))
    expect(await planOn({ chain: spent, operation, row: null })).toEqual({
      reason: "nonce_mismatch",
      status: "refused"
    })
  })

  test("a stored stop is a chain's plan where the request names nothing there", async () => {
    const stop = await signStop({ by: second })
    const chain = chainWith({ added: [second] })
    expect(stepsOf(await planOn({ chain, row: null, stops: [stop] }))).toEqual([
      "stop"
    ])
    // Not where Slice pays nothing.
    expect(
      await planOn({ chain, row: null, sponsored: false, stops: [stop] })
    ).toEqual({ status: "current" })
  })
})

describe("the steps a request could come to", () => {
  test("are the deployment and copies, the operation, and stored stops where Slice sponsors the chain", async () => {
    const copies = await copiesTo(2)
    const operation = await ownAddition()
    const stop = await signStop({ by: first })
    expect(
      listSliceWalletRelaySteps({
        account,
        chainId,
        copies,
        creation,
        operation: getSliceWalletRelayOperationFor({
          chainId,
          operations: [operation]
        }),
        sponsored: true,
        stops: [stop]
      }).map((step) =>
        step.kind === "deploy"
          ? "deploy"
          : `${step.operation.kind} ${String(step.source)}`
      )
    ).toEqual(["deploy", "copy copy", "copy copy", "change 0"])
    expect(
      listSliceWalletRelaySteps({
        account,
        chainId,
        copies,
        creation,
        sponsored: false,
        stops: [stop]
      }).map((step) =>
        step.kind === "deploy" ? "deploy" : step.operation.kind
      )
    ).toEqual(["deploy", "copy", "copy"])
    expect(
      listSliceWalletRelaySteps({
        account,
        chainId,
        creation,
        sponsored: true,
        stops: [stop]
      }).map((step) => (step.kind === "deploy" ? "deploy" : step.source))
    ).toEqual(["deploy", "stop"])
  })
})
