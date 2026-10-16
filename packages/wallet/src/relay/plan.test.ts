import { describe, expect, test } from "bun:test"
import type { Hex } from "viem"
import {
  encodeSliceWalletDeviceApprovalBurnCall,
  getSliceWalletDevicePermissionData,
  getSliceWalletDevicePermissionId,
  sliceWalletDeviceApprovalLimit
} from "../protocol/devicePermission"
import {
  encodeKernelPermissionUninstallCalls,
  getKernelReplayableRootNonceKey
} from "../protocol/kernel"
import type {
  SliceWalletAccountTarget,
  SliceWalletAccountTargetCall,
  SliceWalletAccountTargetRow
} from "../protocol/types/accountTarget"
import { buildRecoveryRotationCalls } from "../recovery"
import { getSliceWalletRotationNonceKey } from "../rotation/operation"
import type {
  SliceWalletRelayChainRefusal,
  SliceWalletRelayCreation,
  SliceWalletRelayOperationCandidate,
  SliceWalletRelayOperationRequest,
  SliceWalletRelayPasskey,
  SliceWalletRelayPlan,
  SliceWalletRelayStep
} from "../types/relay"
import { parseSliceWalletRelayOperation } from "./operation"
import {
  getSliceWalletRelayCreation,
  getSliceWalletRelayOperationFor,
  getSliceWalletRelayScope,
  listSliceWalletRelaySteps,
  planSliceWalletRelay
} from "./plan"
import {
  account,
  approve,
  chainId,
  chainWith,
  creation,
  creationCredential,
  credentialOf,
  deviceKeyOf,
  idOrigin,
  laterMain,
  main,
  markersOf,
  type Passkey,
  phone,
  readState,
  recovery,
  rowOf,
  spare,
  storedRow,
  tablet,
  targetOf,
  targetOperation
} from "./test/relayFixtures"

type Chain = ReturnType<typeof chainWith>

const phoneByMain = await approve(main, phone)
const phoneByLater = await approve(laterMain, phone)
const laterByMain = await approve(main, laterMain)

const uninstallOf = (device: Passkey): SliceWalletAccountTargetCall[] =>
  encodeKernelPermissionUninstallCalls(
    account,
    getSliceWalletDevicePermissionData(credentialOf(device))
  ).map((call) => ({ ...call, value: 0n }))
const burnOf = (device: Passkey) =>
  Array.from({ length: sliceWalletDeviceApprovalLimit }, (_, approvalIndex) =>
    encodeSliceWalletDeviceApprovalBurnCall({
      account,
      approvalIndex,
      permissionId: getSliceWalletDevicePermissionId(device.credentialIdHash)
    })
  )

/** The relayer's plan for a chain, from the one read it makes of it. */
const planOn = async (
  chain: Chain,
  {
    creation: created = creation,
    install,
    operation,
    passkeys = [rowOf(main)],
    row = null
  }: {
    creation?: SliceWalletRelayCreation | null
    install?: readonly Hex[]
    operation?: SliceWalletRelayOperationCandidate
    passkeys?: readonly SliceWalletRelayPasskey[]
    row?: SliceWalletAccountTargetRow | null
  } = {}
) =>
  planSliceWalletRelay({
    account,
    chainId,
    creation: created,
    idOrigin,
    ...(install === undefined ? {} : { install }),
    ...(operation === undefined ? {} : { operation }),
    passkeys,
    row,
    state: await readState(
      chain,
      getSliceWalletRelayScope({ creation: created, passkeys, row })
    )
  })

/** An operation admitted for the account, as one of a request's or stored. */
const candidate = (
  operation: SliceWalletRelayOperationRequest,
  row: SliceWalletAccountTargetRow,
  passkeys: readonly SliceWalletRelayPasskey[],
  source: number | "stored" = 0
): SliceWalletRelayOperationCandidate => {
  const parsed = parseSliceWalletRelayOperation({
    account,
    idOrigin,
    operation,
    passkeys,
    row
  })
  if (!("operation" in parsed))
    throw new Error(`The operation is refused: ${parsed.refused}.`)
  return { operation: parsed.operation, source }
}
const kinds = (plan: ReturnType<typeof planSliceWalletRelay>) =>
  plan.status === "planned" ? plan.steps.map(({ kind }) => kind) : plan
const refusedWith = (
  reason: SliceWalletRelayChainRefusal
): SliceWalletRelayPlan => ({ reason, status: "refused" })

/**
 * The account's first target: the spare passkey removed. Signed by the
 * main passkey, once for every chain: its approval's burn and the markers.
 */
const removal = targetOf({
  removed: [{ credentialIdHash: spare.credentialIdHash, version: 1 }]
})
const removalByMain = await targetOperation({
  by: main,
  calls: burnOf(spare),
  target: removal
})
const removalRow = storedRow(removal, removalByMain)
const removalPasskeys = [
  rowOf(main),
  rowOf(phone, { approvals: [phoneByMain] }),
  rowOf(spare, { approvals: [await approve(main, spare)], removed: true })
]
/** A chain brought to a target by an operation of `by` at sequence 0. */
const bring = (
  chain: Chain,
  target: SliceWalletAccountTarget,
  calls: readonly SliceWalletAccountTargetCall[],
  key = getKernelReplayableRootNonceKey()
) => {
  if (!chain.execute([...calls, ...markersOf(target)]))
    throw new Error("The change reverted.")
  chain.model.mutate(({ nonces }) => nonces.set(key, 1n))
}

describe("the account's creation, from the registry's rows", () => {
  test("is the row that derives the account, with its root and recovery", async () => {
    expect(
      await getSliceWalletRelayCreation({
        account,
        chainId,
        credentials: [
          // A device's row derives nothing.
          { ...creationCredential, ...credentialOf(phone) },
          creationCredential
        ]
      })
    ).toEqual(creation)
    expect(
      await getSliceWalletRelayCreation({
        account,
        chainId,
        credentials: [{ ...creationCredential, ...credentialOf(phone) }]
      })
    ).toBeNull()
    // Created without recovery, it is another account.
    expect(
      await getSliceWalletRelayCreation({
        account,
        chainId,
        credentials: [{ ...creationCredential, recoveryGuardians: null }]
      })
    ).toBeNull()
  })
})

describe("a chain where the account was never deployed", () => {
  test("is deployed from the creation alone", async () => {
    const chain = chainWith([], false)
    expect(await planOn(chain)).toEqual({
      status: "planned",
      steps: [{ kind: "deploy" }]
    })
    // One read of the chain, and nothing else.
    expect(chain.methods()).toEqual(["eth_call"])
  })

  test("is refused when no row derives the account", async () => {
    expect(await planOn(chainWith([], false), { creation: null })).toEqual(
      refusedWith("no_creation")
    )
    // A chain that has the account needs no creation.
    expect(await planOn(chainWith(), { creation: null })).toEqual({
      status: "current"
    })
  })

  test("gets the passkeys the creation's root approved, after the deployment", async () => {
    const passkeys = [
      rowOf(main),
      rowOf(phone, { approvals: [phoneByLater, phoneByMain] })
    ]
    expect(
      await planOn(chainWith([], false), {
        install: [phone.credentialIdHash, main.credentialIdHash],
        passkeys
      })
    ).toEqual({
      status: "planned",
      steps: [
        { kind: "deploy" },
        // The approval the creation's root signed, of the two it holds.
        {
          approval: phoneByMain,
          credential: credentialOf(phone),
          kind: "install"
        }
      ]
    })
    // An approval of a later main passkey installs nothing there.
    expect(
      await planOn(chainWith([], false), {
        install: [phone.credentialIdHash],
        passkeys: [rowOf(main), rowOf(phone, { approvals: [phoneByLater] })]
      })
    ).toEqual(refusedWith("approval_not_valid_here"))
  })

  test("takes the stored proof when its signer is the creation's root and its calls are this chain's", async () => {
    const plan = await planOn(chainWith([], false), {
      operation: candidate(
        removalByMain,
        removalRow,
        removalPasskeys,
        "stored"
      ),
      passkeys: removalPasskeys,
      row: removalRow
    })
    expect(kinds(plan)).toEqual(["deploy", "operation"])
    expect(plan.status === "planned" && plan.steps[1]).toMatchObject({
      source: "stored"
    })
  })

  test("takes an operation of a device the creation's root approved, installed first", async () => {
    const byPhone = await targetOperation({
      by: phone,
      calls: burnOf(spare),
      kind: "device",
      target: removal
    })
    const plan = await planOn(chainWith([], false), {
      operation: candidate(byPhone, removalRow, removalPasskeys),
      passkeys: removalPasskeys,
      row: removalRow
    })
    expect(plan).toMatchObject({
      status: "planned",
      steps: [
        { kind: "deploy" },
        { approval: phoneByMain, kind: "install" },
        { kind: "operation", source: 0 }
      ]
    })
  })

  test("is still deployed where the stored proof cannot run, and refused for an operation the request named", async () => {
    // Signed at the root's second change: no chain without code is there.
    const later = await targetOperation({
      by: main,
      calls: burnOf(spare),
      sequence: 1n,
      target: removal
    })
    const row = storedRow(removal, later)
    expect(
      kinds(
        await planOn(chainWith([], false), {
          operation: candidate(later, row, removalPasskeys, "stored"),
          passkeys: removalPasskeys,
          row
        })
      )
    ).toEqual(["deploy"])
    expect(
      await planOn(chainWith([], false), {
        operation: candidate(later, row, removalPasskeys),
        passkeys: removalPasskeys,
        row
      })
    ).toEqual(refusedWith("nonce_mismatch"))
  })
})

describe("a chain that has the account, behind the target", () => {
  test("takes the stored proof alone, with no signature from anyone", async () => {
    expect(
      await planOn(chainWith([phone]), {
        operation: candidate(
          removalByMain,
          removalRow,
          removalPasskeys,
          "stored"
        ),
        passkeys: removalPasskeys,
        row: removalRow
      })
    ).toMatchObject({
      status: "planned",
      steps: [{ kind: "operation", source: "stored" }]
    })
  })

  test("is current once it holds exactly the target, whatever the signer's nonce", async () => {
    const chain = chainWith([phone])
    bring(chain, removal, burnOf(spare))
    for (const source of [0, "stored"] as const)
      expect(
        await planOn(chain, {
          operation: candidate(
            removalByMain,
            removalRow,
            removalPasskeys,
            source
          ),
          passkeys: removalPasskeys,
          row: removalRow
        })
      ).toEqual({ status: "current" })
    // With no operation at all, too.
    expect(
      await planOn(chain, { passkeys: removalPasskeys, row: removalRow })
    ).toEqual({ status: "current" })
  })

  test("is not current for carrying the target's markers: its state says where it stands", async () => {
    // Anyone can send a chain another chain's batch. Here the markers
    // alone, signed for a chain whose spare approval was already burned,
    // land where that approval is still unused.
    const chain = chainWith([phone])
    bring(chain, removal, [])
    const given = { passkeys: removalPasskeys, row: removalRow }
    // With no operation the chain is behind, whatever it is marked with.
    expect(await planOn(chain, given)).toEqual(
      refusedWith("stored_proof_not_relayable")
    )
    // The stored proof's nonce went with that batch.
    expect(
      await planOn(chain, {
        ...given,
        operation: candidate(
          removalByMain,
          removalRow,
          removalPasskeys,
          "stored"
        )
      })
    ).toEqual(refusedWith("nonce_mismatch"))
    // An operation at the chain's nonce ends with the markers the chain
    // already carries, and would revert: the missing burn goes with no
    // markers, in a passkey's own operation there.
    const second = await targetOperation({
      by: main,
      calls: burnOf(spare),
      sequence: 1n,
      target: removal
    })
    const again = {
      ...given,
      operation: candidate(second, removalRow, removalPasskeys)
    }
    expect(await planOn(chain, again)).toEqual(
      refusedWith("not_this_chains_change")
    )
    // Once that burn ran, the state is in line and the chain is current.
    if (!chain.execute(burnOf(spare))) throw new Error("The burn reverted.")
    expect(await planOn(chain, again)).toEqual({ status: "current" })
    expect(await planOn(chain, given)).toEqual({ status: "current" })
  })

  test("is current with no operation where its state is in line and nothing marked it", async () => {
    // The spare's approval was burned by a plain change: nothing is left
    // to do there that the relayer could do without an operation.
    const burned = chainWith()
    burned.model.mutate(({ installNonces }) => {
      for (let index = 0; index < sliceWalletDeviceApprovalLimit; index++)
        installNonces.set(deviceKeyOf(spare, index), 1n)
    })
    expect(
      await planOn(burned, { passkeys: removalPasskeys, row: removalRow })
    ).toEqual({ status: "current" })
  })

  test("refuses an operation one nonce above and one below the chain's", async () => {
    const given = {
      operation: candidate(removalByMain, removalRow, removalPasskeys),
      passkeys: removalPasskeys,
      row: removalRow
    }
    const ahead = chainWith()
    ahead.model.mutate(({ nonces }) =>
      nonces.set(getKernelReplayableRootNonceKey(), 1n)
    )
    expect(await planOn(ahead, given)).toEqual(refusedWith("nonce_mismatch"))
    const second = await targetOperation({
      by: main,
      calls: burnOf(spare),
      sequence: 1n,
      target: removal
    })
    const behind = {
      ...given,
      operation: candidate(second, removalRow, removalPasskeys)
    }
    expect(await planOn(chainWith(), behind)).toEqual(
      refusedWith("nonce_mismatch")
    )
    expect(kinds(await planOn(ahead, behind))).toEqual(["operation"])
  })

  test("refuses a chain whose floor was raised", async () => {
    const chain = chainWith()
    chain.model.mutate(({ setInstallFloor }) => setInstallFloor(9n))
    expect(
      await planOn(chain, {
        operation: candidate(removalByMain, removalRow, removalPasskeys),
        passkeys: removalPasskeys,
        row: removalRow
      })
    ).toEqual(refusedWith("floor_raised"))
  })

  test("refuses a chain at or above the target's version that holds another target", async () => {
    const given = {
      operation: candidate(removalByMain, removalRow, removalPasskeys),
      passkeys: removalPasskeys,
      row: removalRow
    }
    // Another target under the same version.
    const same = chainWith()
    bring(same, targetOf(), [])
    expect(await planOn(same, given)).toEqual(refusedWith("not_above_version"))
    const above = chainWith()
    bring(above, { ...removal, version: 2 }, burnOf(spare))
    expect(await planOn(above, given)).toEqual(refusedWith("not_above_version"))
    // The stored proof's refusal is the chain's when nothing else is to do.
    expect(
      await planOn(above, {
        ...given,
        operation: { ...given.operation, source: "stored" }
      })
    ).toEqual(refusedWith("not_above_version"))
  })

  test("refuses an operation lacking a call the chain needs", async () => {
    // The spare is installed here: its removal uninstalls it too.
    const chain = chainWith([spare])
    const given = { passkeys: removalPasskeys, row: removalRow }
    expect(
      await planOn(chain, {
        ...given,
        operation: candidate(removalByMain, removalRow, removalPasskeys)
      })
    ).toEqual(refusedWith("not_this_chains_change"))
    const whole = await targetOperation({
      by: main,
      calls: [...uninstallOf(spare), ...burnOf(spare)],
      target: removal
    })
    expect(
      kinds(
        await planOn(chain, {
          ...given,
          operation: candidate(whole, removalRow, removalPasskeys)
        })
      )
    ).toEqual(["operation"])
    // The markers alone, on a chain where the approval is still unused.
    const bare = await targetOperation({ by: main, target: removal })
    expect(
      await planOn(chainWith(), {
        ...given,
        operation: candidate(bare, removalRow, removalPasskeys)
      })
    ).toEqual(refusedWith("not_this_chains_change"))
    // And taken where the approval was already burned: nothing is missing.
    const burned = chainWith()
    burned.model.mutate(({ installNonces }) => {
      for (let index = 0; index < sliceWalletDeviceApprovalLimit; index++)
        installNonces.set(deviceKeyOf(spare, index), 1n)
    })
    expect(
      kinds(
        await planOn(burned, {
          ...given,
          operation: candidate(bare, removalRow, removalPasskeys)
        })
      )
    ).toEqual(["operation"])
  })

  test("refuses a change the chain needs more than one operation for", async () => {
    // Three uninstalls and twelve approval burns are eighteen calls,
    // and the markers make twenty: past one batch, the chain takes
    // plain changes first and the markers only from a later read.
    const devices = [phone, tablet, spare]
    const clearing = targetOf({
      removed: devices.map(({ credentialIdHash }) => ({
        credentialIdHash,
        version: 1
      }))
    })
    const operation = await targetOperation({
      by: main,
      calls: [...devices.flatMap(uninstallOf), ...devices.flatMap(burnOf)],
      target: clearing
    })
    const row = storedRow(clearing, operation)
    const passkeys = [
      rowOf(main),
      ...devices.map((device) => rowOf(device, { removed: true }))
    ]
    // No relay admits twenty calls, so the plan is asked directly: it
    // holds on its own, whatever the admission's cap.
    expect(
      parseSliceWalletRelayOperation({
        account,
        idOrigin,
        operation,
        passkeys,
        row
      })
    ).toEqual({ refused: "not_admitted" })
    expect(
      await planOn(chainWith(devices), {
        operation: { operation: { ...operation, kind: "target" }, source: 0 },
        passkeys,
        row
      })
    ).toEqual(refusedWith("not_this_chains_change"))
    // One of them fits one batch with the markers, and are sent.
    const two = targetOf({ removed: clearing.removed.slice(0, 1) })
    const fitting = await targetOperation({
      by: main,
      calls: [
        ...devices.slice(0, 1).flatMap(uninstallOf),
        ...devices.slice(0, 1).flatMap(burnOf)
      ],
      target: two
    })
    const fittingRow = storedRow(two, fitting)
    expect(
      kinds(
        await planOn(chainWith(devices), {
          operation: candidate(fitting, fittingRow, passkeys),
          passkeys,
          row: fittingRow
        })
      )
    ).toEqual(["operation"])
  })

  test("refuses a signer with no say there, and a signature made as another validation", async () => {
    const byPhone = await targetOperation({
      by: phone,
      calls: burnOf(spare),
      kind: "device",
      target: removal
    })
    // The phone holds only a later main passkey's approval.
    const passkeys = [
      rowOf(main),
      rowOf(phone, { approvals: [phoneByLater] }),
      rowOf(spare, { removed: true })
    ]
    expect(
      await planOn(chainWith(), {
        operation: candidate(byPhone, removalRow, passkeys),
        passkeys,
        row: removalRow
      })
    ).toEqual(refusedWith("signer_without_authority"))
    // The phone signs as the root: the chain's root is the main passkey.
    const asRoot = await targetOperation({
      by: phone,
      calls: burnOf(spare),
      target: removal
    })
    expect(
      await planOn(chainWith([phone]), {
        operation: candidate(asRoot, removalRow, removalPasskeys),
        passkeys: removalPasskeys,
        row: removalRow
      })
    ).toEqual(refusedWith("signer_without_authority"))
    // The root signs as a device it is not installed as.
    const asDevice = await targetOperation({
      by: main,
      calls: burnOf(spare),
      kind: "device",
      target: removal
    })
    expect(
      await planOn(chainWith(), {
        operation: candidate(asDevice, removalRow, removalPasskeys),
        passkeys: removalPasskeys,
        row: removalRow
      })
    ).toEqual(refusedWith("signer_without_authority"))
  })

  test("installs a signer that is only approved first, once", async () => {
    const byPhone = await targetOperation({
      by: phone,
      calls: burnOf(spare),
      kind: "device",
      target: removal
    })
    const given = {
      operation: candidate(byPhone, removalRow, removalPasskeys),
      passkeys: removalPasskeys,
      row: removalRow
    }
    const expected = {
      status: "planned",
      steps: [{ approval: phoneByMain, kind: "install" }, { kind: "operation" }]
    }
    expect(await planOn(chainWith(), given)).toMatchObject(expected)
    // Named by the request as well, it is still installed once.
    const named = await planOn(chainWith(), {
      ...given,
      install: [phone.credentialIdHash]
    })
    expect(named).toMatchObject(expected)
    expect(kinds(named)).toEqual(["install", "operation"])
    // Where the chain holds it already, the operation goes alone.
    expect(kinds(await planOn(chainWith([phone]), given))).toEqual([
      "operation"
    ])
  })

  test("says the stored proof is not relayable when the account has one and none is tried", async () => {
    expect(
      await planOn(chainWith(), { passkeys: removalPasskeys, row: removalRow })
    ).toEqual(refusedWith("stored_proof_not_relayable"))
    // Only when nothing else is to be done there.
    expect(
      kinds(
        await planOn(chainWith(), {
          install: [phone.credentialIdHash],
          passkeys: removalPasskeys,
          row: removalRow
        })
      )
    ).toEqual(["install"])
  })
})

describe("an approved passkey", () => {
  const passkeys = [
    rowOf(main),
    rowOf(phone, { approvals: [phoneByLater, phoneByMain] })
  ]
  const install = [phone.credentialIdHash]

  test("is installed from the approval the chain's root signed", async () => {
    expect(await planOn(chainWith(), { install, passkeys })).toEqual({
      status: "planned",
      steps: [
        {
          approval: phoneByMain,
          credential: credentialOf(phone),
          kind: "install"
        }
      ]
    })
    // Named twice, it is installed once.
    expect(
      kinds(
        await planOn(chainWith(), {
          install: [...install, ...install],
          passkeys
        })
      )
    ).toEqual(["install"])
    // After the main passkey changed there, the later one's approval counts.
    const rotated = chainWith()
    if (!rotated.execute(buildRecoveryRotationCalls(credentialOf(laterMain))))
      throw new Error("The root was not replaced.")
    expect(await planOn(rotated, { install, passkeys })).toMatchObject({
      steps: [{ approval: phoneByLater }]
    })
  })

  test("needs nothing where the chain holds it, as a device or as its root", async () => {
    expect(await planOn(chainWith([phone]), { install, passkeys })).toEqual({
      status: "current"
    })
    expect(
      await planOn(chainWith(), { install: [main.credentialIdHash], passkeys })
    ).toEqual({ status: "current" })
  })

  test("is refused with an approval of another root, a spent one, or under a raised floor", async () => {
    expect(
      await planOn(chainWith(), {
        install,
        passkeys: [rowOf(main), rowOf(phone, { approvals: [phoneByLater] })]
      })
    ).toEqual(refusedWith("approval_not_valid_here"))
    const spent = chainWith()
    spent.model.mutate(({ installNonces }) =>
      installNonces.set(deviceKeyOf(phone), 1n)
    )
    expect(await planOn(spent, { install, passkeys })).toEqual(
      refusedWith("approval_not_valid_here")
    )
    const raised = chainWith()
    raised.model.mutate(({ setInstallFloor }) => setInstallFloor(3n))
    expect(await planOn(raised, { install, passkeys })).toEqual(
      refusedWith("approval_not_valid_here")
    )
    // An approval of this passkey for another account's address.
    const forged = { ...phoneByMain, signature: phoneByLater.signature }
    expect(
      await planOn(chainWith(), {
        install,
        passkeys: [rowOf(main), rowOf(phone, { approvals: [forged] })]
      })
    ).toEqual(refusedWith("approval_not_valid_here"))
  })
})

describe("a chain after the main passkey changed", () => {
  /** The later main passkey, once a device the creation's root approved. */
  const promotion = targetOf({ root: credentialOf(laterMain) })
  const passkeys = [rowOf(main), rowOf(laterMain, { approvals: [laterByMain] })]
  const promote = (calls: readonly SliceWalletAccountTargetCall[]) =>
    targetOperation({
      by: laterMain,
      calls,
      kind: "device",
      target: promotion
    })
  const whole = [
    ...buildRecoveryRotationCalls(credentialOf(laterMain)).map((call) => ({
      ...call,
      value: 0n
    })),
    ...uninstallOf(laterMain)
  ]

  test("is deployed, given its signer and brought to the target in one plan", async () => {
    const operation = await promote(whole)
    const row = storedRow(promotion, operation)
    expect(
      await planOn(chainWith([], false), {
        operation: candidate(operation, row, passkeys),
        passkeys,
        row
      })
    ).toMatchObject({
      status: "planned",
      steps: [
        { kind: "deploy" },
        { approval: laterByMain, kind: "install" },
        { kind: "operation" }
      ]
    })
    // The same on a chain that has the account: no deployment.
    expect(
      kinds(
        await planOn(chainWith(), {
          operation: candidate(operation, row, passkeys),
          passkeys,
          row
        })
      )
    ).toEqual(["install", "operation"])
    expect(
      kinds(
        await planOn(chainWith([laterMain]), {
          operation: candidate(operation, row, passkeys),
          passkeys,
          row
        })
      )
    ).toEqual(["operation"])
  })

  test("is never deployed alone: nothing is sent under the replaced root", async () => {
    const operation = await promote(whole)
    const row = storedRow(promotion, operation)
    // No operation at all.
    expect(await planOn(chainWith([], false), { passkeys, row })).toEqual(
      refusedWith("creation_root_replaced")
    )
    // A passkey the creation's root never approved: it has no say there.
    const unapproved = [rowOf(main), rowOf(laterMain)]
    for (const source of [0, "stored"] as const)
      expect(
        await planOn(chainWith([], false), {
          install: [main.credentialIdHash],
          operation: candidate(operation, row, unapproved, source),
          passkeys: unapproved,
          row
        })
      ).toEqual(refusedWith("creation_root_replaced"))
    // On a chain that has the account it is only a signer with no say.
    expect(
      await planOn(chainWith(), {
        operation: candidate(operation, row, unapproved),
        passkeys: unapproved,
        row
      })
    ).toEqual(refusedWith("signer_without_authority"))
  })

  test("refuses a promotion that leaves its newly installed signer a device beside the root", async () => {
    const partial = await promote(whole.slice(0, 2))
    const row = storedRow(promotion, partial)
    for (const chain of [
      chainWith(),
      chainWith([], false),
      chainWith([laterMain])
    ])
      expect(
        await planOn(chain, {
          operation: candidate(partial, row, passkeys),
          passkeys,
          row
        })
      ).toEqual(
        refusedWith(
          chain.model.deployed
            ? "not_this_chains_change"
            : "creation_root_replaced"
        )
      )
  })

  test("leaves the root to the target's main passkey: no other passkey's operation is sent where the root differs", async () => {
    // The phone signs the promotion's target as a device. It builds every
    // step but the root's: only the target's main passkey sets the root.
    const promoting = await promote(whole)
    const row = storedRow(promotion, promoting)
    const withPhone = [...passkeys, rowOf(phone, { approvals: [phoneByMain] })]
    const byPhone = await targetOperation({
      by: phone,
      kind: "device",
      target: promotion
    })
    const given = {
      operation: candidate(byPhone, row, withPhone),
      passkeys: withPhone,
      row
    }
    // The chain's root is still the creation's: the phone's operation
    // would mark a chain it leaves behind on the main passkey.
    expect(await planOn(chainWith([phone]), given)).toEqual(
      refusedWith("not_this_chains_change")
    )
    // A root that is neither the target's nor the creation's (guardians
    // recovered the account there): nobody but the target's main passkey
    // applies anything.
    const recovered = chainWith([phone])
    if (!recovered.execute(buildRecoveryRotationCalls(credentialOf(tablet))))
      throw new Error("The root was not replaced.")
    expect(await planOn(recovered, given)).toEqual(
      refusedWith("not_this_chains_change")
    )
    // Where the chain's root is the target's already, the phone's
    // operation is all the chain needs.
    const rotated = chainWith([phone])
    if (!rotated.execute(buildRecoveryRotationCalls(credentialOf(laterMain))))
      throw new Error("The root was not replaced.")
    expect(kinds(await planOn(rotated, given))).toEqual(["operation"])
    // And the target's main passkey itself sets the root on a recovered
    // chain that holds it as a device.
    const held = chainWith([laterMain])
    if (!held.execute(buildRecoveryRotationCalls(credentialOf(tablet))))
      throw new Error("The root was not replaced.")
    expect(
      kinds(
        await planOn(held, {
          operation: candidate(promoting, row, passkeys),
          passkeys,
          row
        })
      )
    ).toEqual(["operation"])
  })
})

describe("the read a relay makes of a chain", () => {
  test("covers the passkeys and no target when the account has none", () => {
    const scope = getSliceWalletRelayScope({
      creation,
      passkeys: [rowOf(phone, { approvals: [phoneByMain, phoneByLater] })],
      row: null
    })
    const permissionId = getSliceWalletDevicePermissionId(
      phone.credentialIdHash
    ).toLowerCase() as Hex
    expect(scope).toEqual({
      devicePermissionIds: [permissionId],
      guardians: [],
      // Both approvals are at the passkey's one index.
      installNonceKeys: [deviceKeyOf(phone)],
      keys: [
        getKernelReplayableRootNonceKey(),
        getSliceWalletRotationNonceKey({ kind: "permission", permissionId })
      ].sort((left, right) => (left < right ? -1 : 1)),
      permissionIds: [permissionId],
      proposals: [],
      recoveryPermissionIds: []
    })
  })

  test("covers the target and the creation's recovery method when it has one", () => {
    const scope = getSliceWalletRelayScope({
      creation,
      passkeys: removalPasskeys,
      row: { ...removalRow, target: { ...removal, recovery: null } }
    })
    expect(scope.recoveryPermissionIds).toEqual([
      recovery.permissionId.toLowerCase() as Hex
    ])
    expect(scope.installNonceKeys).toContain(deviceKeyOf(spare))
  })
})

describe("the steps a request could come to on a chain", () => {
  test("are its deployment, each approval of each passkey it names and its operation", async () => {
    const byPhone = await targetOperation({
      by: phone,
      calls: burnOf(spare),
      kind: "device",
      target: removal
    })
    const passkeys = [
      rowOf(main),
      rowOf(phone, { approvals: [phoneByMain, phoneByLater] }),
      rowOf(tablet, { approvals: [await approve(main, tablet)] })
    ]
    const operation = candidate(byPhone, removalRow, removalPasskeys)
    const steps = listSliceWalletRelaySteps({
      account,
      chainId,
      creation,
      install: [tablet.credentialIdHash],
      operation,
      passkeys
    })
    expect(steps.map(({ kind }) => kind)).toEqual([
      "deploy",
      "install",
      "install",
      "install",
      "operation"
    ])
    expect(
      steps.flatMap((step: SliceWalletRelayStep) =>
        step.kind === "install" ? [step.approval] : []
      )
    ).toEqual([phoneByMain, phoneByLater, passkeys[2]?.approvals[0]] as never)
    // A root's operation installs nobody, and no creation deploys nothing.
    expect(
      listSliceWalletRelaySteps({
        account,
        chainId,
        creation: null,
        operation: candidate(removalByMain, removalRow, removalPasskeys),
        passkeys
      }).map(({ kind }) => kind)
    ).toEqual(["operation"])
    expect(
      listSliceWalletRelaySteps({ account, chainId, creation: null, passkeys })
    ).toEqual([])
  })

  test("take the request's operation that names the chain", async () => {
    const operation = candidate(removalByMain, removalRow, removalPasskeys)
    const operations = [
      { ...operation.operation, chainIds: [1, 10] },
      { ...operation.operation, chainIds: [8453] }
    ]
    expect(
      getSliceWalletRelayOperationFor({ chainId: 8453, operations })
    ).toEqual({ operation: operations[1] as never, source: 1 })
    expect(
      getSliceWalletRelayOperationFor({ chainId: 42161, operations })
    ).toBeNull()
  })
})
