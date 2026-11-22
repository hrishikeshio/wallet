import { describe, expect, test } from "bun:test"
import { type Address, getAddress, type Hex } from "viem"
import { holdsSliceWalletAccountTarget } from "./accountTarget"
import {
  applySliceWalletAccountTargetChange,
  buildSliceWalletAccountChangeCopyCalls,
  buildSliceWalletAccountTargetCalls,
  getSliceWalletAccountTargetChangeCalls
} from "./accountTargetCalls"
import { hashSliceWalletAccountTarget } from "./protocol/accountTarget"
import { buildSliceWalletAccountTargetMarkerCalls } from "./protocol/accountTargetMarkers"
import {
  encodeKernelInstallPackagesCall,
  encodeKernelPermissionUninstallCalls,
  getKernelPermissionInstalls
} from "./protocol/kernel"
import { getSliceWalletP256SignerId } from "./protocol/p256Server"
import { createRecoveryPermission } from "./protocol/recovery"
import type { SliceWalletAccountTarget } from "./protocol/types/accountTarget"
import { encodeSliceWalletRootInstallData } from "./protocol/weightedRoot"
import {
  buildRecoveryCancelCall,
  buildRecoveryRequestBurnCalls,
  getSliceWalletRecoveryNonceKey
} from "./recovery"
import {
  addOwnerCall,
  removeOwnerCall
} from "./rotation/test/accountChangeFixtures"
import {
  account,
  type Chain,
  chainId,
  chainWith,
  creation,
  credentialOf,
  first,
  firstRecovery,
  markerNames,
  nameOf,
  nextRecovery,
  type Passkey,
  phone,
  recoveryUninstall,
  stateFor,
  tablet,
  target,
  watch
} from "./rotation/test/accountTargetWorld"

const idOf = ({ publicKey }: { publicKey: Hex }) =>
  getSliceWalletP256SignerId(publicKey).toLowerCase() as Address
const added = (passkey: Passkey) => `addOwner:${idOf(passkey)}`
const removed = (passkey: Passkey) => `removeOwner:${idOf(passkey)}`
const installOf = (method: typeof firstRecovery) => ({
  data: encodeKernelInstallPackagesCall(
    getKernelPermissionInstalls(
      createRecoveryPermission({
        chainId,
        recoveryGuardians: method.recoveryGuardians
      })
    )
  ),
  to: account,
  value: 0n
})
const uninstallOf = (method: typeof firstRecovery) =>
  encodeKernelPermissionUninstallCalls(
    account,
    createRecoveryPermission({
      chainId,
      recoveryGuardians: method.recoveryGuardians
    })
  )

/** The calls that bring `chain` to `of`, built from its own state. */
const build = async (
  chain: Chain,
  of: SliceWalletAccountTarget,
  given: Parameters<typeof stateFor>[2] = {},
  options: Partial<
    Parameters<typeof buildSliceWalletAccountTargetCalls>[0]
  > = {}
) =>
  buildSliceWalletAccountTargetCalls({
    chainId,
    creation,
    recoveryMethods: [firstRecovery, nextRecovery],
    state: (await stateFor(chain, of, given)).state,
    target: of,
    ...options
  })

const everyone = [first, phone, tablet, watch].map(credentialOf)
const inLine = async (chain: Chain, of: SliceWalletAccountTarget) =>
  holdsSliceWalletAccountTarget({
    creation,
    recoveryMethods: [firstRecovery, nextRecovery],
    state: (await stateFor(chain, of, { passkeys: everyone })).state,
    target: of
  })

describe("bringing a chain to the target", () => {
  test("adds the owners it lacks before it removes those it holds, then sets the recovery method and the markers", async () => {
    const chain = chainWith([tablet])
    const of = target({
      owners: [credentialOf(phone), credentialOf(watch)],
      recovery: nextRecovery,
      removed: [
        { ...credentialOf(first), version: 2 },
        { ...credentialOf(tablet), version: 2 }
      ],
      version: 2
    })
    const built = await build(chain, of)
    expect(built.final).toBe(true)
    expect(built.marked).toBe(false)
    const [operation = []] = built.operations
    // Adds first, in the target's order, so the root never runs out of
    // owners; removes by the chain's list.
    const adds = [phone, watch]
      .map((passkey) => ({ name: added(passkey), id: idOf(passkey) }))
      .sort((left, right) => (left.id < right.id ? -1 : 1))
      .map(({ name }) => name)
    const removes = [first, tablet]
      .map((passkey) => ({ name: removed(passkey), id: idOf(passkey) }))
      .sort((left, right) => (left.id < right.id ? -1 : 1))
      .map(({ name }) => name)
    expect(operation.map(nameOf)).toEqual([
      ...adds,
      ...removes,
      ...recoveryUninstall,
      "installModule",
      ...markerNames
    ])
    expect(operation.slice(-2)).toEqual([...built.markers])
    expect(built.calls).toEqual(operation.slice(0, -2))
    expect(chain.execute(operation)).toBe(true)
    expect(await inLine(chain, of)).toBe(true)
    // Read again, the chain needs nothing.
    expect((await build(chain, of)).operations).toEqual([])
  })

  test("is the markers alone where the chain already stands in the target's settings", async () => {
    const chain = chainWith([phone])
    const of = target({ owners: [credentialOf(first), credentialOf(phone)] })
    const built = await build(chain, of, {
      passkeys: [credentialOf(first), credentialOf(phone)]
    })
    expect(built.calls).toEqual([])
    expect(built.operations).toEqual([[...built.markers]])
    expect(built.markers).toEqual(
      buildSliceWalletAccountTargetMarkerCalls({
        account,
        targetHash: hashSliceWalletAccountTarget(of),
        version: 1
      })
    )
  })

  test("ends a stopped request: its proposal's cancel where one is pending, and its key's two burns", async () => {
    const chain = chainWith()
    const request = {
      permissionId: firstRecovery.permissionId,
      requestKey: 0x51c3n
    }
    const proposal = {
      callData: "0x1234" as Hex,
      nonce: (getSliceWalletRecoveryNonceKey(request) << 64n) | 1n,
      permissionId: firstRecovery.permissionId
    }
    chain.model.mutate(({ setProposal }) =>
      setProposal(proposal, { epoch: 1n, status: 1 })
    )
    const of = target({ owners: [credentialOf(first), credentialOf(phone)] })
    const built = await build(
      chain,
      of,
      { proposals: [proposal], stops: [request] },
      { stops: [request] }
    )
    const [operation = []] = built.operations
    expect(operation.slice(0, 3)).toEqual([
      buildRecoveryCancelCall({ account, ...proposal }),
      ...buildRecoveryRequestBurnCalls(request)
    ])
    expect(operation.slice(3).map(nameOf)).toEqual([
      added(phone),
      ...markerNames
    ])
    // A request's key past 2 is ended: nothing to burn or cancel there.
    chain.model.mutate(({ nonces, setProposal }) => {
      nonces.set(getSliceWalletRecoveryNonceKey(request), 2n)
      setProposal(proposal, null)
    })
    const ended = await build(
      chain,
      of,
      { proposals: [proposal], stops: [request] },
      { stops: [request] }
    )
    expect(ended.operations[0]?.map(nameOf)).toEqual([
      added(phone),
      ...markerNames
    ])
  })

  test("gives a chain marked with the target by another chain's batch its missing steps, with no markers", async () => {
    const chain = chainWith()
    const of = target({ owners: [credentialOf(first), credentialOf(phone)] })
    const markers = buildSliceWalletAccountTargetMarkerCalls({
      account,
      targetHash: hashSliceWalletAccountTarget(of),
      version: 1
    })
    expect(chain.execute([...markers])).toBe(true)
    const built = await build(chain, of)
    expect(built.marked).toBe(true)
    expect(built.operations).toEqual([[addOwnerCall(phone)]])
    expect(chain.execute(built.operations[0] ?? [])).toBe(true)
    expect(await inLine(chain, of)).toBe(true)
  })

  test("builds from the account's creation where it has no code", async () => {
    const chain = chainWith([], false)
    const of = target({
      owners: [credentialOf(phone)],
      recovery: null,
      removed: [{ ...credentialOf(first), version: 1 }]
    })
    const [operation = []] = (await build(chain, of)).operations
    expect(operation.map(nameOf)).toEqual([
      added(phone),
      removed(first),
      ...recoveryUninstall,
      ...markerNames
    ])
    // Deployed, the creation's account takes exactly these calls.
    chain.deploy()
    expect(chain.execute(operation)).toBe(true)
    expect(await inLine(chain, of)).toBe(true)
    // Nothing tells how a chain without code stands without its creation.
    const empty = (await stateFor(chainWith([], false), of)).state
    expect(() =>
      buildSliceWalletAccountTargetCalls({ chainId, state: empty, target: of })
    ).toThrow("needs its creation")
  })

  test("sends what one batch can't hold as plain steps, and the markers only from a later read", async () => {
    const chain = chainWith()
    const of = target({
      owners: [credentialOf(phone), credentialOf(tablet), credentialOf(watch)],
      recovery: nextRecovery,
      removed: [{ ...credentialOf(first), version: 2 }],
      version: 2
    })
    const split = await build(chain, of, {}, { limit: 4 })
    expect(split.final).toBe(false)
    // Each step whole, the recovery's three uninstalls together, no markers.
    expect(split.operations.map((operation) => operation.map(nameOf))).toEqual([
      [
        ...[phone, tablet, watch]
          .map((passkey) => ({ id: idOf(passkey), name: added(passkey) }))
          .sort((left, right) => (left.id < right.id ? -1 : 1))
          .map(({ name }) => name),
        removed(first)
      ],
      [...recoveryUninstall, "installModule"]
    ])
    for (const operation of split.operations)
      expect(chain.execute(operation)).toBe(true)
    const next = await build(chain, of, { passkeys: everyone }, { limit: 4 })
    expect(next.final).toBe(true)
    expect(next.operations).toEqual([[...next.markers]])
    // Own calls that, with the markers, exceed a batch are refused.
    await expect(
      build(chain, of, {}, { limit: 1, own: [addOwnerCall(watch)] })
    ).rejects.toThrow("exceed a batch")
  })

  test("refuses a chain no owner change brings to the target", async () => {
    // An owner the read didn't name: only the total weight tells.
    const chain = chainWith([tablet])
    const of = target({ owners: [credentialOf(first), credentialOf(phone)] })
    await expect(build(chain, of)).rejects.toThrow("didn't name")
    // A target owner removed here for good.
    const removing = chainWith([phone])
    expect(removing.execute([removeOwnerCall(phone)])).toBe(true)
    await expect(build(removing, of)).rejects.toThrow("removed from this chain")
    // A root installed by a recovery: Kernel's root is still the validator,
    // but the owners are the recovery's.
    const recovered = chainWith()
    recovered.model.mutate(({ setRootData }) =>
      setRootData(
        encodeSliceWalletRootInstallData({
          owners: [watch],
          salt: `0x${"5a".repeat(32)}`
        })
      )
    )
    await expect(build(recovered, of)).rejects.toThrow("didn't name")
    // A stale row, or a raised floor.
    const ahead = chainWith()
    expect(
      ahead.execute([
        ...buildSliceWalletAccountTargetMarkerCalls({
          account,
          targetHash: `0x${"7e".repeat(32)}`,
          version: 3
        })
      ])
    ).toBe(true)
    await expect(build(ahead, of)).rejects.toThrow("not behind this target")
    const floored = chainWith()
    floored.model.mutate(({ setInstallFloor }) => setInstallFloor(1n))
    await expect(build(floored, of)).rejects.toThrow("not behind this target")
  })
})

describe("a change from one target's settings to the next", () => {
  test("is each added owner's addition, each removed owner's removal, and the recovery method swapped", () => {
    const calls = getSliceWalletAccountTargetChangeCalls({
      account,
      chainId,
      next: {
        owners: [credentialOf(phone), credentialOf(tablet)],
        recovery: nextRecovery
      },
      previous: { owners: creation.owners, recovery: firstRecovery }
    })
    expect(calls.map(nameOf)).toEqual([
      ...[phone, tablet]
        .map((passkey) => ({ id: idOf(passkey), name: added(passkey) }))
        .sort((left, right) => (left.id < right.id ? -1 : 1))
        .map(({ name }) => name),
      removed(first),
      ...recoveryUninstall,
      "installModule"
    ])
    expect(calls.slice(-1)).toEqual([installOf(nextRecovery)])
    expect(calls.slice(-4, -1)).toEqual(uninstallOf(firstRecovery))
    // The same settings are no change; turning recovery off only uninstalls.
    expect(
      getSliceWalletAccountTargetChangeCalls({
        account,
        chainId,
        next: { owners: creation.owners, recovery: firstRecovery },
        previous: { owners: creation.owners, recovery: firstRecovery }
      })
    ).toEqual([])
    expect(
      getSliceWalletAccountTargetChangeCalls({
        account,
        chainId,
        next: { owners: creation.owners, recovery: null },
        previous: { owners: creation.owners, recovery: firstRecovery }
      })
    ).toEqual(uninstallOf(firstRecovery))
  })

  test("is a copy's calls between moving the rotation key on and the markers, and runs on a chain at the previous settings", async () => {
    const of = target({
      owners: [credentialOf(first), credentialOf(phone)],
      version: 1
    })
    const calls = buildSliceWalletAccountChangeCopyCalls({
      chainId,
      next: of,
      previous: creation
    })
    expect(calls.map(nameOf)).toEqual([
      "incrementNonce:rotation",
      added(phone),
      ...markerNames
    ])
    expect(calls.slice(-2)).toEqual([
      ...buildSliceWalletAccountTargetMarkerCalls({
        account,
        targetHash: hashSliceWalletAccountTarget(of),
        version: 1
      })
    ])
    const chain = chainWith()
    expect(chain.execute(calls)).toBe(true)
    expect(await inLine(chain, of)).toBe(true)
    // On a chain that took the change already, the whole copy reverts.
    expect(chain.execute(calls)).toBe(false)
  })
})

describe("the target a change leads to", () => {
  test("adds a passkey as an owner, at the next version", () => {
    const next = applySliceWalletAccountTargetChange({
      account,
      change: { kind: "add", passkey: credentialOf(phone) },
      creation,
      current: null
    })
    expect(next).toEqual({
      account: getAddress(account),
      owners: [credentialOf(first), credentialOf(phone)].sort((left, right) =>
        idOf(left) < idOf(right) ? -1 : 1
      ),
      recovery: firstRecovery,
      removed: [],
      version: 1
    })
    expect(() =>
      applySliceWalletAccountTargetChange({
        account,
        change: { kind: "add", passkey: credentialOf(phone) },
        creation,
        current: next
      })
    ).toThrow("an owner already")
  })

  test("removes an owner for good, never the last one, and never adds it back", () => {
    const both = target({
      owners: [credentialOf(first), credentialOf(phone)],
      version: 3
    })
    const next = applySliceWalletAccountTargetChange({
      account,
      change: { kind: "remove", passkey: credentialOf(first) },
      creation,
      current: both
    })
    expect(next.owners).toEqual([credentialOf(phone)])
    expect(next.removed).toEqual([{ ...credentialOf(first), version: 4 }])
    expect(next.version).toBe(4)
    expect(() =>
      applySliceWalletAccountTargetChange({
        account,
        change: { kind: "remove", passkey: credentialOf(phone) },
        creation,
        current: next
      })
    ).toThrow("last passkey")
    expect(() =>
      applySliceWalletAccountTargetChange({
        account,
        change: { kind: "remove", passkey: credentialOf(tablet) },
        creation,
        current: next
      })
    ).toThrow("no owner")
    expect(() =>
      applySliceWalletAccountTargetChange({
        account,
        change: { kind: "add", passkey: credentialOf(first) },
        creation,
        current: next
      })
    ).toThrow("never added back")
    // The removed list as the caller trimmed it.
    expect(
      applySliceWalletAccountTargetChange({
        account,
        change: { kind: "add", passkey: credentialOf(watch) },
        creation,
        current: next,
        removed: []
      }).removed
    ).toEqual([])
  })

  test("sets, replaces or turns off the recovery method", () => {
    const off = applySliceWalletAccountTargetChange({
      account,
      change: { kind: "recovery", recovery: null },
      creation,
      current: null
    })
    expect(off.recovery).toBeNull()
    expect(
      applySliceWalletAccountTargetChange({
        account,
        change: { kind: "recovery", recovery: nextRecovery },
        creation,
        current: off
      }).recovery
    ).toEqual(nextRecovery)
    expect(() =>
      applySliceWalletAccountTargetChange({
        account,
        change: { kind: "recovery", recovery: firstRecovery },
        creation,
        current: null
      })
    ).toThrow("in place already")
  })
})
