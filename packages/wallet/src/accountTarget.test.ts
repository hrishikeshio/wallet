import { describe, expect, test } from "bun:test"
import {
  type Address,
  concat,
  getAddress,
  type Hex,
  toHex,
  zeroHash
} from "viem"
import {
  getSliceWalletAccountTargetMarkers,
  getSliceWalletAccountTargetRoot,
  getSliceWalletAccountTargetScope,
  getSliceWalletAccountTargetSettings,
  hasSliceWalletAccountTargetAuthority,
  holdsSliceWalletAccountTarget,
  isSliceWalletAccountTargetBehindChain,
  isSliceWalletAccountTargetOwner,
  resolveSliceWalletAccountTargetAction,
  resolveSliceWalletAccountTargetOnChain,
  selectSliceWalletAccountTargetRemoved
} from "./accountTarget"
import { buildSliceWalletAccountTargetCalls } from "./accountTargetCalls"
import { encodeKernelCalls } from "./kernel/execution"
import {
  buildSliceWalletAccountTargetProof,
  hashSliceWalletAccountTarget
} from "./protocol/accountTarget"
import {
  buildSliceWalletAccountTargetMarkerCalls,
  sliceWalletAccountTargetVersionKey
} from "./protocol/accountTargetMarkers"
import { sliceWalletKernelAddresses } from "./protocol/constants"
import {
  encodeKernelPermissionUninstallCalls,
  getKernelChainAgnosticUserOperationHash,
  kernelEntryPoint
} from "./protocol/kernel"
import { getSliceWalletOwnerId } from "./protocol/ownerKey"
import { createRecoveryPermission } from "./protocol/recovery"
import {
  sliceWalletChainRotationNonceKey,
  sliceWalletReplayableRotationNonceKey
} from "./protocol/rotationNonce"
import type {
  SliceWalletAccountTarget,
  SliceWalletAccountTargetRow
} from "./protocol/types/accountTarget"
import {
  encodeSliceWalletRootInstallData,
  getSliceWalletRootOperationApprovalHash
} from "./protocol/weightedRoot"
import { getSliceWalletRecoveryNonceKey } from "./recovery"
import { getSliceWalletAccountStateWithoutCode } from "./rotation/state"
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
  idOrigin,
  installHash,
  methodOf,
  nextRecovery,
  type Passkey,
  phone,
  read,
  stateFor,
  tablet,
  target,
  watch
} from "./rotation/test/accountTargetWorld"
import { signTestOwnerApproval } from "./test/testOwner"

const idOf = ({ publicKey }: { publicKey: Hex }) =>
  getAddress(getSliceWalletOwnerId(publicKey))
/** An owner's id as a scope and a chain's root list it. */
const lowerIdOf = ({ publicKey }: { publicKey: Hex }) =>
  getSliceWalletOwnerId(publicKey).toLowerCase() as Address

/**
 * Brings `chain` to `of` as an owner there would: the calls built from its
 * state, in the one batch they fit.
 */
const apply = async (
  chain: Chain,
  of: SliceWalletAccountTarget,
  given: Parameters<typeof stateFor>[2] = {}
) => {
  const built = buildSliceWalletAccountTargetCalls({
    chainId,
    creation,
    recoveryMethods: [firstRecovery, nextRecovery],
    state: (await stateFor(chain, of, given)).state,
    target: of
  })
  for (const operation of built.operations)
    if (!chain.execute(operation)) throw new Error("A batch reverted.")
  return built
}

/**
 * A row of `of`: its proof is a replayable operation ending with its
 * markers, `signer`'s approval under `bound` (the creation's install hash
 * unless given).
 */
const rowOf = async (
  of: SliceWalletAccountTarget,
  signer: Passkey = first,
  bound: Hex = installHash
): Promise<SliceWalletAccountTargetRow> => {
  const unsigned = {
    callData: encodeKernelCalls(
      buildSliceWalletAccountTargetMarkerCalls({
        account,
        targetHash: hashSliceWalletAccountTarget(of),
        version: of.version
      })
    ),
    callGasLimit: 700_000n,
    maxFeePerGas: 0n,
    maxPriorityFeePerGas: 0n,
    nonce: sliceWalletReplayableRotationNonceKey << 64n,
    preVerificationGas: 0n,
    sender: account,
    signature: "0x" as Hex,
    verificationGasLimit: 800_000n
  }
  return {
    proof: buildSliceWalletAccountTargetProof({
      chainId: null,
      signer: { ...credentialOf(signer), installHash: bound },
      userOperation: {
        ...unsigned,
        signature: await signTestOwnerApproval({
          hash: getSliceWalletRootOperationApprovalHash({
            chainId,
            installHash: bound,
            replayable: true,
            userOperationHash: getKernelChainAgnosticUserOperationHash({
              entryPointAddress: kernelEntryPoint.address,
              userOperation: unsigned
            }),
            validator: sliceWalletKernelAddresses.weightedValidator
          }),
          origin: idOrigin,
          owner: signer.owner
        })
      }
    }),
    target: of
  }
}

describe("an account without code", () => {
  test("reads, digest aside, as its state is known without a read, Slice's modules there or not", async () => {
    const scope = getSliceWalletAccountTargetScope({
      passkeys: [credentialOf(phone)],
      recoveryMethods: [firstRecovery, nextRecovery],
      target: target({
        owners: [credentialOf(first), credentialOf(watch)],
        removed: [{ ...credentialOf(tablet), version: 1 }]
      })
    })
    for (const noModules of [false, true]) {
      const chain = chainWith([], false)
      chain.faults.noModules = noModules
      const {
        digest: _digest,
        funds: _funds,
        ...state
      } = await read(chain, scope)
      expect(getSliceWalletAccountStateWithoutCode({ chainId, scope })).toEqual(
        state
      )
    }
  })

  test("stands as its creation says: its owners under the creation's install hash", async () => {
    const { state } = await stateFor(chainWith([], false), target())
    expect(getSliceWalletAccountTargetRoot({ creation, state })).toEqual({
      complete: true,
      installHash,
      owners: [lowerIdOf(first)]
    })
    // Nothing tells how an account without code stands without its
    // creation.
    expect(
      getSliceWalletAccountTargetRoot({ creation: undefined, state })
    ).toBeNull()
  })
})

describe("reading a chain's markers", () => {
  test("comes with the one read an account change makes of a chain", async () => {
    const chain = chainWith()
    const firstTarget = target({
      owners: [credentialOf(first), credentialOf(phone)]
    })
    const { scope, state } = await stateFor(chain, firstTarget)
    expect(chain.methods()).toEqual(["eth_call"])
    expect(
      getSliceWalletAccountTargetMarkers({
        state,
        targetHash: hashSliceWalletAccountTarget(firstTarget)
      })
    ).toEqual({ floor: 0n, holdsTarget: false, version: 0n })
    expect(scope.installNonceKeys).toContain(sliceWalletAccountTargetVersionKey)

    await apply(chain, firstTarget)
    const next = target({
      owners: [credentialOf(phone)],
      removed: [{ ...credentialOf(first), version: 2 }],
      version: 2
    })
    const after = (
      await stateFor(chain, next, {
        targetHashes: [hashSliceWalletAccountTarget(firstTarget)]
      })
    ).state
    // The chain holds the first target, and not yet the next.
    expect(
      getSliceWalletAccountTargetMarkers({
        state: after,
        targetHash: hashSliceWalletAccountTarget(firstTarget)
      })
    ).toEqual({ floor: 0n, holdsTarget: true, version: 1n })
    expect(
      getSliceWalletAccountTargetMarkers({
        state: after,
        targetHash: hashSliceWalletAccountTarget(next)
      })
    ).toEqual({ floor: 0n, holdsTarget: false, version: 1n })
    expect(
      getSliceWalletAccountTargetMarkers({ state: after, targetHash: null })
    ).toEqual({ floor: 0n, holdsTarget: null, version: 1n })
    // One request per state read, and nothing else.
    expect(chain.methods()).toEqual(["eth_call", "eth_call", "eth_call"])
  })

  test("tells a stored target behind the one a chain holds", async () => {
    const chain = chainWith()
    const firstTarget = target({
      owners: [credentialOf(first), credentialOf(phone)]
    })
    const next = target({
      owners: [credentialOf(first), credentialOf(phone), credentialOf(tablet)],
      version: 2
    })
    // Another target at version 1: what a registry could answer instead.
    const other = target({ recovery: null })
    const behind = async (stored: SliceWalletAccountTarget | null) =>
      isSliceWalletAccountTargetBehindChain({
        state: (await stateFor(chain, stored ?? firstTarget)).state,
        target: stored
      })
    expect(await behind(null)).toBe(false)
    expect(await behind(firstTarget)).toBe(false)
    await apply(chain, firstTarget)
    // The chain holds version 1: the same target, or a later one, is not
    // behind it; none, or another at version 1, is.
    expect(await behind(firstTarget)).toBe(false)
    expect(await behind(next)).toBe(false)
    expect(await behind(null)).toBe(true)
    expect(await behind(other)).toBe(true)
    await apply(chain, next, {
      targetHashes: [hashSliceWalletAccountTarget(firstTarget)]
    })
    expect(await behind(firstTarget)).toBe(true)
    expect(await behind(next)).toBe(false)
    // A chain without the account shows nothing.
    expect(
      isSliceWalletAccountTargetBehindChain({
        state: (await stateFor(chainWith([], false), firstTarget)).state,
        target: null
      })
    ).toBe(false)
  })

  test("reports a raised floor, under which a version means nothing", async () => {
    const chain = chainWith()
    chain.model.mutate(({ setInstallFloor }) => setInstallFloor(9n))
    const { state } = await stateFor(chain, target())
    expect(
      getSliceWalletAccountTargetMarkers({
        state,
        targetHash: hashSliceWalletAccountTarget(target())
      })
    ).toEqual({ floor: 9n, holdsTarget: false, version: 9n })
  })

  test("needs a read that names the markers", async () => {
    const chain = chainWith()
    const scope = getSliceWalletAccountTargetScope({ target: target() })
    const { installNonceKeys: _keys, ...bare } = scope
    const without = await read(chain, bare)
    expect(without.installNonceFloor).toBeNull()
    expect(without.installNonces.size).toBe(0)
    expect(() =>
      getSliceWalletAccountTargetMarkers({ state: without, targetHash: null })
    ).toThrow("read without the target's markers")
    // A version the chain takes does not move the digest of one scope.
    const before = (await read(chain, scope)).digest
    await apply(chain, target())
    expect((await read(chain, scope)).digest).toBe(before)
  })
})

describe("what one read of a chain covers", () => {
  test("names every passkey the target names, both rotation keys, the recovery methods, stops and proposals", () => {
    const stops = [1n, 2n].map((requestKey) => ({
      permissionId: nextRecovery.permissionId,
      requestKey
    }))
    const proposal = {
      callData: "0x1234" as Hex,
      nonce:
        (getSliceWalletRecoveryNonceKey({
          permissionId: nextRecovery.permissionId,
          requestKey: 1n
        }) <<
          64n) |
        1n,
      permissionId: nextRecovery.permissionId
    }
    const of = target({
      owners: [credentialOf(first), credentialOf(phone)],
      recovery: nextRecovery,
      removed: [{ ...credentialOf(tablet), version: 2 }],
      version: 2
    })
    const scope = getSliceWalletAccountTargetScope({
      passkeys: [credentialOf(watch)],
      proposals: [proposal],
      recoveryMethods: [firstRecovery],
      stops,
      target: of
    })
    expect(scope.owners).toEqual(
      [first, phone, tablet, watch].map((passkey) => lowerIdOf(passkey)).sort()
    )
    expect(scope.permissionIds).toEqual(
      [firstRecovery, nextRecovery]
        .map(({ permissionId }) => permissionId.toLowerCase() as Hex)
        .sort()
    )
    expect(scope.keys).toEqual(
      [
        sliceWalletChainRotationNonceKey,
        sliceWalletReplayableRotationNonceKey,
        ...stops.map(getSliceWalletRecoveryNonceKey)
      ].sort((left, right) => (left < right ? -1 : 1))
    )
    expect(scope.installNonceKeys).toHaveLength(2)
    expect(scope.proposals).toEqual([
      {
        ...proposal,
        permissionId: nextRecovery.permissionId.toLowerCase() as Hex
      }
    ])
  })

  test("stays within one request at the target's widest, and refuses more methods than it reads", async () => {
    // Owners' keys: a passkey's, then a leanSPHINCS key.
    const owners = Array.from({ length: 16 }, (_, index) => ({
      credentialIdHash: toHex(index + 1, { size: 32 }),
      publicKey: concat([
        "0x04",
        toHex(index + 1, { size: 32 }),
        toHex(index + 1, { size: 32 }),
        toHex(index + 1, { size: 32 })
      ])
    }))
    const removed = owners.map((_, index) => ({
      credentialIdHash: toHex(index + 0x40, { size: 32 }),
      publicKey: concat([
        "0x04",
        toHex(index + 0x40, { size: 32 }),
        toHex(index + 0x40, { size: 32 }),
        toHex(index + 0x40, { size: 32 })
      ]),
      version: 2
    }))
    const stops = [1n, 2n, 3n, 4n, 5n, 6n, 7n, 8n].map((requestKey) => ({
      permissionId: nextRecovery.permissionId,
      requestKey
    }))
    const scope = getSliceWalletAccountTargetScope({
      passkeys: [credentialOf(first)],
      proposals: stops.map(({ permissionId, requestKey }) => ({
        callData: "0x1234" as Hex,
        nonce:
          (getSliceWalletRecoveryNonceKey({ permissionId, requestKey }) <<
            64n) |
          1n,
        permissionId
      })),
      recoveryMethods: [1, 2, 3, 4, 5, 6, 7].map((index) =>
        methodOf(toHex(index, { size: 20 }))
      ),
      stops,
      target: target({ owners, recovery: nextRecovery, removed, version: 2 })
    })
    expect(scope.owners).toHaveLength(33)
    expect(scope.permissionIds).toHaveLength(8)
    expect(scope.keys).toHaveLength(10)
    const chain = chainWith()
    const state = await read(chain, scope)
    expect(chain.methods()).toEqual(["eth_call"])
    expect(state.root.owners).toEqual([idOf(first)])
    expect(state.permissions.size).toBe(8)
    expect(() =>
      getSliceWalletAccountTargetScope({
        recoveryMethods: [1, 2, 3, 4, 5, 6, 7, 8].map((index) =>
          methodOf(toHex(index, { size: 20 }))
        ),
        target: target({ recovery: nextRecovery, version: 2 })
      })
    ).toThrow("at most 8 recovery methods")
  })
})

describe("the root a chain holds", () => {
  test("is its owners under its install hash, complete only when the read named them all", async () => {
    const chain = chainWith([phone])
    const named = (await stateFor(chain, target())).state
    // The read named the creation's passkey only: the root holds one more.
    expect(getSliceWalletAccountTargetRoot({ creation, state: named })).toEqual(
      {
        complete: false,
        installHash,
        owners: [lowerIdOf(first)]
      }
    )
    const both = (
      await stateFor(chain, target(), {
        passkeys: [credentialOf(first), credentialOf(phone)]
      })
    ).state
    expect(getSliceWalletAccountTargetRoot({ creation, state: both })).toEqual({
      complete: true,
      installHash,
      owners: [first, phone].map((passkey) => lowerIdOf(passkey)).sort()
    })
  })

  test("holds no owner where Kernel's root is not WeightedValidator", async () => {
    const chain = chainWith()
    const { state } = await stateFor(chain, target())
    const elsewhere = {
      ...state,
      root: {
        ...state.root,
        validationId: concat(["0x01", toHex(7, { size: 20 })])
      }
    }
    expect(
      getSliceWalletAccountTargetRoot({ creation, state: elsewhere })
    ).toBeNull()
    for (const predicate of [
      isSliceWalletAccountTargetOwner,
      hasSliceWalletAccountTargetAuthority
    ])
      expect(
        predicate({
          creation,
          credential: credentialOf(first),
          state: elsewhere
        })
      ).toBe(false)
  })

  test("counts an owner under the install hash it signed under, never a removed one", async () => {
    const chain = chainWith([phone])
    const of = target({ owners: [credentialOf(first), credentialOf(phone)] })
    const owner = async (passkey: Passkey, bound?: Hex) =>
      isSliceWalletAccountTargetOwner({
        creation,
        credential: credentialOf(passkey),
        ...(bound === undefined ? {} : { installHash: bound }),
        state: (await stateFor(chain, of, { passkeys: [credentialOf(tablet)] }))
          .state
      })
    expect(await owner(first)).toBe(true)
    expect(await owner(phone, installHash)).toBe(true)
    expect(await owner(tablet)).toBe(false)
    // Signed under another install: a recovery voided it.
    expect(await owner(phone, `0x${"c1".repeat(32)}`)).toBe(false)
    expect(chain.execute([removeOwnerCall(phone)])).toBe(true)
    expect(await owner(phone)).toBe(false)
    // Where one approval no longer reaches the root's threshold, the owner
    // is still on the account there, but signs nothing alone.
    const shared = (await stateFor(chain, of)).state
    const question = {
      creation,
      credential: credentialOf(first),
      installHash,
      state: { ...shared, root: { ...shared.root, threshold: 2 } }
    }
    expect(isSliceWalletAccountTargetOwner(question)).toBe(true)
    expect(hasSliceWalletAccountTargetAuthority(question)).toBe(false)
    expect(
      hasSliceWalletAccountTargetAuthority({ ...question, state: shared })
    ).toBe(true)
    // Where the account has no code, the creation's owners alone, each
    // with the creation's threshold of 1.
    const empty = (await stateFor(chainWith([], false), of)).state
    for (const [passkey, expected] of [
      [first, true],
      [phone, false]
    ] as const)
      for (const predicate of [
        isSliceWalletAccountTargetOwner,
        hasSliceWalletAccountTargetAuthority
      ])
        expect(
          predicate({
            creation,
            credential: credentialOf(passkey),
            installHash,
            state: empty
          })
        ).toBe(expected)
  })
})

describe("whether a chain is in line with the target", () => {
  test("is its owners exactly, and its recovery method alone", async () => {
    const chain = chainWith([phone])
    const of = target({ owners: [credentialOf(first), credentialOf(phone)] })
    const holds = async (
      wanted: SliceWalletAccountTarget,
      passkeys = [credentialOf(first), credentialOf(phone)]
    ) =>
      holdsSliceWalletAccountTarget({
        creation,
        recoveryMethods: [firstRecovery, nextRecovery],
        state: (await stateFor(chain, wanted, { passkeys })).state,
        target: wanted
      })
    expect(await holds(of)).toBe(true)
    // An owner the target doesn't name, held: not in line, whether the read
    // named it or only the total weight tells.
    expect(await holds(target())).toBe(false)
    expect(await holds(target(), [credentialOf(first)])).toBe(false)
    // An owner the chain lacks.
    expect(
      await holds(
        target({
          owners: [
            credentialOf(first),
            credentialOf(phone),
            credentialOf(tablet)
          ]
        })
      )
    ).toBe(false)
    // Another recovery method, or none.
    expect(await holds({ ...of, recovery: nextRecovery })).toBe(false)
    expect(await holds({ ...of, recovery: null })).toBe(false)
    expect(
      chain.execute(
        encodeKernelPermissionUninstallCalls(
          account,
          createRecoveryPermission({
            chainId,
            recoveryGuardians: firstRecovery.recoveryGuardians
          })
        )
      )
    ).toBe(true)
    expect(await holds({ ...of, recovery: null })).toBe(true)
    // No target is no target to be behind.
    expect(
      holdsSliceWalletAccountTarget({
        state: (await stateFor(chain, of)).state,
        target: null
      })
    ).toBe(true)
  })

  test("reads a chain without code as its creation, and nothing without it", async () => {
    const { state } = await stateFor(chainWith([], false), target())
    expect(
      holdsSliceWalletAccountTarget({ creation, state, target: target() })
    ).toBe(true)
    expect(holdsSliceWalletAccountTarget({ state, target: target() })).toBe(
      false
    )
  })

  test("reads the settings a first target starts from: the chain's owners and the methods it holds", async () => {
    const chain = chainWith([phone])
    const { state } = await stateFor(chain, target(), {
      passkeys: [credentialOf(first), credentialOf(phone)]
    })
    expect(
      getSliceWalletAccountTargetSettings({
        creation,
        recoveryMethods: [firstRecovery, nextRecovery, firstRecovery],
        state
      })
    ).toEqual({
      owners: [first, phone].map((passkey) => lowerIdOf(passkey)).sort(),
      recovery: [firstRecovery]
    })
    const empty = (await stateFor(chainWith([], false), target())).state
    expect(
      getSliceWalletAccountTargetSettings({
        creation,
        recoveryMethods: [nextRecovery],
        state: empty
      })
    ).toEqual({
      owners: [lowerIdOf(first)],
      recovery: [firstRecovery]
    })
  })
})

describe("whether a passkey applies a target to a chain", () => {
  const added = target({ owners: [credentialOf(first), credentialOf(phone)] })

  test("applies a target an owner signed, acted on by any owner there", async () => {
    const row = await rowOf(added)
    const chain = chainWith([tablet])
    const { state } = await stateFor(chain, added, {
      passkeys: [credentialOf(first), credentialOf(tablet)]
    })
    for (const acting of [first, tablet])
      expect(
        resolveSliceWalletAccountTargetAction({
          acting: credentialOf(acting),
          creation,
          idOrigin,
          recoveryMethods: [nextRecovery],
          row,
          state
        })
      ).toEqual({ apply: true, marked: false })
    // A passkey the chain doesn't hold acts nowhere there.
    expect(
      resolveSliceWalletAccountTargetAction({
        acting: credentialOf(watch),
        creation,
        idOrigin,
        row,
        state: (
          await stateFor(chain, added, { passkeys: [credentialOf(watch)] })
        ).state
      })
    ).toEqual({ apply: false, reason: "acting_without_authority" })
  })

  test("refuses where no owner's approval reaches the root's threshold alone", async () => {
    const row = await rowOf(added)
    const { state } = await stateFor(chainWith(), added)
    const shared = { ...state, root: { ...state.root, threshold: 2 } }
    const action = (signed: boolean) =>
      resolveSliceWalletAccountTargetOnChain({
        acting: credentialOf(first),
        creation,
        ...(signed ? { signer: row.proof.signer } : {}),
        state: shared,
        target: added
      })
    expect(action(true)).toEqual({
      apply: false,
      reason: "signer_without_authority"
    })
    expect(action(false)).toEqual({
      apply: false,
      reason: "acting_without_authority"
    })
  })

  test("refuses a row whose proof is not its target's", async () => {
    const row = await rowOf(added)
    const { state } = await stateFor(chainWith(), added)
    expect(
      resolveSliceWalletAccountTargetAction({
        acting: credentialOf(first),
        creation,
        idOrigin,
        row: { ...row, target: { ...added, recovery: nextRecovery } },
        state
      })
    ).toEqual({ apply: false, reason: "proof_invalid" })
  })

  test("refuses a target whose signer is no owner there, or signed under another install", async () => {
    // Phone signed it, but the chain never added phone.
    const byPhone = await rowOf(added, phone)
    const chain = chainWith()
    const { state } = await stateFor(chain, added)
    expect(
      resolveSliceWalletAccountTargetAction({
        acting: credentialOf(first),
        creation,
        idOrigin,
        row: byPhone,
        state
      })
    ).toEqual({ apply: false, reason: "signer_without_authority" })
    // The creation's passkey, under an install a recovery replaced.
    const stale = await rowOf(added, first, `0x${"c1".repeat(32)}`)
    expect(
      resolveSliceWalletAccountTargetAction({
        acting: credentialOf(first),
        creation,
        idOrigin,
        row: stale,
        state
      })
    ).toEqual({ apply: false, reason: "signer_without_authority" })
    // A recovery installed phone alone: the creation's passkey has no say.
    chain.model.mutate(({ setRootData }) =>
      setRootData(
        encodeSliceWalletRootInstallData({
          owners: [phone],
          salt: `0x${"5a".repeat(32)}`
        })
      )
    )
    const recovered = (
      await stateFor(chain, added, { passkeys: [credentialOf(phone)] })
    ).state
    expect(
      resolveSliceWalletAccountTargetAction({
        acting: credentialOf(phone),
        creation,
        idOrigin,
        row: await rowOf(added),
        state: recovered
      })
    ).toEqual({ apply: false, reason: "signer_without_authority" })
    expect(recovered.root.installHash).not.toBe(installHash)
    expect(
      resolveSliceWalletAccountTargetAction({
        acting: credentialOf(phone),
        creation,
        idOrigin,
        row: await rowOf(added, phone, recovered.root.installHash),
        state: recovered
      })
    ).toEqual({ apply: true, marked: false })
  })

  test("refuses a target not above the chain's version, and tells a chain in line", async () => {
    const chain = chainWith()
    await apply(chain, added)
    const { state } = await stateFor(chain, added, {
      passkeys: [credentialOf(first), credentialOf(phone)]
    })
    expect(
      resolveSliceWalletAccountTargetOnChain({
        acting: credentialOf(first),
        creation,
        state,
        target: added
      })
    ).toEqual({ apply: false, inLine: true, reason: "not_above_version" })
    // Another target at the chain's version, and an older one.
    for (const other of [{ ...added, recovery: null }, target({ version: 1 })])
      expect(
        resolveSliceWalletAccountTargetOnChain({
          acting: credentialOf(first),
          creation,
          state: (await stateFor(chain, other)).state,
          target: other
        })
      ).toEqual({ apply: false, inLine: false, reason: "not_above_version" })
  })

  test("applies a target to a chain marked with it whose settings are not, with no markers", async () => {
    const chain = chainWith()
    // Another chain's batch, sent here: the markers without the owner.
    expect(
      chain.execute([
        ...buildSliceWalletAccountTargetMarkerCalls({
          account,
          targetHash: hashSliceWalletAccountTarget(added),
          version: 1
        })
      ])
    ).toBe(true)
    const { state } = await stateFor(chain, added)
    expect(
      resolveSliceWalletAccountTargetOnChain({
        acting: credentialOf(first),
        creation,
        state,
        target: added
      })
    ).toEqual({ apply: true, marked: true })
    const built = await apply(chain, added)
    expect(built.marked).toBe(true)
    expect(built.operations).toEqual([[addOwnerCall(phone)]])
    expect(
      holdsSliceWalletAccountTarget({
        creation,
        recoveryMethods: [nextRecovery],
        state: (
          await stateFor(chain, added, {
            passkeys: [credentialOf(first), credentialOf(phone)]
          })
        ).state,
        target: added
      })
    ).toBe(true)
  })

  test("refuses where Kernel's floor is raised", async () => {
    const chain = chainWith()
    chain.model.mutate(({ setInstallFloor }) => setInstallFloor(1n))
    expect(
      resolveSliceWalletAccountTargetOnChain({
        acting: credentialOf(first),
        creation,
        state: (await stateFor(chain, added)).state,
        target: added
      })
    ).toEqual({ apply: false, reason: "floor_raised" })
  })

  test("where the account has no code, only the creation's owners count", async () => {
    const row = await rowOf(added)
    const { state } = await stateFor(chainWith([], false), added, {
      passkeys: [credentialOf(first), credentialOf(phone)]
    })
    expect(
      resolveSliceWalletAccountTargetAction({
        acting: credentialOf(first),
        creation,
        idOrigin,
        row,
        state
      })
    ).toEqual({ apply: true, marked: false })
    expect(
      resolveSliceWalletAccountTargetAction({
        acting: credentialOf(phone),
        creation,
        idOrigin,
        row,
        state
      })
    ).toEqual({ apply: false, reason: "acting_without_authority" })
  })
})

describe("the removed passkeys the next target lists", () => {
  const entry = (passkey: Passkey, version: number) => ({
    ...credentialOf(passkey),
    version
  })
  const statesOf = async (
    chains: readonly { chain: Chain | null; chainId: number }[],
    removed: readonly ReturnType<typeof entry>[]
  ) =>
    Promise.all(
      chains.map(async ({ chain, chainId: id }) => ({
        chainId: id,
        state:
          chain === null
            ? null
            : (await stateFor(chain, target({ removed, version: 9 }))).state
      }))
    )

  test("drop an entry once no chain holds its passkey", async () => {
    const removed = [entry(phone, 2), entry(tablet, 3)]
    const holding = chainWith([phone])
    const clean = chainWith()
    expect(
      selectSliceWalletAccountTargetRemoved({
        chains: await statesOf(
          [
            { chain: holding, chainId: 1 },
            { chain: clean, chainId: 10 }
          ],
          removed
        ),
        removed
      })
    ).toEqual({ removed: [entry(phone, 2)] })
    expect(holding.execute([removeOwnerCall(phone)])).toBe(true)
    expect(
      selectSliceWalletAccountTargetRemoved({
        chains: await statesOf([{ chain: holding, chainId: 1 }], removed),
        removed
      })
    ).toEqual({ removed: [] })
  })

  test("keep an entry a chain's root holds, whatever its threshold", async () => {
    const removed = [entry(phone, 2)]
    const [held] = await statesOf(
      [{ chain: chainWith([phone]), chainId: 1 }],
      removed
    )
    if (held?.state == null || !held.state.deployed)
      throw new Error("The chain wasn't read.")
    expect(
      selectSliceWalletAccountTargetRemoved({
        chains: [
          {
            ...held,
            state: {
              ...held.state,
              root: { ...held.state.root, threshold: 2 }
            }
          }
        ],
        removed
      })
    ).toEqual({ removed })
  })

  test("keep every entry a chain without the account, or one not read, holds back", async () => {
    const removed = [entry(phone, 2)]
    for (const chain of [chainWith([], false), null])
      expect(
        selectSliceWalletAccountTargetRemoved({
          chains: await statesOf([{ chain, chainId: 10 }], removed),
          removed
        })
      ).toEqual({ removed })
  })

  test("keep the change being written's own removals", async () => {
    const removed = [entry(phone, 2), entry(tablet, 3)]
    expect(
      selectSliceWalletAccountTargetRemoved({
        chains: await statesOf([{ chain: chainWith(), chainId: 1 }], removed),
        removed,
        retainingVersion: 3
      })
    ).toEqual({ removed: [entry(tablet, 3)] })
  })

  test("drop the oldest held back only by chains without the account past sixteen, and refuse while chains with it hold the list full", async () => {
    const passkeys = Array.from({ length: 17 }, (_, index) => ({
      credentialIdHash: toHex(0x300 + index, { size: 32 }),
      key: first.key,
      owner: first.owner,
      // A passkey's key, then a leanSPHINCS key.
      publicKey: concat([
        "0x04",
        toHex(0x300 + index, { size: 32 }),
        toHex(0x300 + index, { size: 32 }),
        toHex(0x300 + index, { size: 32 })
      ])
    }))
    const removed = passkeys.map((passkey, index) => entry(passkey, index + 1))
    // A chain without the account holds every entry back: the oldest goes.
    const undeployed = getSliceWalletAccountStateWithoutCode({
      chainId: 10,
      scope: getSliceWalletAccountTargetScope({
        target: target({ removed: removed.slice(1), version: 17 })
      })
    })
    expect(
      selectSliceWalletAccountTargetRemoved({
        chains: [{ chainId: 10, state: { ...undeployed, digest: zeroHash } }],
        removed,
        retainingVersion: 17
      })
    ).toEqual({ removed: removed.slice(1) })
    // A chain with the account that holds every removed passkey.
    const [oldest] = passkeys
    if (oldest === undefined) throw new Error("Missing passkey.")
    const { state } = await stateFor(
      chainWith(passkeys),
      target({ removed: removed.slice(1), version: 17 }),
      { passkeys: [oldest] }
    )
    expect(
      selectSliceWalletAccountTargetRemoved({
        chains: [{ chainId: 1, state }],
        removed,
        retainingVersion: 17
      })
    ).toEqual({ heldBy: [1] })
  })
})
