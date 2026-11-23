import { weightedValidatorAbi } from "@slicekit/abi/wallet"
import { type Address, encodeFunctionData, type Hex } from "viem"
import { entryPoint09Abi, entryPoint09Address } from "viem/account-abstraction"
import {
  getSliceWalletAccountTargetMarkers,
  getSliceWalletAccountTargetRoot,
  holdsSliceWalletRecoveryMethod
} from "./accountTarget"
import {
  hashSliceWalletAccountTarget,
  parseSliceWalletAccountTarget,
  parseSliceWalletAccountTargetRecovery
} from "./protocol/accountTarget"
import { buildSliceWalletAccountTargetMarkerCalls } from "./protocol/accountTargetMarkers"
import { maxAcceptedSliceCallsPerBatch } from "./protocol/execution/utils/sliceUserOperationLimits"
import {
  createRecoveryPermission,
  getSliceWalletRecoveryPermissionGeneration,
  type SliceWalletAccountTarget,
  type SliceWalletAccountTargetCall,
  type SliceWalletAccountTargetRecovery,
  type SliceWalletRegisteredRootCredential,
  sliceWalletKernelAddresses
} from "./protocol/index"
import {
  encodeKernelInstallPackagesCall,
  encodeKernelPermissionUninstallCalls,
  getKernelPermissionInstalls,
  splitKernelNonce
} from "./protocol/kernel"
import { getSliceWalletP256SignerId } from "./protocol/p256Server"
import { sliceWalletChainRotationNonceKey } from "./protocol/rotationNonce"
import {
  buildRecoveryCancelCall,
  buildRecoveryRequestBurnCalls,
  getSliceWalletRecoveryNonceKey
} from "./recovery"
import type {
  SliceWalletAccountTargetCalls,
  SliceWalletAccountTargetChange,
  SliceWalletAccountTargetCreation
} from "./types/accountTarget"
import type { SliceWalletRecoveryStopRequest } from "./types/recoveryStop"
import type { SliceWalletAccountStateWithoutDigest } from "./types/rotation"

type Settings = Pick<SliceWalletAccountTarget, "owners" | "recovery">

const sameHex = (left: Hex, right: Hex) =>
  left.toLowerCase() === right.toLowerCase()

const ownerIdOf = ({ publicKey }: { publicKey: Hex }) =>
  getSliceWalletP256SignerId(publicKey).toLowerCase() as Address

const samePasskey = (
  left: SliceWalletRegisteredRootCredential,
  right: SliceWalletRegisteredRootCredential
) =>
  sameHex(left.credentialIdHash, right.credentialIdHash) ||
  ownerIdOf(left) === ownerIdOf(right)

/** WeightedValidator's `addOwner` of `owner` at weight 1, or its `removeOwner`. */
const ownerCall = (
  functionName: "addOwner" | "removeOwner",
  owner: Address
): SliceWalletAccountTargetCall => ({
  data:
    functionName === "addOwner"
      ? encodeFunctionData({
          abi: weightedValidatorAbi,
          args: [owner, 1],
          functionName
        })
      : encodeFunctionData({
          abi: weightedValidatorAbi,
          args: [owner],
          functionName
        }),
  to: sliceWalletKernelAddresses.weightedValidator,
  value: 0n
})

/** A recovery method's permission, rebuilt from its guardians and its id. */
const recoveryPermissionOf = ({
  chainId,
  factoryVersion,
  method
}: {
  chainId: number
  factoryVersion: string | undefined
  method: SliceWalletAccountTargetRecovery
}) => {
  const { permissionId, recoveryGuardians } =
    parseSliceWalletAccountTargetRecovery(method)
  const generation = getSliceWalletRecoveryPermissionGeneration({
    chainId,
    ...(factoryVersion === undefined ? {} : { factoryVersion }),
    permissionId,
    recoveryGuardians
  })
  if (generation === null)
    throw new Error("A recovery method's id is no setup of its guardians.")
  return createRecoveryPermission({
    chainId,
    ...(factoryVersion === undefined ? {} : { factoryVersion }),
    generation,
    recoveryGuardians
  })
}

const recoveryInstallOf = (
  account: Address,
  permission: ReturnType<typeof recoveryPermissionOf>
): SliceWalletAccountTargetCall => ({
  data: encodeKernelInstallPackagesCall(
    getKernelPermissionInstalls(permission)
  ),
  to: account,
  value: 0n
})

/**
 * The steps that take one chain from its own state to `target`, in the
 * order they are sent, each a group of calls that run together: the stops,
 * the owners to add (first, so the root never runs out of owners), the
 * owners to remove, then the recovery method. It throws where the chain
 * can't reach the target by owner changes: its root is no
 * WeightedValidator's, it holds an owner the read didn't name, or a target
 * owner was removed there for good.
 */
const stepsOf = ({
  account,
  chainId,
  creation,
  factoryVersion,
  recoveryMethods,
  state,
  stops,
  target
}: {
  account: Address
  chainId: number
  creation: SliceWalletAccountTargetCreation | undefined
  factoryVersion: string | undefined
  recoveryMethods: readonly SliceWalletAccountTargetRecovery[]
  state: SliceWalletAccountStateWithoutDigest
  stops: readonly SliceWalletRecoveryStopRequest[]
  target: SliceWalletAccountTarget
}) => {
  const steps: (readonly SliceWalletAccountTargetCall[])[] = []
  const add = (step: readonly SliceWalletAccountTargetCall[]) => {
    if (step.length > 0) steps.push(step)
  }
  for (const request of stops) {
    const { permissionId } = request
    const key = getSliceWalletRecoveryNonceKey(request)
    const sequence = state.nonces.get(key)
    if (sequence === undefined)
      throw new Error(
        "The account's state was read without a stopped request's key."
      )
    add([
      ...state.pendingProposals
        .filter(
          (proposal) =>
            sameHex(proposal.permissionId, permissionId) &&
            splitKernelNonce(proposal.nonce).key === key
        )
        .map((proposal) => buildRecoveryCancelCall({ account, ...proposal })),
      // A request starts at its key's first sequence: past its execution's
      // (2 or more), neither of its signed operations can run.
      ...(sequence < 2n ? buildRecoveryRequestBurnCalls(request) : [])
    ])
  }

  const root = getSliceWalletAccountTargetRoot({ creation, state })
  if (root === null)
    throw new Error("The chain's root is no owner set this account changes.")
  if (!root.complete)
    throw new Error(
      "The chain holds an owner the read didn't name: read it through getSliceWalletAccountTargetScope."
    )
  const wanted = new Set(target.owners.map(ownerIdOf))
  for (const owner of target.owners) {
    const id = ownerIdOf(owner)
    if (root.owners.includes(id)) continue
    if (
      state.deployed &&
      state.root.removed.some((removed) => removed.toLowerCase() === id)
    )
      throw new Error("A target owner was removed from this chain for good.")
    add([ownerCall("addOwner", id)])
  }
  for (const owner of root.owners)
    if (!wanted.has(owner)) add([ownerCall("removeOwner", owner)])

  const wantedMethod = target.recovery?.permissionId.toLowerCase() ?? null
  const methods = new Map(
    [
      ...(target.recovery === null ? [] : [target.recovery]),
      ...recoveryMethods,
      // Where the account has no code, its creation's method is one to name.
      ...(state.deployed || creation?.recovery == null
        ? []
        : [creation.recovery])
    ].map((method) => [method.permissionId.toLowerCase(), method])
  )
  const holds = (permissionId: string) =>
    state.deployed
      ? holdsSliceWalletRecoveryMethod(state, permissionId)
      : creation?.recovery?.permissionId.toLowerCase() === permissionId
  for (const [permissionId, method] of methods)
    if (permissionId !== wantedMethod && holds(permissionId))
      add(
        encodeKernelPermissionUninstallCalls(
          account,
          recoveryPermissionOf({ chainId, factoryVersion, method })
        )
      )
  if (target.recovery !== null && wantedMethod !== null && !holds(wantedMethod))
    add([
      recoveryInstallOf(
        account,
        recoveryPermissionOf({
          chainId,
          factoryVersion,
          method: target.recovery
        })
      )
    ])
  return steps
}

/**
 * The calls that bring one chain to `target`, built from that chain's own
 * state and nothing else, and how to send them: the chain's own operation
 * of a change. Only what differs is called, in this order:
 *
 * 1. each request of `stops` not ended there (requests ended by stops the
 *    caller verified, each signed by a passkey this chain answers to): the
 *    cancel of its proposal where one is pending, and the two burns of its
 *    key while it stands below 2;
 * 2. each target owner the chain's root doesn't hold: its `addOwner` at
 *    weight 1;
 * 3. each owner the root holds that the target doesn't name: its
 *    `removeOwner`;
 * 4. the recovery method where it differs: the uninstall of each other
 *    method the chain holds, then the target's install;
 * 5. the passkey's own calls (`own`), then the target's two markers.
 *
 * The chain's state decides every step, whatever version the chain is
 * marked with. The markers end the batch only where the chain's version is
 * below the target's. A chain already marked with exactly this target
 * (`marked`: someone sent it another chain's batch) takes its missing steps
 * with no markers: set again, they would revert the batch.
 *
 * When all of it fits one batch (`limit`, the relays' cap), `operations` is
 * that one batch and `final` is true; with nothing to send, it is empty.
 * When it does not fit, `operations` holds the steps alone, in the same
 * order, as plain changes: none carries `own` or the markers, and `final`
 * is false. The markers are then built from a later read, which shows the
 * steps applied.
 *
 * Where the account has no code the chain stands as its `creation` says,
 * once the operation that deploys it runs. `recoveryMethods` are the methods
 * a chain that has the account may hold besides the target's.
 *
 * It throws for a chain marked above the target or with another target at
 * its version (the row is stale there), under a raised floor, for a chain
 * no owner change brings to the target (`stepsOf`), and for a state that
 * does not cover the target (`getSliceWalletAccountTargetScope`). Whether
 * the target may be applied at all is
 * `resolveSliceWalletAccountTargetAction`'s to say.
 */
export const buildSliceWalletAccountTargetCalls = ({
  chainId,
  creation,
  factoryVersion,
  limit = maxAcceptedSliceCallsPerBatch,
  own = [],
  recoveryMethods = [],
  state,
  stops = [],
  target: given
}: {
  chainId: number
  /** How the account is created: needed where it has no code. */
  creation?: SliceWalletAccountTargetCreation
  factoryVersion?: string
  /** The most calls one operation holds. */
  limit?: number
  /** What the passkey was doing: its calls ride in the last operation. */
  own?: readonly SliceWalletAccountTargetCall[]
  recoveryMethods?: readonly SliceWalletAccountTargetRecovery[]
  state: SliceWalletAccountStateWithoutDigest
  /**
   * Requests to end on this chain, from the account's stored stops
   * (`getSliceWalletRecoveryStopRequests`). The caller names only those of
   * an entry it verified whose signer is an owner on this chain, read from
   * this chain (`hasSliceWalletAccountTargetAuthority`). An entry's signature
   * shows that the key written in it signed it, not whose key that is, and
   * the passkey that sends these calls signs them itself: a request named
   * on an entry's signature alone lets whoever stores the entries have that
   * passkey end a recovery.
   */
  stops?: readonly SliceWalletRecoveryStopRequest[]
  target: SliceWalletAccountTarget
}): SliceWalletAccountTargetCalls => {
  const target = parseSliceWalletAccountTarget(given)
  const { account } = target
  const targetHash = hashSliceWalletAccountTarget(target)
  // The version and the floor: a chain below the target need not have the
  // target's own key read.
  const { floor, version } = getSliceWalletAccountTargetMarkers({
    state,
    targetHash: null
  })
  if (floor !== 0n || BigInt(target.version) < version)
    throw new Error("The chain is not behind this target.")
  const marked = BigInt(target.version) === version
  if (
    marked &&
    getSliceWalletAccountTargetMarkers({ state, targetHash }).holdsTarget !==
      true
  )
    throw new Error("The chain is not behind this target.")
  if (!state.deployed && creation === undefined)
    throw new Error("A chain without the account needs its creation.")

  const steps = stepsOf({
    account,
    chainId,
    creation,
    factoryVersion,
    recoveryMethods,
    state,
    stops,
    target
  })
  const markerCalls = buildSliceWalletAccountTargetMarkerCalls({
    account,
    targetHash,
    version: target.version
  })
  // Set once: a chain that carries them takes its missing steps without.
  const last = marked ? [...own] : [...own, ...markerCalls]
  if (!Number.isInteger(limit) || last.length > limit)
    throw new Error("The passkey's own calls and the markers exceed a batch.")
  const calls = steps.flat()
  const shape = { calls, marked, markers: markerCalls }
  // One batch: the steps, the passkey's own calls and the markers together.
  if (calls.length + last.length <= limit)
    return {
      ...shape,
      final: true,
      operations: calls.length + last.length === 0 ? [] : [[...calls, ...last]]
    }
  // More than one batch holds: the steps alone, as plain changes. The
  // markers come from a later read, which shows the steps applied.
  const operations: SliceWalletAccountTargetCall[][] = []
  for (const step of steps) {
    if (step.length > limit) throw new Error("A step exceeds one batch.")
    const current = operations.at(-1)
    if (current !== undefined && current.length + step.length <= limit)
      current.push(...step)
    else operations.push([...step])
  }
  return { ...shape, final: false, operations }
}

/**
 * What one change is from the settings it starts from (`previous`: the
 * stored target's, or the creation's for an account's first target) to
 * `next`, as calls that are the same on every chain: each added owner's
 * `addOwner`, each removed owner's `removeOwner`, and where the recovery
 * method differs the previous one's uninstall and the next one's install.
 * The calls a catch-up copy makes, between moving the chain-bound rotation
 * key on and the markers (`buildSliceWalletAccountChangeCopyCalls`).
 */
export const getSliceWalletAccountTargetChangeCalls = ({
  account,
  chainId,
  factoryVersion,
  next,
  previous
}: {
  account: Address
  /** Any chain of the account's: the modules are at one address on all. */
  chainId: number
  factoryVersion?: string
  next: Settings
  previous: Settings
}): SliceWalletAccountTargetCall[] => {
  // In ascending owner id, whatever order the settings list them in: the
  // same change is the same calls.
  const before = new Set(previous.owners.map(ownerIdOf))
  const after = new Set(next.owners.map(ownerIdOf))
  const calls = [
    ...[...after]
      .filter((owner) => !before.has(owner))
      .sort()
      .map((owner) => ownerCall("addOwner", owner)),
    ...[...before]
      .filter((owner) => !after.has(owner))
      .sort()
      .map((owner) => ownerCall("removeOwner", owner))
  ]
  const from = previous.recovery?.permissionId.toLowerCase() ?? null
  const to = next.recovery?.permissionId.toLowerCase() ?? null
  if (from !== to) {
    if (previous.recovery !== null)
      calls.push(
        ...encodeKernelPermissionUninstallCalls(
          account,
          recoveryPermissionOf({
            chainId,
            factoryVersion,
            method: previous.recovery
          })
        )
      )
    if (next.recovery !== null)
      calls.push(
        recoveryInstallOf(
          account,
          recoveryPermissionOf({
            chainId,
            factoryVersion,
            method: next.recovery
          })
        )
      )
  }
  return calls
}

/**
 * A catch-up copy's calls, the same on every chain: the account's
 * `EntryPoint.incrementNonce` of its chain-bound rotation key (so an
 * operation built from a chain's state before the copy ran there never runs
 * after it), the change itself (`getSliceWalletAccountTargetChangeCalls`),
 * and `next`'s two markers.
 */
export const buildSliceWalletAccountChangeCopyCalls = ({
  chainId,
  factoryVersion,
  next,
  previous
}: {
  chainId: number
  factoryVersion?: string
  next: SliceWalletAccountTarget
  previous: Settings
}): SliceWalletAccountTargetCall[] => {
  const target = parseSliceWalletAccountTarget(next)
  return [
    {
      data: encodeFunctionData({
        abi: entryPoint09Abi,
        args: [sliceWalletChainRotationNonceKey],
        functionName: "incrementNonce"
      }),
      to: entryPoint09Address,
      value: 0n
    },
    ...getSliceWalletAccountTargetChangeCalls({
      account: target.account,
      chainId,
      ...(factoryVersion === undefined ? {} : { factoryVersion }),
      next: target,
      previous
    }),
    ...buildSliceWalletAccountTargetMarkerCalls({
      account: target.account,
      targetHash: hashSliceWalletAccountTarget(target),
      version: target.version
    })
  ]
}

/**
 * The target `change` leads to from `current` (the stored target, or null
 * for an account's first, which starts from its `creation`), at the next
 * version. An added passkey becomes an owner; a removed one leaves the
 * owners and joins `removed` at the new version, beside `removed` as the
 * caller trimmed it (`selectSliceWalletAccountTargetRemoved`; the current
 * target's when not given). It throws for an owner added twice, a passkey
 * added back after its removal, a removal of a passkey that is no owner or
 * of the last owner, and a recovery method already in place.
 */
export const applySliceWalletAccountTargetChange = ({
  account,
  change,
  creation,
  current,
  removed
}: {
  account: Address
  change: SliceWalletAccountTargetChange
  creation: SliceWalletAccountTargetCreation
  current: SliceWalletAccountTarget | null
  removed?: SliceWalletAccountTarget["removed"]
}): SliceWalletAccountTarget => {
  const base: SliceWalletAccountTarget =
    current === null
      ? {
          account,
          owners: creation.owners,
          recovery: creation.recovery,
          removed: [],
          version: 0
        }
      : parseSliceWalletAccountTarget(current)
  const version = base.version + 1
  const kept = removed ?? base.removed
  const next = (() => {
    switch (change.kind) {
      case "add": {
        if (base.owners.some((owner) => samePasskey(owner, change.passkey)))
          throw new Error("The passkey is an owner already.")
        if (base.removed.some((entry) => samePasskey(entry, change.passkey)))
          throw new Error("A removed passkey is never added back.")
        return {
          ...base,
          owners: [...base.owners, change.passkey],
          removed: kept
        }
      }
      case "remove": {
        const owners = base.owners.filter(
          (owner) => !samePasskey(owner, change.passkey)
        )
        if (owners.length === base.owners.length)
          throw new Error("The passkey is no owner.")
        if (owners.length === 0)
          throw new Error("The last passkey can't be removed.")
        return {
          ...base,
          owners,
          removed: [
            ...kept,
            {
              credentialIdHash: change.passkey.credentialIdHash,
              publicKey: change.passkey.publicKey,
              version
            }
          ]
        }
      }
      case "recovery": {
        if (
          (change.recovery?.permissionId.toLowerCase() ?? null) ===
          (base.recovery?.permissionId.toLowerCase() ?? null)
        )
          throw new Error("The recovery method is in place already.")
        return { ...base, recovery: change.recovery, removed: kept }
      }
    }
  })()
  return parseSliceWalletAccountTarget({ ...next, account, version })
}
