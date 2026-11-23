import { type Address, type Hex, isAddressEqual } from "viem"
import {
  hashSliceWalletAccountTarget,
  parseSliceWalletAccountTarget,
  sliceWalletAccountTargetRemovedLimit,
  verifySliceWalletAccountTargetProof
} from "./protocol/accountTarget"
import {
  getSliceWalletAccountTargetKey,
  sliceWalletAccountTargetVersionKey
} from "./protocol/accountTargetMarkers"
import {
  type SliceWalletAccountTarget,
  type SliceWalletAccountTargetRecovery,
  type SliceWalletAccountTargetRemoved,
  type SliceWalletAccountTargetRow,
  type SliceWalletAccountTargetSigner,
  type SliceWalletRegisteredRootCredential,
  sliceWalletKernelAddresses
} from "./protocol/index"
import {
  getKernelValidatorValidationId,
  splitKernelNonce
} from "./protocol/kernel"
import { getSliceWalletP256SignerId } from "./protocol/p256Server"
import {
  sliceWalletChainRotationNonceKey,
  sliceWalletReplayableRotationNonceKey
} from "./protocol/rotationNonce"
import {
  getSliceWalletRootInstallHash,
  sliceWalletRootCreationSalt
} from "./protocol/weightedRoot"
import { getSliceWalletRecoveryNonceKey } from "./recovery"
import type {
  SliceWalletAccountTargetAction,
  SliceWalletAccountTargetChain,
  SliceWalletAccountTargetCreation,
  SliceWalletAccountTargetMarkers
} from "./types/accountTarget"
import type { SliceWalletRecoveryStopRequest } from "./types/recoveryStop"
import type {
  SliceWalletAccountChangeScope,
  SliceWalletAccountStateWithoutDigest
} from "./types/rotation"

/**
 * The most recovery methods one read asks about: the target's, the
 * creation's and what an index reports live. It bounds the read.
 */
export const sliceWalletAccountTargetRecoveryMethodLimit = 8

const rootValidatorValidationId = getKernelValidatorValidationId(
  sliceWalletKernelAddresses.weightedValidator
)

const sorted = <Value extends bigint | string>(values: Iterable<Value>) =>
  [...new Set(values)].sort((left, right) =>
    left < right ? -1 : left > right ? 1 : 0
  )

const uncovered = (what: string): never => {
  throw new Error(
    `The account's state was read without ${what}: read it through getSliceWalletAccountTargetScope.`
  )
}

const ownerIdOf = ({ publicKey }: { publicKey: Hex }) =>
  getSliceWalletP256SignerId(publicKey).toLowerCase() as Address

/**
 * What one read of a chain must cover to apply a target there: the scope
 * `readSliceWalletAccountState` takes, so the markers and everything the
 * target touches come from the single request an account change already
 * makes of each chain.
 *
 * - The target's markers (the version, and `target`'s own key), Kernel's
 *   floor, and the marker of every other target of `targetHashes` (the
 *   current row's, while its successor is prepared).
 * - The owner slot of every passkey the target names, as an owner or as
 *   removed, and of each of `passkeys` (the acting one, the row's signer,
 *   the creation's owners), and both rotation keys.
 * - The target's recovery method and every other one of `recoveryMethods`
 *   (the account's creation's, an index's live ones): nothing lists a
 *   Kernel account's permissions, so a method not named here goes unseen.
 * - The EntryPoint key of each request of `stops` (requests ended by stored
 *   stops the caller verified; whether a chain takes one is asked of that
 *   chain, see `buildSliceWalletAccountTargetCalls`), and whether each of
 *   `proposals` (the pending ones an index knows) can still be cancelled.
 *
 * At most 8 recovery methods and 8 proposals, and 16 owners and 16 removed
 * passkeys by the target's own bounds, so the read stays within one request
 * whatever the account went through.
 */
export const getSliceWalletAccountTargetScope = ({
  passkeys = [],
  proposals = [],
  recoveryMethods = [],
  stops = [],
  target,
  targetHashes = []
}: {
  passkeys?: readonly SliceWalletRegisteredRootCredential[]
  proposals?: SliceWalletAccountChangeScope["proposals"]
  recoveryMethods?: readonly SliceWalletAccountTargetRecovery[]
  stops?: readonly SliceWalletRecoveryStopRequest[]
  target: SliceWalletAccountTarget
  targetHashes?: readonly Hex[]
}): SliceWalletAccountChangeScope => {
  const { owners, recovery, removed } = parseSliceWalletAccountTarget(target)
  const methods = [...(recovery === null ? [] : [recovery]), ...recoveryMethods]
  if (
    new Set(methods.map(({ permissionId }) => permissionId.toLowerCase()))
      .size > sliceWalletAccountTargetRecoveryMethodLimit ||
    proposals.length > sliceWalletAccountTargetRecoveryMethodLimit ||
    stops.length > sliceWalletAccountTargetRecoveryMethodLimit
  )
    throw new Error(
      `One read covers at most ${sliceWalletAccountTargetRecoveryMethodLimit} recovery methods, and as many proposals and stopped requests.`
    )
  return {
    guardians: [],
    installNonceKeys: sorted([
      sliceWalletAccountTargetVersionKey,
      getSliceWalletAccountTargetKey(hashSliceWalletAccountTarget(target)),
      ...targetHashes.map(getSliceWalletAccountTargetKey)
    ]),
    keys: sorted([
      sliceWalletChainRotationNonceKey,
      sliceWalletReplayableRotationNonceKey,
      ...stops.map(getSliceWalletRecoveryNonceKey),
      ...proposals.map(({ nonce }) => splitKernelNonce(nonce).key)
    ]),
    owners: sorted([...owners, ...removed, ...passkeys].map(ownerIdOf)),
    permissionIds: sorted(
      methods.map(({ permissionId }) => permissionId.toLowerCase() as Hex)
    ),
    proposals: proposals.map(({ callData, nonce, permissionId }) => ({
      callData,
      nonce,
      permissionId: permissionId.toLowerCase() as Hex
    }))
  }
}

/**
 * The account's target as a chain records it, from a state read through a
 * scope that names the markers (`getSliceWalletAccountTargetScope`): the
 * version it holds, Kernel's floor, and whether it holds exactly the target
 * with `targetHash` (null to ask about none).
 */
export const getSliceWalletAccountTargetMarkers = ({
  state,
  targetHash
}: {
  state: SliceWalletAccountStateWithoutDigest
  targetHash: Hex | null
}): SliceWalletAccountTargetMarkers => {
  const version = state.installNonces.get(sliceWalletAccountTargetVersionKey)
  const held =
    targetHash === null
      ? null
      : state.installNonces.get(getSliceWalletAccountTargetKey(targetHash))
  if (
    state.installNonceFloor === null ||
    version === undefined ||
    held === undefined
  )
    return uncovered("the target's markers")
  return {
    floor: state.installNonceFloor,
    holdsTarget: held === null ? null : held === 1n,
    version
  }
}

/**
 * Whether a chain shows the stored target (`target`, null where none is
 * stored) behind the one the account holds there: the chain holds a later
 * version, or the same version with another target. Only an operation the
 * account signed raises a chain's version, so a stored target short of it
 * was rolled back or withheld, and a change built on it would drop what the
 * later one holds, such as a removal the chains it missed still need. A
 * chain without the account shows nothing. The state covers the target's
 * markers (`getSliceWalletAccountTargetScope`).
 */
export const isSliceWalletAccountTargetBehindChain = ({
  state,
  target
}: {
  state: SliceWalletAccountStateWithoutDigest
  target: SliceWalletAccountTarget | null
}) => {
  if (!state.deployed) return false
  const { holdsTarget, version } = getSliceWalletAccountTargetMarkers({
    state,
    targetHash: target === null ? null : hashSliceWalletAccountTarget(target)
  })
  const stored = BigInt(target?.version ?? 0)
  return version > stored || (version === stored && holdsTarget === false)
}

/**
 * The root a chain holds, from its state: where the account has no code,
 * its `creation`'s owners under the creation's install hash (null without
 * a creation); where Kernel's root is not WeightedValidator, none. `owners`
 * are the owner ids the read named and found holding weight; `complete`
 * whether they are all the root holds.
 */
export const getSliceWalletAccountTargetRoot = ({
  creation,
  state
}: {
  creation: SliceWalletAccountTargetCreation | undefined
  state: SliceWalletAccountStateWithoutDigest
}): {
  complete: boolean
  installHash: Hex
  owners: readonly Address[]
} | null => {
  if (!state.deployed)
    return creation === undefined
      ? null
      : {
          complete: true,
          installHash: getSliceWalletRootInstallHash({
            owners: creation.owners,
            salt: sliceWalletRootCreationSalt
          }),
          owners: creation.owners.map(ownerIdOf)
        }
  if (state.root.validationId?.toLowerCase() !== rootValidatorValidationId)
    return null
  const { installHash, owners, totalWeight } = state.root
  // Every owner holds weight 1 (`addOwner` is only ever asked for 1), so
  // the total weight counts them.
  return {
    complete: owners.length === totalWeight,
    installHash,
    owners: owners.map((owner) => owner.toLowerCase() as Address)
  }
}

/** A passkey asked about on one chain's root, and the install it signed under. */
type OwnerQuestion = {
  creation: SliceWalletAccountTargetCreation | undefined
  credential: SliceWalletRegisteredRootCredential
  installHash?: Hex
  state: SliceWalletAccountStateWithoutDigest
}

/**
 * Whether the root the chain holds (`getSliceWalletAccountTargetRoot`)
 * holds `credential` as an owner, with its weight, and, with
 * `installHash`, under that install: the passkey is on the account there,
 * whatever the threshold. Whether its approval counts there alone is
 * `hasSliceWalletAccountTargetAuthority`'s to say. The state must name the
 * passkey (`getSliceWalletAccountTargetScope`).
 */
export const isSliceWalletAccountTargetOwner = ({
  creation,
  credential,
  installHash,
  state
}: OwnerQuestion) => {
  const root = getSliceWalletAccountTargetRoot({ creation, state })
  if (root === null) return false
  return (
    root.owners.includes(ownerIdOf(credential)) &&
    (installHash === undefined ||
      root.installHash.toLowerCase() === installHash.toLowerCase())
  )
}

/**
 * Whether `credential` is an owner of the root the chain holds whose weight
 * alone reaches the threshold (`isSliceWalletAccountTargetOwner`), and,
 * with `installHash`, under that install: only then does its approval
 * signed under it count there. Every owner holds weight 1, so a deployed
 * root's threshold must be 1; a creation's is.
 */
export const hasSliceWalletAccountTargetAuthority = (question: OwnerQuestion) =>
  (!question.state.deployed || question.state.root.threshold <= 1) &&
  isSliceWalletAccountTargetOwner(question)

/** Whether a chain holds a recovery method: Slice's two policies and signer. */
export const holdsSliceWalletRecoveryMethod = (
  state: SliceWalletAccountStateWithoutDigest,
  permissionId: string
) => {
  const permission =
    state.permissions.get(permissionId.toLowerCase()) ??
    uncovered("a recovery method")
  const [callPolicy, timelockPolicy, ...otherPolicies] = permission.policies
  return (
    permission.installed &&
    callPolicy !== undefined &&
    timelockPolicy !== undefined &&
    otherPolicies.length === 0 &&
    isAddressEqual(callPolicy, sliceWalletKernelAddresses.scopedCallPolicy) &&
    isAddressEqual(timelockPolicy, sliceWalletKernelAddresses.timelockPolicy) &&
    isAddressEqual(permission.signer, sliceWalletKernelAddresses.weightedSigner)
  )
}

/**
 * The settings a target names, as one chain holds them now: the owner ids
 * its root holds among those the read named, and which of
 * `recoveryMethods` it holds. Where the account has no code, they are the
 * `creation`'s. An account's first target is built from them. A method
 * nobody names is not seen. The state must cover every method named.
 */
export const getSliceWalletAccountTargetSettings = ({
  creation,
  recoveryMethods,
  state
}: {
  /** How the account is created: its settings where it has no code. */
  creation?: SliceWalletAccountTargetCreation
  recoveryMethods: readonly SliceWalletAccountTargetRecovery[]
  state: SliceWalletAccountStateWithoutDigest
}): {
  owners: readonly Address[]
  recovery: readonly SliceWalletAccountTargetRecovery[]
} => {
  const named = [
    ...new Map(
      recoveryMethods.map((method) => [
        method.permissionId.toLowerCase(),
        method
      ])
    ).values()
  ]
  return {
    owners: getSliceWalletAccountTargetRoot({ creation, state })?.owners ?? [],
    recovery: state.deployed
      ? named.filter(({ permissionId }) =>
          holdsSliceWalletRecoveryMethod(state, permissionId)
        )
      : creation?.recovery == null
        ? []
        : [creation.recovery]
  }
}

/**
 * Whether a chain is in line with `target`: the same bounded read shows
 * every field applied. Its root holds exactly the target's owners, no
 * other; it holds the target's recovery method and none of the others
 * named. With null, there is no target to be behind.
 *
 * The chain's state says so, and only the state. The markers do not: they
 * bind a signature to a target and keep an older row from being applied,
 * and anyone can set them on a chain by sending it another chain's batch.
 * This is the one place that decides it, for the rule
 * (`resolveSliceWalletAccountTargetAction`) and for a passkey that reports
 * where a chain stands before and after a change.
 *
 * Where the account has no code it stands as its `creation` says; without
 * it nothing tells, and the answer is false. `recoveryMethods` are the
 * methods the chain may hold besides the target's.
 */
export const holdsSliceWalletAccountTarget = ({
  creation,
  recoveryMethods = [],
  state,
  target
}: {
  creation?: SliceWalletAccountTargetCreation
  recoveryMethods?: readonly SliceWalletAccountTargetRecovery[]
  state: SliceWalletAccountStateWithoutDigest
  target: SliceWalletAccountTarget | null
}) => {
  if (target === null) return true
  const parsed = parseSliceWalletAccountTarget(target)
  const root = getSliceWalletAccountTargetRoot({ creation, state })
  if (
    root === null ||
    !root.complete ||
    root.owners.length !== parsed.owners.length ||
    !parsed.owners.every((owner) => root.owners.includes(ownerIdOf(owner)))
  )
    return false
  const wanted = parsed.recovery?.permissionId.toLowerCase() ?? null
  const held = getSliceWalletAccountTargetSettings({
    ...(creation === undefined ? {} : { creation }),
    recoveryMethods: [
      ...(parsed.recovery === null ? [] : [parsed.recovery]),
      ...recoveryMethods
    ],
    state
  }).recovery.map(({ permissionId }) => permissionId.toLowerCase())
  return (
    held.every((permissionId) => permissionId === wanted) &&
    (wanted === null || held.includes(wanted))
  )
}

/**
 * The part of the rule that is read from the chain, for a target whose
 * signature is already settled: the passkey `acting`, about to send an
 * operation on the chain `state` was read from, applies `target` there
 * when all of these hold, checked in this order:
 *
 * 1. Kernel's floor is 0 there (under a raised floor the version read
 *    cannot be trusted);
 * 2. the chain's version marker is not above the target's: a row below it
 *    is stale and never applied. At the target's own version the chain
 *    must be marked with exactly this target, and its settings must not
 *    all be applied yet (`holdsSliceWalletAccountTarget`): the missing
 *    steps are then sent with no markers (`marked`), since setting them
 *    again would revert the batch;
 * 3. `signer`, when given, is an owner of the chain's root whose weight
 *    alone reaches the threshold, under the install hash it signed under
 *    (`hasSliceWalletAccountTargetAuthority`);
 * 4. so is `acting`.
 *
 * A passkey that writes a new target asks this of each chain with no
 * `signer`: it is the signer.
 */
export const resolveSliceWalletAccountTargetOnChain = ({
  acting,
  creation,
  recoveryMethods = [],
  signer,
  state,
  target: given
}: {
  acting: SliceWalletRegisteredRootCredential
  /** How the account is created, to read a chain without code. */
  creation?: SliceWalletAccountTargetCreation
  recoveryMethods?: readonly SliceWalletAccountTargetRecovery[]
  /** The passkey that signed the target, when it is not `acting`'s own. */
  signer?: SliceWalletAccountTargetSigner
  state: SliceWalletAccountStateWithoutDigest
  target: SliceWalletAccountTarget
}): SliceWalletAccountTargetAction => {
  const target = parseSliceWalletAccountTarget(given)
  const markers = getSliceWalletAccountTargetMarkers({
    state,
    targetHash: null
  })
  if (markers.floor !== 0n) return { apply: false, reason: "floor_raised" }
  const version = BigInt(target.version)
  const marked = version === markers.version
  // The target's own key is read only where the version is its own: a
  // chain below it cannot hold it.
  if (
    version < markers.version ||
    (marked &&
      getSliceWalletAccountTargetMarkers({
        state,
        targetHash: hashSliceWalletAccountTarget(target)
      }).holdsTarget !== true)
  )
    return { apply: false, inLine: false, reason: "not_above_version" }
  if (
    marked &&
    holdsSliceWalletAccountTarget({
      ...(creation === undefined ? {} : { creation }),
      recoveryMethods,
      state,
      target
    })
  )
    return { apply: false, inLine: true, reason: "not_above_version" }
  if (
    signer !== undefined &&
    !hasSliceWalletAccountTargetAuthority({
      creation,
      credential: signer,
      installHash: signer.installHash,
      state
    })
  )
    return { apply: false, reason: "signer_without_authority" }
  if (
    !hasSliceWalletAccountTargetAuthority({
      creation,
      credential: acting,
      state
    })
  )
    return { apply: false, reason: "acting_without_authority" }
  return { apply: true, marked }
}

/**
 * Whether the passkey `acting`, about to send an operation on the chain
 * `state` was read from, applies the target `row` to it
 * (`SliceWalletAccountTargetAction`): the row's proof shows its signer
 * signed the target, with no chain read
 * (`verifySliceWalletAccountTargetProof`), and the chain says yes
 * (`resolveSliceWalletAccountTargetOnChain`, with the row's signer).
 *
 * Authority is read from the chain's state, never from the row: a target a
 * passkey signed reaches no chain where that passkey is no owner. So is
 * whether the chain is in line: the markers bind the signature to the
 * target and keep an older row out, and say nothing of the settings.
 * `state` must cover the row's target, its signer and `acting`
 * (`getSliceWalletAccountTargetScope`).
 */
export const resolveSliceWalletAccountTargetAction = ({
  acting,
  creation,
  idOrigin,
  recoveryMethods,
  row,
  state
}: {
  acting: SliceWalletRegisteredRootCredential
  /** How the account is created, to read a chain without code. */
  creation?: SliceWalletAccountTargetCreation
  idOrigin: string
  /** The methods the chain may hold besides the target's. */
  recoveryMethods?: readonly SliceWalletAccountTargetRecovery[]
  row: SliceWalletAccountTargetRow
  state: SliceWalletAccountStateWithoutDigest
}): SliceWalletAccountTargetAction => {
  if (!verifySliceWalletAccountTargetProof({ idOrigin, ...row }))
    return { apply: false, reason: "proof_invalid" }
  return resolveSliceWalletAccountTargetOnChain({
    acting,
    ...(creation === undefined ? {} : { creation }),
    ...(recoveryMethods === undefined ? {} : { recoveryMethods }),
    signer: row.proof.signer,
    state,
    target: row.target
  })
}

/**
 * Keeps a removed passkey until no home chain holds it as an owner of its
 * root. Missing reads and chains without the account keep the entry. Past
 * sixteen entries, drop the oldest entries that only chains without the
 * account hold back. The current write keeps its own removals, even when
 * every chain already applied them.
 *
 * Every state covers every entry (`getSliceWalletAccountTargetScope`). If
 * more than sixteen still remain, `heldBy` names the chains still needing
 * them that have the account or could not be read.
 */
export const selectSliceWalletAccountTargetRemoved = ({
  chains,
  removed,
  retainingVersion
}: {
  chains: readonly SliceWalletAccountTargetChain[]
  removed: readonly SliceWalletAccountTargetRemoved[]
  /** The change being written keeps its removals even before any chain has work. */
  retainingVersion?: number
}):
  | { removed: readonly SliceWalletAccountTargetRemoved[] }
  | { heldBy: readonly number[] } => {
  const entries = removed
    .map((entry) => ({
      entry,
      needing: chains.filter(
        ({ state }) =>
          state === null ||
          !state.deployed ||
          isSliceWalletAccountTargetOwner({
            creation: undefined,
            credential: entry,
            state
          })
      )
    }))
    .filter(
      ({ entry, needing }) =>
        needing.length > 0 || entry.version === retainingVersion
    )
  const heldBy = (needing: readonly SliceWalletAccountTargetChain[]) =>
    needing
      .filter(({ state }) => state === null || state.deployed)
      .map(({ chainId }) => chainId)
  const droppable = entries
    .filter(
      ({ entry, needing }) =>
        entry.version !== retainingVersion && heldBy(needing).length === 0
    )
    .sort((left, right) => left.entry.version - right.entry.version)
  const excess = entries.length - sliceWalletAccountTargetRemovedLimit
  if (excess > droppable.length)
    return {
      heldBy: [
        ...new Set(entries.flatMap(({ needing }) => heldBy(needing)))
      ].sort((left, right) => left - right)
    }
  const dropped = new Set(droppable.slice(0, Math.max(0, excess)))
  return {
    removed: entries
      .filter((candidate) => !dropped.has(candidate))
      .map(({ entry }) => entry)
  }
}
