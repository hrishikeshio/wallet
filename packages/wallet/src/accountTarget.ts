import {
  type Address,
  concat,
  type Hex,
  isAddressEqual,
  numberToHex,
  toHex
} from "viem"
import { verifySliceWalletDeviceApproval } from "./deviceApproval"
import {
  hashSliceWalletAccountTarget,
  parseSliceWalletAccountTarget,
  parseSliceWalletAccountTargetRecovery,
  sliceWalletAccountTargetRemovedLimit,
  verifySliceWalletAccountTargetProof
} from "./protocol/accountTarget"
import {
  buildSliceWalletAccountTargetMarkerCalls,
  getSliceWalletAccountTargetKey,
  sliceWalletAccountTargetVersionKey
} from "./protocol/accountTargetMarkers"
import {
  encodeSliceWalletDeviceApprovalBurnCall,
  getSliceWalletDeviceInstallNonceKey,
  getSliceWalletDevicePermissionData,
  getSliceWalletDevicePermissionId
} from "./protocol/devicePermission"
import { maxAcceptedSliceCallsPerBatch } from "./protocol/execution/utils/sliceUserOperationLimits"
import {
  createRecoveryPermission,
  getSliceWalletRecoveryPermissionGeneration,
  type SliceWalletAccountTarget,
  type SliceWalletAccountTargetCall,
  type SliceWalletAccountTargetRecovery,
  type SliceWalletAccountTargetRemoved,
  type SliceWalletAccountTargetRow,
  type SliceWalletRegisteredRootCredential,
  sliceWalletKernelAddresses
} from "./protocol/index"
import {
  encodeKernelInstallPackagesCall,
  encodeKernelPermissionUninstallCalls,
  getKernelPermissionInstalls,
  getKernelReplayableRootNonceKey,
  kernelValidationType,
  splitKernelNonce
} from "./protocol/kernel"
import {
  buildRecoveryCancelCall,
  buildRecoveryRequestBurnCalls,
  buildRecoveryRotationCalls,
  getSliceWalletRecoveryNonceKey
} from "./recovery"
import { getSliceWalletRotationNonceKey } from "./rotation/operation"
import type {
  SliceWalletAccountTargetAction,
  SliceWalletAccountTargetAuthority,
  SliceWalletAccountTargetCalls,
  SliceWalletAccountTargetChain,
  SliceWalletAccountTargetCreation,
  SliceWalletAccountTargetMarkers,
  SliceWalletAccountTargetPasskey
} from "./types/accountTarget"
import type { SliceWalletDeviceApproval } from "./types/device"
import type {
  SliceWalletAccountChangeScope,
  SliceWalletAccountState
} from "./types/rotation"

/**
 * The most recovery methods one read asks about: the target's, the
 * creation's and what an index reports live. It bounds the read.
 */
export const sliceWalletAccountTargetRecoveryMethodLimit = 8

const rootValidatorValidationId = concat([
  toHex(kernelValidationType.validator, { size: 1 }),
  sliceWalletKernelAddresses.webAuthnRootValidator
]).toLowerCase()

const sameHex = (left: Hex, right: Hex) =>
  left.toLowerCase() === right.toLowerCase()

const uncovered = (what: string): never => {
  throw new Error(
    `The account's state was read without ${what}: read it through getSliceWalletAccountTargetScope.`
  )
}

const devicePermissionIdOf = ({
  credentialIdHash
}: {
  credentialIdHash: Hex
}) => getSliceWalletDevicePermissionId(credentialIdHash).toLowerCase() as Hex

const sorted = <Value extends bigint | string>(values: Iterable<Value>) =>
  [...new Set(values)].sort((left, right) =>
    left < right ? -1 : left > right ? 1 : 0
  )

/**
 * What one read of a chain must cover to apply a target there: the scope
 * `readSliceWalletAccountState` takes, so the markers and everything the
 * target touches come from the single request an account change already
 * makes of each chain.
 *
 * - The target's markers (the version, and `target`'s own key), Kernel's
 *   floor, and the marker of every other target of `targetHashes` (the
 *   current row's, while its successor is prepared).
 * - Each of `passkeys` (the acting one, the row's signer): its device
 *   permission, the key of each approval it holds and its own EntryPoint key
 *   for a change signed once for every chain.
 * - Each removed passkey's device permission and approval key, and the
 *   target root's own device permission.
 * - The target's recovery method and every other one of `recoveryMethods`
 *   (the account's creation's, an index's live ones): nothing lists a
 *   Kernel account's permissions, so a method not named here goes unseen.
 * - Each stopped request's EntryPoint key, and whether each of `proposals`
 *   (the pending ones an index knows) can still be cancelled.
 *
 * At most 8 recovery methods and 8 proposals, so the read stays within one
 * request whatever the account went through.
 */
export const getSliceWalletAccountTargetScope = ({
  passkeys = [],
  proposals = [],
  recoveryMethods = [],
  target,
  targetHashes = []
}: {
  passkeys?: readonly SliceWalletAccountTargetPasskey[]
  proposals?: SliceWalletAccountChangeScope["proposals"]
  recoveryMethods?: readonly SliceWalletAccountTargetRecovery[]
  target: SliceWalletAccountTarget
  targetHashes?: readonly Hex[]
}): SliceWalletAccountChangeScope => {
  const { recovery, removed, root, stopped } =
    parseSliceWalletAccountTarget(target)
  const methods = [...(recovery === null ? [] : [recovery]), ...recoveryMethods]
  if (
    new Set(methods.map(({ permissionId }) => permissionId.toLowerCase()))
      .size > sliceWalletAccountTargetRecoveryMethodLimit ||
    proposals.length > sliceWalletAccountTargetRecoveryMethodLimit
  )
    throw new Error(
      `One read covers at most ${sliceWalletAccountTargetRecoveryMethodLimit} recovery methods and as many proposals.`
    )
  const devices = sorted([
    ...passkeys.map(({ credential }) => devicePermissionIdOf(credential)),
    ...removed.map(devicePermissionIdOf),
    devicePermissionIdOf(root)
  ])
  const recoveries = sorted(
    methods.map(({ permissionId }) => permissionId.toLowerCase() as Hex)
  )
  // An id of both kinds (four bytes can collide) has both kinds' views read.
  const both = new Set(devices.filter((id) => recoveries.includes(id)))
  return {
    devicePermissionIds: devices.filter((id) => !both.has(id)),
    guardians: [],
    installNonceKeys: sorted([
      sliceWalletAccountTargetVersionKey,
      getSliceWalletAccountTargetKey(hashSliceWalletAccountTarget(target)),
      ...targetHashes.map(getSliceWalletAccountTargetKey),
      ...removed.map(({ approvalIndex, credentialIdHash }) =>
        getSliceWalletDeviceInstallNonceKey({
          approvalIndex,
          permissionId: devicePermissionIdOf({ credentialIdHash })
        })
      ),
      ...passkeys.flatMap(({ approvals = [], credential }) =>
        approvals.map(({ index }) =>
          getSliceWalletDeviceInstallNonceKey({
            approvalIndex: index,
            permissionId: devicePermissionIdOf(credential)
          })
        )
      )
    ]),
    keys: sorted([
      getKernelReplayableRootNonceKey(),
      ...passkeys.map(({ credential }) =>
        getSliceWalletRotationNonceKey({
          kind: "permission",
          permissionId: devicePermissionIdOf(credential)
        })
      ),
      ...stopped.map(({ permissionId, requestKey }) =>
        getSliceWalletRecoveryNonceKey({
          permissionId,
          requestKey: BigInt(requestKey)
        })
      ),
      ...proposals.map(({ nonce }) => splitKernelNonce(nonce).key)
    ]),
    permissionIds: sorted([...devices, ...recoveries]),
    proposals: proposals.map(({ callData, nonce, permissionId }) => ({
      callData,
      nonce,
      permissionId: permissionId.toLowerCase() as Hex
    })),
    recoveryPermissionIds: recoveries.filter((id) => !both.has(id))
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
  state: SliceWalletAccountState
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

/** The passkey the chain's root validator keeps, as an uncompressed key. */
const rootKeyOf = (
  state: SliceWalletAccountState,
  creationRoot: SliceWalletRegisteredRootCredential | undefined
): Hex | null => {
  // Where the account has no code, its root is the one it is created with.
  if (!state.deployed) return creationRoot?.publicKey ?? null
  const { publicKey, validationId } = state.root
  return validationId?.toLowerCase() === rootValidatorValidationId &&
    publicKey !== null
    ? concat([
        "0x04",
        numberToHex(publicKey.x, { size: 32 }),
        numberToHex(publicKey.y, { size: 32 })
      ])
    : null
}

/**
 * The device permission the chain holds under a passkey's id, rebuilt from
 * the key its signer keeps there, or null when it holds none: SudoPolicy
 * alone and WebAuthnSigner, as a device is installed.
 */
const heldDeviceOf = (
  state: SliceWalletAccountState,
  credentialIdHash: Hex
) => {
  if (!state.deployed) return null
  const permission =
    state.permissions.get(devicePermissionIdOf({ credentialIdHash })) ??
    uncovered("a passkey's device permission")
  const [policy, ...otherPolicies] = permission.policies
  if (
    !permission.installed ||
    permission.publicKey === null ||
    policy === undefined ||
    otherPolicies.length > 0 ||
    !isAddressEqual(policy, sliceWalletKernelAddresses.sudoPolicy) ||
    !isAddressEqual(
      permission.signer,
      sliceWalletKernelAddresses.webAuthnSigner
    )
  )
    return null
  const publicKey = concat([
    "0x04",
    numberToHex(permission.publicKey.x, { size: 32 }),
    numberToHex(permission.publicKey.y, { size: 32 })
  ])
  return {
    permission: getSliceWalletDevicePermissionData({
      credentialIdHash,
      publicKey
    }),
    publicKey
  }
}

/** Kernel's next sequence on an install-nonce key the state must cover. */
const installSequenceOf = (state: SliceWalletAccountState, key: bigint) =>
  state.installNonces.get(key) ?? uncovered("a device approval's key")

/**
 * How a passkey holds the account on the chain `state` was read from
 * (`SliceWalletAccountTargetAuthority`), from that state alone:
 *
 * - `root` when it is the key the chain's root validator keeps, or, where
 *   the account has no code, the root it is created with (`creationRoot`);
 * - `device` when the chain holds it as a device;
 * - `approved` when one of `approvals` is that chain's root's signature of
 *   this passkey for this account (`verifySliceWalletDeviceApproval`) and
 *   its key is unused there;
 * - null otherwise.
 *
 * Nothing a registry says counts beyond the approvals' own signatures. The
 * state must cover the passkey (`getSliceWalletAccountTargetScope`).
 */
export const getSliceWalletAccountTargetAuthority = ({
  account,
  approvals = [],
  creationRoot,
  credential,
  idOrigin,
  state
}: {
  account: Address
  approvals?: readonly SliceWalletDeviceApproval[]
  creationRoot: SliceWalletRegisteredRootCredential
  credential: SliceWalletRegisteredRootCredential
  idOrigin: string
  state: SliceWalletAccountState
}): SliceWalletAccountTargetAuthority => {
  const rootKey = rootKeyOf(state, creationRoot)
  if (rootKey !== null && sameHex(rootKey, credential.publicKey)) return "root"
  const held = heldDeviceOf(state, credential.credentialIdHash)
  if (held !== null && sameHex(held.publicKey, credential.publicKey))
    return "device"
  const permissionId = devicePermissionIdOf(credential)
  return approvals.some(
    (approval) =>
      rootKey !== null &&
      sameHex(approval.root.publicKey, rootKey) &&
      verifySliceWalletDeviceApproval({
        account,
        approval,
        credential,
        idOrigin,
        rootCredential: approval.root
      }) &&
      // An approval is signed at its key's first sequence: past it (used,
      // burned, or under a raised floor) it installs nothing.
      (state.deployed
        ? installSequenceOf(
            state,
            getSliceWalletDeviceInstallNonceKey({
              approvalIndex: approval.index,
              permissionId
            })
          )
        : 0n) === 0n
  )
    ? "approved"
    : null
}

/**
 * Whether the passkey `acting`, about to send an operation on the chain
 * `state` was read from, applies the target `row` to it
 * (`SliceWalletAccountTargetAction`). All of these must hold, checked in
 * this order:
 *
 * 1. the row's proof shows its signer signed the target, with no chain read
 *    (`verifySliceWalletAccountTargetProof`);
 * 2. Kernel's floor is 0 there, and the target's version is above the
 *    chain's;
 * 3. the row's signer has a say on that chain now
 *    (`getSliceWalletAccountTargetAuthority`, with `signerApprovals` from
 *    its own registry row);
 * 4. so does `acting`.
 *
 * Authority is read from the chain's state, never from the row: a target a
 * passkey signed reaches no chain where that passkey has no power. `state`
 * must cover the row's target, its signer and `acting`
 * (`getSliceWalletAccountTargetScope`).
 */
export const resolveSliceWalletAccountTargetAction = ({
  acting,
  creationRoot,
  idOrigin,
  row,
  signerApprovals = [],
  state
}: {
  acting: SliceWalletAccountTargetPasskey
  /** The root the account is created with: its root where it has no code. */
  creationRoot: SliceWalletRegisteredRootCredential
  idOrigin: string
  row: SliceWalletAccountTargetRow
  signerApprovals?: readonly SliceWalletDeviceApproval[]
  state: SliceWalletAccountState
}): SliceWalletAccountTargetAction => {
  if (!verifySliceWalletAccountTargetProof({ idOrigin, ...row }))
    return { apply: false, reason: "proof_invalid" }
  const target = parseSliceWalletAccountTarget(row.target)
  const markers = getSliceWalletAccountTargetMarkers({
    state,
    targetHash: hashSliceWalletAccountTarget(target)
  })
  if (markers.floor !== 0n) return { apply: false, reason: "floor_raised" }
  const version = BigInt(target.version)
  if (version <= markers.version)
    return {
      apply: false,
      inLine: version === markers.version && markers.holdsTarget === true,
      reason: "not_above_version"
    }
  const authorityOf = ({
    approvals,
    credential
  }: SliceWalletAccountTargetPasskey) =>
    getSliceWalletAccountTargetAuthority({
      account: target.account,
      ...(approvals === undefined ? {} : { approvals }),
      creationRoot,
      credential,
      idOrigin,
      state
    })
  const { signer } = row.proof
  if (
    authorityOf({
      approvals: signerApprovals,
      credential: {
        credentialIdHash: signer.credentialIdHash,
        publicKey: signer.publicKey
      }
    }) === null
  )
    return { apply: false, reason: "signer_without_authority" }
  if (authorityOf(acting) === null)
    return { apply: false, reason: "acting_without_authority" }
  return { apply: true }
}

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

/**
 * The calls that bring one chain to `target`, built from that chain's own
 * state and nothing else, and how to send them. Only what differs is
 * called, in this order:
 *
 * 1. each removed passkey the chain still holds as a device: its
 *    permission's uninstall;
 * 2. each removed passkey's approval key still unused there: its burn;
 * 3. each stopped recovery request not ended there: the cancel of its
 *    proposal where one is pending, and the two burns of its key;
 * 4. the root where it differs: the root validator's `onUninstall` and
 *    `onInstall`; and the root's own device permission where the chain
 *    holds one (a device made the main passkey): its uninstall;
 * 5. the recovery method where it differs: the uninstall of each other
 *    method the chain holds, then the target's install;
 * 6. the passkey's own calls (`own`), then the target's two markers.
 *
 * A removal counts only for a chain below the version that made it: a chain
 * at or above it already took it, and a device it holds since was added
 * again.
 *
 * When that is more than one batch holds (`limit`, the relays' cap), the
 * calls come as several operations in the same order. Calls that must run
 * together (a permission's uninstall, the root's replacement) are never
 * split, and only the last operation carries `own` and the markers: each
 * earlier one is a plain change, so stopping between two leaves the chain
 * behind and never wrong. Build the next one from a new read.
 *
 * Where the account has no code the chain stands as its `creation` says,
 * once the operation that deploys it runs. `recoveryMethods` are the methods
 * a chain that has the account may hold besides the target's (its
 * creation's among them), as the state's scope named them.
 *
 * It throws for a chain that is not behind the target (its version is not
 * below the target's, or its floor is raised: the markers would revert the
 * batch), and for a state that does not cover the target
 * (`getSliceWalletAccountTargetScope`). Whether the target may be applied
 * at all is `resolveSliceWalletAccountTargetAction`'s to say.
 */
export const buildSliceWalletAccountTargetCalls = ({
  chainId,
  creation,
  factoryVersion,
  limit = maxAcceptedSliceCallsPerBatch,
  own = [],
  recoveryMethods = [],
  state,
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
  state: SliceWalletAccountState
  target: SliceWalletAccountTarget
}): SliceWalletAccountTargetCalls => {
  const target = parseSliceWalletAccountTarget(given)
  const { account } = target
  const targetHash = hashSliceWalletAccountTarget(target)
  const markers = getSliceWalletAccountTargetMarkers({ state, targetHash })
  if (markers.floor !== 0n || BigInt(target.version) <= markers.version)
    throw new Error("The chain is not behind this target.")
  if (!state.deployed && creation === undefined)
    throw new Error("A chain without the account needs its creation.")

  /** Calls that run together: a step is never split between operations. */
  const steps: (readonly SliceWalletAccountTargetCall[])[] = []
  const add = (step: readonly SliceWalletAccountTargetCall[]) => {
    if (step.length > 0) steps.push(step)
  }
  const uninstalled = new Set<string>()
  const uninstallDevice = (credentialIdHash: Hex) => {
    const held = heldDeviceOf(state, credentialIdHash)
    if (held === null || uninstalled.has(held.permission.id)) return []
    uninstalled.add(held.permission.id)
    return encodeKernelPermissionUninstallCalls(account, held.permission)
  }

  const removals = target.removed.filter(
    ({ version }) => BigInt(version) > markers.version
  )
  for (const { credentialIdHash } of removals)
    add(uninstallDevice(credentialIdHash))
  for (const { approvalIndex, credentialIdHash } of removals) {
    const permissionId = devicePermissionIdOf({ credentialIdHash })
    const key = getSliceWalletDeviceInstallNonceKey({
      approvalIndex,
      permissionId
    })
    if ((state.deployed ? installSequenceOf(state, key) : 0n) === 0n)
      add([
        encodeSliceWalletDeviceApprovalBurnCall({
          account,
          approvalIndex,
          permissionId
        })
      ])
  }

  for (const { permissionId, requestKey } of target.stopped) {
    const request = { permissionId, requestKey: BigInt(requestKey) }
    const key = getSliceWalletRecoveryNonceKey(request)
    const sequence =
      state.nonces.get(key) ?? uncovered("a stopped request's key")
    add([
      ...state.pendingProposals
        .filter(
          (proposal) =>
            sameHex(proposal.permissionId, permissionId) &&
            splitKernelNonce(proposal.nonce).key === key
        )
        .map((proposal) => buildRecoveryCancelCall({ account, ...proposal })),
      // Past its execution's sequence, neither signed operation can run.
      ...(sequence < 2n ? buildRecoveryRequestBurnCalls(request) : [])
    ])
  }

  const rootKey = rootKeyOf(state, creation?.root)
  if (rootKey === null) throw new Error("The chain's root is not a passkey.")
  add([
    ...(sameHex(rootKey, target.root.publicKey)
      ? []
      : buildRecoveryRotationCalls(target.root, {
          chainId,
          ...(factoryVersion === undefined ? {} : { factoryVersion })
        })),
    ...uninstallDevice(target.root.credentialIdHash)
  ])

  const wanted = target.recovery?.permissionId ?? null
  const methods = new Map(
    [
      ...(target.recovery === null ? [] : [target.recovery]),
      ...recoveryMethods,
      // Where the account has code, its creation's method is one to name.
      ...(state.deployed || creation?.recovery == null
        ? []
        : [creation.recovery])
    ].map((method) => [method.permissionId.toLowerCase(), method])
  )
  const holds = (permissionId: string) => {
    if (!state.deployed)
      return creation?.recovery?.permissionId.toLowerCase() === permissionId
    const permission =
      state.permissions.get(permissionId) ?? uncovered("a recovery method")
    const [callPolicy, timelockPolicy, ...otherPolicies] = permission.policies
    return (
      permission.installed &&
      callPolicy !== undefined &&
      timelockPolicy !== undefined &&
      otherPolicies.length === 0 &&
      isAddressEqual(callPolicy, sliceWalletKernelAddresses.callPolicy) &&
      isAddressEqual(
        timelockPolicy,
        sliceWalletKernelAddresses.timelockPolicy
      ) &&
      isAddressEqual(
        permission.signer,
        sliceWalletKernelAddresses.weightedEcdsaSigner
      )
    )
  }
  for (const [permissionId, method] of methods)
    if (permissionId !== wanted && holds(permissionId))
      add(
        encodeKernelPermissionUninstallCalls(
          account,
          recoveryPermissionOf({ chainId, factoryVersion, method })
        )
      )
  if (target.recovery !== null && wanted !== null && !holds(wanted))
    add([
      {
        data: encodeKernelInstallPackagesCall(
          getKernelPermissionInstalls(
            recoveryPermissionOf({
              chainId,
              factoryVersion,
              method: target.recovery
            })
          )
        ),
        to: account,
        value: 0n
      }
    ])

  const markerCalls = buildSliceWalletAccountTargetMarkerCalls({
    account,
    targetHash,
    version: target.version
  })
  const last = [...own, ...markerCalls]
  if (!Number.isInteger(limit) || last.length > limit)
    throw new Error("The passkey's own calls and the markers exceed a batch.")
  const operations: SliceWalletAccountTargetCall[][] = [[]]
  for (const step of steps) {
    if (step.length > limit) throw new Error("A step exceeds one batch.")
    const current = operations.at(-1)
    if (current !== undefined && current.length + step.length <= limit)
      current.push(...step)
    else operations.push([...step])
  }
  // The last operation also holds the passkey's own calls and the markers.
  const tail = operations.at(-1)
  if (tail !== undefined && tail.length + last.length <= limit)
    tail.push(...last)
  else operations.push(last)
  return {
    calls: steps.flat(),
    markers: markerCalls,
    operations
  }
}

/**
 * The removed passkeys the next target lists, from the current target's and
 * the ones the change adds (`removed`) and every home chain as just read
 * (`chains`). A list that only grew would not be bounded for the account's
 * life:
 *
 * - an entry is dropped once no chain can still need it: every home chain
 *   holds a version at or above the entry's. A chain without the account
 *   holds none, and one that could not be read counts as needing it;
 * - when more than 16 remain, entries that only chains without the account
 *   hold back are dropped, oldest first: nothing can be burned there
 *   anyway;
 * - when the list is still too long, the removal is refused: `heldBy` names
 *   the chains to bring to the target first.
 */
export const selectSliceWalletAccountTargetRemoved = ({
  chains,
  removed
}: {
  chains: readonly SliceWalletAccountTargetChain[]
  removed: readonly SliceWalletAccountTargetRemoved[]
}):
  | { removed: readonly SliceWalletAccountTargetRemoved[] }
  | { heldBy: readonly number[] } => {
  const entries = removed
    .map((entry) => {
      const needing = chains.filter(
        ({ version }) => version === null || version < BigInt(entry.version)
      )
      return {
        entry,
        // Chains that have the account, or could not be read.
        heldBy: needing
          .filter(({ deployed, version }) => deployed || version === null)
          .map(({ chainId }) => chainId),
        needed: needing.length > 0
      }
    })
    .filter(({ needed }) => needed)
  const droppable = entries
    .filter(({ heldBy }) => heldBy.length === 0)
    .sort((left, right) => left.entry.version - right.entry.version)
  const excess = entries.length - sliceWalletAccountTargetRemovedLimit
  if (excess > droppable.length)
    return {
      heldBy: [...new Set(entries.flatMap(({ heldBy }) => heldBy))].sort(
        (left, right) => left - right
      )
    }
  const dropped = new Set(droppable.slice(0, Math.max(0, excess)))
  return {
    removed: entries
      .filter((candidate) => !dropped.has(candidate))
      .map(({ entry }) => entry)
  }
}
