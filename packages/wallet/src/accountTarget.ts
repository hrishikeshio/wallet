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
  SliceWalletAccountTargetPasskey,
  SliceWalletAccountTargetRootStanding
} from "./types/accountTarget"
import type { SliceWalletDeviceApproval } from "./types/device"
import type { SliceWalletRecoveryStopRequest } from "./types/recoveryStop"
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
 * - Each removed passkey's device permission, the key of the approval it
 *   was removed with and the key of the next one (whether the chain used a
 *   later approval of it since), and the target root's own device
 *   permission.
 * - The target's recovery method and every other one of `recoveryMethods`
 *   (the account's creation's, an index's live ones): nothing lists a
 *   Kernel account's permissions, so a method not named here goes unseen.
 * - The EntryPoint key of each request of `stops` (requests ended by stored
 *   stops the caller verified; whether a chain takes one is asked of that
 *   chain, see `buildSliceWalletAccountTargetCalls`), and whether each of
 *   `proposals` (the pending ones an index knows) can still be cancelled.
 *
 * At most 8 recovery methods and 8 proposals, and 16 removed passkeys by
 * the target's own bound, so the read stays within one request whatever
 * the account went through.
 */
export const getSliceWalletAccountTargetScope = ({
  passkeys = [],
  proposals = [],
  recoveryMethods = [],
  stops = [],
  target,
  targetHashes = []
}: {
  passkeys?: readonly SliceWalletAccountTargetPasskey[]
  proposals?: SliceWalletAccountChangeScope["proposals"]
  recoveryMethods?: readonly SliceWalletAccountTargetRecovery[]
  stops?: readonly SliceWalletRecoveryStopRequest[]
  target: SliceWalletAccountTarget
  targetHashes?: readonly Hex[]
}): SliceWalletAccountChangeScope => {
  const { recovery, removed, root } = parseSliceWalletAccountTarget(target)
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
      // The approval a passkey was removed with, and the one after it.
      ...removed.flatMap(({ approvalIndex, credentialIdHash }) =>
        [approvalIndex, approvalIndex + 1].map((index) =>
          getSliceWalletDeviceInstallNonceKey({
            approvalIndex: index,
            permissionId: devicePermissionIdOf({ credentialIdHash })
          })
        )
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
      ...stops.map(getSliceWalletRecoveryNonceKey),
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
 * Where a chain's root stands against a target's, for the passkey about to
 * act there (`SliceWalletAccountTargetRootStanding`):
 *
 * - `same`: the chain's root is the target's. Nothing to replace.
 * - `set`: it differs, and `acting` is the target's own root. Only that
 *   passkey ever builds and signs a batch that holds the root step.
 * - `left`: it differs, the chain's root is the one the account was created
 *   with, and `acting` is another passkey. It applies the target's other
 *   steps and leaves the root: the chain stays behind on the main passkey
 *   until that passkey acts there.
 * - `replaced`: it differs and is not the creation's either: a recovery by
 *   the account's guardians, or an earlier change of main passkey, put it
 *   there. Nobody but the target's root applies anything: a device never
 *   puts back a root the guardians took away. So too for a root that is no
 *   passkey's, and where nothing tells how the account was created.
 *
 * Where the account has no code its root is the creation's.
 */
export const getSliceWalletAccountTargetRootStanding = ({
  acting,
  creationRoot,
  state,
  targetRoot
}: {
  acting: SliceWalletRegisteredRootCredential | undefined
  creationRoot: SliceWalletRegisteredRootCredential | undefined
  state: SliceWalletAccountState
  targetRoot: SliceWalletRegisteredRootCredential
}): SliceWalletAccountTargetRootStanding => {
  const rootKey = rootKeyOf(state, creationRoot)
  if (rootKey === null) return "replaced"
  if (sameHex(rootKey, targetRoot.publicKey)) return "same"
  if (
    acting !== undefined &&
    sameHex(acting.publicKey, targetRoot.publicKey) &&
    sameHex(acting.credentialIdHash, targetRoot.credentialIdHash)
  )
    return "set"
  return creationRoot !== undefined && sameHex(rootKey, creationRoot.publicKey)
    ? "left"
    : "replaced"
}

/**
 * Whether a batch `acting` builds for a chain leaves it with the target's
 * root: the chain holds it already, or `acting` is the target's root and
 * sets it (`getSliceWalletAccountTargetRootStanding`: `same` or `set`). Any
 * other passkey builds no root step, on any chain.
 */
export const canSliceWalletAccountTargetRootBeSet = (
  parameters: Parameters<typeof getSliceWalletAccountTargetRootStanding>[0]
) => {
  const standing = getSliceWalletAccountTargetRootStanding(parameters)
  return standing === "same" || standing === "set"
}

/**
 * What a removed passkey's entry still has to do on a chain, from the
 * chain's state alone:
 *
 * - the uninstall, where the chain holds the passkey as a device and used
 *   no later approval of it. A passkey installed through the approval it
 *   was removed with, through an earlier one or with none (a device
 *   installed it directly) reads the same, and is uninstalled; one
 *   installed again through its next approval is left;
 * - the burn, where the approval it was removed with is still unused.
 *
 * State cannot tell a passkey removed, approved again and never installed
 * again from one whose removal the chain missed: it is uninstalled, and
 * installs itself with its new approval on its next use. Without an
 * approval index (nothing tells which the passkey holds) the passkey is
 * uninstalled wherever it is held and nothing is burned.
 */
const removalOf = (
  state: SliceWalletAccountState,
  {
    approvalIndex,
    credentialIdHash
  }: { approvalIndex?: number; credentialIdHash: Hex }
) => {
  const permissionId = devicePermissionIdOf({ credentialIdHash })
  const sequenceOf = (index: number) =>
    state.deployed
      ? installSequenceOf(
          state,
          getSliceWalletDeviceInstallNonceKey({
            approvalIndex: index,
            permissionId
          })
        )
      : 0n
  const held = heldDeviceOf(state, credentialIdHash)
  return {
    burn: approvalIndex !== undefined && sequenceOf(approvalIndex) === 0n,
    permissionId,
    uninstall:
      held !== null &&
      (approvalIndex === undefined || sequenceOf(approvalIndex + 1) === 0n)
        ? held.permission
        : null
  }
}

/**
 * The calls that end removed passkeys on one chain and nothing else, built
 * from that chain's own state: each one the chain holds as a device (and
 * has not installed again through a later approval) is uninstalled, and
 * each one's approval still unused there is burned (`approvalIndex`; left
 * out, no key is burned). Calls that must run together come as one step.
 * No target is named and no marker written: this is a removal sent as a
 * plain change, and the first steps of a target's. The state must cover
 * each passkey's device permission, its approval's key and the next one's.
 */
export const buildSliceWalletDeviceRemovalSteps = ({
  account,
  removed,
  state
}: {
  account: Address
  removed: readonly {
    approvalIndex?: number
    credentialIdHash: Hex
  }[]
  state: SliceWalletAccountState
}): (readonly SliceWalletAccountTargetCall[])[] => {
  const pending = removed.map((entry) => ({
    entry,
    todo: removalOf(state, entry)
  }))
  const steps: (readonly SliceWalletAccountTargetCall[])[] = []
  const uninstalled = new Set<string>()
  for (const { todo } of pending) {
    if (todo.uninstall === null || uninstalled.has(todo.permissionId)) continue
    uninstalled.add(todo.permissionId)
    steps.push(encodeKernelPermissionUninstallCalls(account, todo.uninstall))
  }
  const burned = new Set<string>()
  for (const { entry, todo } of pending) {
    const id = `${todo.permissionId}:${entry.approvalIndex}`
    if (!todo.burn || entry.approvalIndex === undefined || burned.has(id))
      continue
    burned.add(id)
    steps.push([
      encodeSliceWalletDeviceApprovalBurnCall({
        account,
        approvalIndex: entry.approvalIndex,
        permissionId: todo.permissionId
      })
    ])
  }
  return steps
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

/** Whether a chain holds a recovery method: Slice's two policies and signer. */
const holdsRecoveryMethod = (
  state: SliceWalletAccountState,
  permissionId: string
) => {
  const permission =
    state.permissions.get(permissionId) ?? uncovered("a recovery method")
  const [callPolicy, timelockPolicy, ...otherPolicies] = permission.policies
  return (
    permission.installed &&
    callPolicy !== undefined &&
    timelockPolicy !== undefined &&
    otherPolicies.length === 0 &&
    isAddressEqual(callPolicy, sliceWalletKernelAddresses.callPolicy) &&
    isAddressEqual(timelockPolicy, sliceWalletKernelAddresses.timelockPolicy) &&
    isAddressEqual(
      permission.signer,
      sliceWalletKernelAddresses.weightedEcdsaSigner
    )
  )
}

/**
 * The steps that take one chain from its own state to `target`, in the
 * order they are sent, each a group of calls that run together. `acting`
 * decides the root's: only the target's root builds it (`rootLeft` says the
 * root differs and was left to it). It throws where nothing may be applied
 * (the root's standing is `replaced`).
 */
const stepsOf = ({
  account,
  acting,
  chainId,
  creation,
  factoryVersion,
  recoveryMethods,
  state,
  stops,
  target
}: {
  account: Address
  acting: SliceWalletRegisteredRootCredential | undefined
  chainId: number
  creation: SliceWalletAccountTargetCreation | undefined
  factoryVersion: string | undefined
  recoveryMethods: readonly SliceWalletAccountTargetRecovery[]
  state: SliceWalletAccountState
  stops: readonly SliceWalletRecoveryStopRequest[]
  target: SliceWalletAccountTarget
}) => {
  const steps = buildSliceWalletDeviceRemovalSteps({
    account,
    removed: target.removed,
    state
  })
  const add = (step: readonly SliceWalletAccountTargetCall[]) => {
    if (step.length > 0) steps.push(step)
  }
  for (const request of stops) {
    const { permissionId } = request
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
      // A request starts at its key's first sequence: past its execution's
      // (2 or more), neither of its signed operations can run.
      ...(sequence < 2n ? buildRecoveryRequestBurnCalls(request) : [])
    ])
  }

  const standing = getSliceWalletAccountTargetRootStanding({
    acting,
    creationRoot: creation?.root,
    state,
    targetRoot: target.root
  })
  if (standing === "replaced")
    throw new Error(
      "Only the target's main passkey applies it where the chain's root is neither the target's nor the creation's."
    )
  // The root's own device permission goes with the root: a device made the
  // main passkey no longer needs it. A removal already took it off.
  const ownDevice = () => {
    const held = heldDeviceOf(state, target.root.credentialIdHash)
    const removedToo = target.removed.some(
      ({ credentialIdHash }) =>
        devicePermissionIdOf({ credentialIdHash }) ===
        devicePermissionIdOf(target.root)
    )
    return held === null || removedToo
      ? []
      : encodeKernelPermissionUninstallCalls(account, held.permission)
  }
  if (standing === "set")
    add([
      ...buildRecoveryRotationCalls(target.root, {
        chainId,
        ...(factoryVersion === undefined ? {} : { factoryVersion })
      }),
      ...ownDevice()
    ])
  if (standing === "same") add(ownDevice())

  const wanted = target.recovery?.permissionId.toLowerCase() ?? null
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
      ? holdsRecoveryMethod(state, permissionId)
      : creation?.recovery?.permissionId.toLowerCase() === permissionId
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
  return { rootLeft: standing === "left", steps }
}

/**
 * Whether a chain is in line with `target`: the same bounded read shows
 * every field applied. Its root is the target's; no removed passkey is
 * still held or holds an unused approval; it holds the target's recovery
 * method and none of the others named. With null, there is no target to be
 * behind.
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
  factoryVersion,
  recoveryMethods = [],
  state,
  target
}: {
  creation?: SliceWalletAccountTargetCreation
  factoryVersion?: string
  recoveryMethods?: readonly SliceWalletAccountTargetRecovery[]
  state: SliceWalletAccountState
  target: SliceWalletAccountTarget | null
}) => {
  if (target === null) return true
  if (!state.deployed && creation === undefined) return false
  const parsed = parseSliceWalletAccountTarget(target)
  return (
    getSliceWalletAccountTargetRootStanding({
      acting: parsed.root,
      creationRoot: creation?.root,
      state,
      targetRoot: parsed.root
    }) === "same" &&
    stepsOf({
      account: parsed.account,
      acting: parsed.root,
      chainId: state.chainId,
      creation,
      factoryVersion,
      recoveryMethods,
      state,
      stops: [],
      target: parsed
    }).steps.length === 0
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
 * 3. `signer`, when given, has a say on that chain now;
 * 4. so does `acting`;
 * 5. the chain's root is the target's or the creation's, or `acting` is
 *    the target's root (`getSliceWalletAccountTargetRootStanding`).
 *
 * A passkey that writes a new target asks this of each chain with no
 * `signer`: it is the signer.
 */
export const resolveSliceWalletAccountTargetOnChain = ({
  acting,
  creation,
  creationRoot,
  factoryVersion,
  idOrigin,
  recoveryMethods = [],
  signer,
  state,
  target: given
}: {
  acting: SliceWalletAccountTargetPasskey
  /** How the account is created, to read a chain without code. */
  creation?: SliceWalletAccountTargetCreation
  creationRoot: SliceWalletRegisteredRootCredential
  factoryVersion?: string
  idOrigin: string
  recoveryMethods?: readonly SliceWalletAccountTargetRecovery[]
  /** The passkey that signed the target, when it is not `acting`'s own. */
  signer?: SliceWalletAccountTargetPasskey
  state: SliceWalletAccountState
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
      ...(factoryVersion === undefined ? {} : { factoryVersion }),
      recoveryMethods,
      state,
      target
    })
  )
    return { apply: false, inLine: true, reason: "not_above_version" }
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
  if (signer !== undefined && authorityOf(signer) === null)
    return { apply: false, reason: "signer_without_authority" }
  if (authorityOf(acting) === null)
    return { apply: false, reason: "acting_without_authority" }
  if (
    getSliceWalletAccountTargetRootStanding({
      acting: acting.credential,
      creationRoot,
      state,
      targetRoot: target.root
    }) === "replaced"
  )
    return { apply: false, reason: "root_replaced" }
  return { apply: true, marked }
}

/**
 * Whether the passkey `acting`, about to send an operation on the chain
 * `state` was read from, applies the target `row` to it
 * (`SliceWalletAccountTargetAction`): the row's proof shows its signer
 * signed the target, with no chain read
 * (`verifySliceWalletAccountTargetProof`), and the chain says yes
 * (`resolveSliceWalletAccountTargetOnChain`, with the row's signer and its
 * `signerApprovals`, from its own registry row).
 *
 * Authority is read from the chain's state, never from the row: a target a
 * passkey signed reaches no chain where that passkey has no power. So is
 * whether the chain is in line: the markers bind the signature to the
 * target and keep an older row out, and say nothing of the settings.
 * `state` must cover the row's target, its signer and `acting`
 * (`getSliceWalletAccountTargetScope`).
 */
export const resolveSliceWalletAccountTargetAction = ({
  acting,
  creation,
  creationRoot,
  factoryVersion,
  idOrigin,
  recoveryMethods,
  row,
  signerApprovals = [],
  state
}: {
  acting: SliceWalletAccountTargetPasskey
  /** How the account is created, to read a chain without code. */
  creation?: SliceWalletAccountTargetCreation
  /** The root the account is created with: its root where it has no code. */
  creationRoot: SliceWalletRegisteredRootCredential
  factoryVersion?: string
  idOrigin: string
  /** The methods the chain may hold besides the target's. */
  recoveryMethods?: readonly SliceWalletAccountTargetRecovery[]
  row: SliceWalletAccountTargetRow
  signerApprovals?: readonly SliceWalletDeviceApproval[]
  state: SliceWalletAccountState
}): SliceWalletAccountTargetAction => {
  if (!verifySliceWalletAccountTargetProof({ idOrigin, ...row }))
    return { apply: false, reason: "proof_invalid" }
  const { signer } = row.proof
  return resolveSliceWalletAccountTargetOnChain({
    acting,
    ...(creation === undefined ? {} : { creation }),
    creationRoot,
    ...(factoryVersion === undefined ? {} : { factoryVersion }),
    idOrigin,
    ...(recoveryMethods === undefined ? {} : { recoveryMethods }),
    signer: {
      approvals: signerApprovals,
      credential: {
        credentialIdHash: signer.credentialIdHash,
        publicKey: signer.publicKey
      }
    },
    state,
    target: row.target
  })
}

/**
 * The settings a target names, as one chain holds them now: the passkey its
 * root validator keeps (null when its root is no passkey's) and which of
 * `recoveryMethods` it holds. Where the account has no code, they are the
 * `creation`'s. An account's first target is built from them: the change,
 * and the settings its passkey reads from a chain it holds. A method nobody
 * names is not seen. The state must cover every method named.
 */
export const getSliceWalletAccountTargetSettings = ({
  creation,
  recoveryMethods,
  state
}: {
  /** How the account is created: its settings where it has no code. */
  creation?: SliceWalletAccountTargetCreation
  recoveryMethods: readonly SliceWalletAccountTargetRecovery[]
  state: SliceWalletAccountState
}): {
  recovery: readonly SliceWalletAccountTargetRecovery[]
  rootPublicKey: Hex | null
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
    recovery: state.deployed
      ? named.filter(({ permissionId }) =>
          holdsRecoveryMethod(state, permissionId.toLowerCase())
        )
      : creation?.recovery == null
        ? []
        : [creation.recovery],
    rootPublicKey: rootKeyOf(state, creation?.root)
  }
}

/**
 * The calls that bring one chain to `target`, built from that chain's own
 * state and nothing else, and how to send them. Only what differs is
 * called, in this order:
 *
 * 1. each removed passkey the chain still holds as a device (and has not
 *    installed again through a later approval): its permission's uninstall;
 * 2. each removed passkey's approval still unused there: its burn;
 * 3. each request of `stops` not ended there (requests ended by stops the
 *    caller verified, each signed by a passkey this chain answers to): the
 *    cancel of its proposal where one is pending, and the two burns of its
 *    key while it stands below 2;
 * 4. the root where it differs, for the target's own root alone (`acting`):
 *    the root validator's `onUninstall` and `onInstall`; and the root's own
 *    device permission where the chain holds one: its uninstall;
 * 5. the recovery method where it differs: the uninstall of each other
 *    method the chain holds, then the target's install;
 * 6. the passkey's own calls (`own`), then the target's two markers.
 *
 * The chain's state decides every step: a removal is applied wherever the
 * chain still holds what it removes, whatever version the chain is marked
 * with.
 *
 * The markers end the batch only where the chain's version is below the
 * target's. A chain already marked with exactly this target (`marked`:
 * someone sent it another chain's batch, or a device left the root to the
 * target's root) takes its missing steps with no markers: set again, they
 * would revert the batch.
 *
 * Any passkey but the target's root leaves a root that differs
 * (`rootLeft`): the chain stays behind on the main passkey until that
 * passkey acts there. It throws where the chain's root is neither the
 * target's nor the `creation`'s and `acting` is not the target's root.
 *
 * When all of it fits one batch (`limit`, the relays' cap), `operations` is
 * that one batch and `final` is true; with nothing to send, it is empty.
 * When it does not fit, `operations` holds the steps alone, in the same
 * order, as plain changes: none carries `own` or the markers, and `final`
 * is false. Calls that must run together are never split. The markers are
 * then built from a later read, which shows the steps applied: send the
 * plain operations, read the chain again and build again.
 *
 * Where the account has no code the chain stands as its `creation` says,
 * once the operation that deploys it runs. `recoveryMethods` are the methods
 * a chain that has the account may hold besides the target's.
 *
 * It throws for a chain marked above the target or with another target at
 * its version (the row is stale there), under a raised floor, and for a
 * state that does not cover the target
 * (`getSliceWalletAccountTargetScope`). Whether the target may be applied
 * at all is `resolveSliceWalletAccountTargetAction`'s to say.
 */
export const buildSliceWalletAccountTargetCalls = ({
  acting,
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
  /** The passkey about to send the calls: only the target's root sets the root. */
  acting?: SliceWalletRegisteredRootCredential
  chainId: number
  /**
   * How the account is created: needed where it has no code, and to tell
   * the creation's root from any other where it has.
   */
  creation?: SliceWalletAccountTargetCreation
  factoryVersion?: string
  /** The most calls one operation holds. */
  limit?: number
  /** What the passkey was doing: its calls ride in the last operation. */
  own?: readonly SliceWalletAccountTargetCall[]
  recoveryMethods?: readonly SliceWalletAccountTargetRecovery[]
  state: SliceWalletAccountState
  /**
   * Requests to end on this chain, from the account's stored stops
   * (`getSliceWalletRecoveryStopRequests`). The caller names only those of
   * an entry it verified whose signer has a say on this chain, read from
   * this chain (`getSliceWalletAccountTargetAuthority`). An entry's
   * signature shows that the key written in it signed it, not whose key
   * that is, and the passkey that sends these calls signs them itself: a
   * request named on an entry's signature alone lets whoever stores the
   * entries have that passkey end a recovery.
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

  const { rootLeft, steps } = stepsOf({
    account,
    acting,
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
  const shape = { calls, marked, markers: markerCalls, rootLeft }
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
 * The removed passkeys the next target lists, from the current target's and
 * the ones the change adds (`removed`) and every home chain as just read
 * (`chains`). A list that only grew would not be bounded for the account's
 * life:
 *
 * - an entry is dropped once no chain can still need it: on every home
 *   chain the passkey is no longer held (or was installed again through a
 *   later approval) and the approval it was removed with is spent. The
 *   chain's state says so, never its version. A chain without the account
 *   has every approval unused, and one that could not be read (null) counts
 *   as needing it;
 * - when more than 16 remain, entries that only chains without the account
 *   hold back are dropped, oldest first: nothing can be burned there
 *   anyway;
 * - when the list is still too long, the removal is refused: `heldBy` names
 *   the chains to bring to the target first.
 *
 * Each state must cover every entry (`getSliceWalletAccountTargetScope`).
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
      const needing = chains.filter(({ state }) => {
        if (state === null) return true
        const { burn, uninstall } = removalOf(state, entry)
        return burn || uninstall !== null
      })
      return {
        entry,
        // Chains that have the account, or could not be read.
        heldBy: needing
          .filter(({ state }) => state === null || state.deployed)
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
