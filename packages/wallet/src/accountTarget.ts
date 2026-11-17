import {
  type Address,
  concat,
  type Hex,
  isAddressEqual,
  numberToHex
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
  getSliceWalletDevicePermissionId,
  sliceWalletDeviceApprovalLimit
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
  getKernelValidatorValidationId,
  splitKernelNonce
} from "./protocol/kernel"
import { getSliceWalletP256SignerId } from "./protocol/p256Server"
import {
  getSliceWalletRootConfigurationHash,
  isSliceWalletRootOwner,
  sliceWalletRootCreationSalt
} from "./protocol/weightedRoot"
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

const rootValidatorValidationId = getKernelValidatorValidationId(
  sliceWalletKernelAddresses.weightedValidator
)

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
 * - Each removed passkey's device permission and every approval key,
 *   indexes zero through three, and the target root's device permission.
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
      // Every approval key is ended, even when a registry hid its signature.
      ...removed.flatMap(({ credentialIdHash }) =>
        Array.from({ length: sliceWalletDeviceApprovalLimit }, (_, index) =>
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
  state: Omit<SliceWalletAccountState, "digest">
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
  state: Omit<SliceWalletAccountState, "digest">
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
 * The owner that holds the chain's root alone, as WeightedValidator names
 * it (a passkey's `getSliceWalletP256SignerId`), or null.
 */
const rootOwnerOf = (
  state: Omit<SliceWalletAccountState, "digest">,
  creationRoot: SliceWalletRegisteredRootCredential | undefined
): Address | null => {
  // Where the account has no code, its root is the one it is created with.
  if (!state.deployed)
    return creationRoot === undefined
      ? null
      : getSliceWalletP256SignerId(creationRoot.publicKey)
  const { owner, validationId } = state.root
  return validationId?.toLowerCase() === rootValidatorValidationId
    ? owner
    : null
}

/** Whether `owner` is `passkey`'s. */
const isOwner = (owner: Address | null, passkey: { publicKey: Hex }) =>
  isSliceWalletRootOwner({ owner, publicKey: passkey.publicKey })

/**
 * The configuration hash of the chain's root: as installed, or, where the
 * account has no code, its creation's (that passkey under the creation
 * salt). Null where Kernel's root is not WeightedValidator, or where nothing
 * tells how the account was created.
 */
const rootConfigurationOf = (
  state: Omit<SliceWalletAccountState, "digest">,
  creationRoot: SliceWalletRegisteredRootCredential | undefined
): Hex | null => {
  if (!state.deployed)
    return creationRoot === undefined
      ? null
      : getSliceWalletRootConfigurationHash({
          publicKey: creationRoot.publicKey,
          salt: sliceWalletRootCreationSalt
        })
  return state.root.validationId?.toLowerCase() === rootValidatorValidationId
    ? state.root.configuration
    : null
}

/**
 * The device permission the chain holds under a passkey's id, rebuilt from
 * the key its signer keeps there, or null when it holds none: DevicePolicy
 * alone and WebAuthnSigner, as a device is installed.
 */
const heldDeviceOf = (
  state: Omit<SliceWalletAccountState, "digest">,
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
    !isAddressEqual(policy, sliceWalletKernelAddresses.devicePolicy) ||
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
const installSequenceOf = (
  state: Omit<SliceWalletAccountState, "digest">,
  key: bigint
) => state.installNonces.get(key) ?? uncovered("a device approval's key")

/**
 * How a passkey holds the account on the chain `state` was read from
 * (`SliceWalletAccountTargetAuthority`), from that state alone:
 *
 * - `root` when it is the key the chain's root validator keeps, or, where
 *   the account has no code, the root it is created with (`creationRoot`);
 * - `device` when the chain holds it as a device;
 * - `approved` when one of `approvals` is that chain's root's signature of
 *   this passkey for this account (`verifySliceWalletDeviceApproval`), under
 *   the root configuration the chain holds, and its key is unused there;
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
  state: Omit<SliceWalletAccountState, "digest">
}): SliceWalletAccountTargetAuthority => {
  const rootOwner = rootOwnerOf(state, creationRoot)
  if (isOwner(rootOwner, credential)) return "root"
  const held = heldDeviceOf(state, credential.credentialIdHash)
  if (held !== null && sameHex(held.publicKey, credential.publicKey))
    return "device"
  const permissionId = devicePermissionIdOf(credential)
  const configuration = rootConfigurationOf(state, creationRoot)
  return approvals.some(
    (approval) =>
      isOwner(rootOwner, approval.root) &&
      configuration !== null &&
      sameHex(approval.configuration, configuration) &&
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
 * - `same`: the chain's root is the target's: its passkey under its salt,
 *   so the same configuration hash. Nothing to replace.
 * - `set`: it differs, and `acting` is the target's own root. Only that
 *   passkey ever builds and signs a batch that holds the root step, which
 *   also moves a root of that passkey under another salt to the target's.
 * - `left`: it differs, the chain's root is the passkey the account was
 *   created with, or the target's own under another salt, and `acting` is
 *   another passkey. It applies the target's other steps and leaves the
 *   root: the chain stays behind on the main passkey until that passkey
 *   acts there.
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
  targetRoot,
  targetRootSalt
}: {
  acting: SliceWalletRegisteredRootCredential | undefined
  creationRoot: SliceWalletRegisteredRootCredential | undefined
  state: Omit<SliceWalletAccountState, "digest">
  targetRoot: SliceWalletRegisteredRootCredential
  targetRootSalt: Hex
}): SliceWalletAccountTargetRootStanding => {
  const rootOwner = rootOwnerOf(state, creationRoot)
  if (rootOwner === null) return "replaced"
  const configuration = rootConfigurationOf(state, creationRoot)
  if (
    configuration !== null &&
    sameHex(
      configuration,
      getSliceWalletRootConfigurationHash({
        publicKey: targetRoot.publicKey,
        salt: targetRootSalt
      })
    )
  )
    return "same"
  if (
    acting !== undefined &&
    sameHex(acting.publicKey, targetRoot.publicKey) &&
    sameHex(acting.credentialIdHash, targetRoot.credentialIdHash)
  )
    return "set"
  return (creationRoot !== undefined && isOwner(rootOwner, creationRoot)) ||
    isOwner(rootOwner, targetRoot)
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

/** A removed passkey is uninstalled wherever held; every unused key is burned. */
const removalOf = (
  state: Omit<SliceWalletAccountState, "digest">,
  { credentialIdHash }: { credentialIdHash: Hex }
) => {
  const permissionId = devicePermissionIdOf({ credentialIdHash })
  const unused = Array.from(
    { length: sliceWalletDeviceApprovalLimit },
    (_, approvalIndex) => approvalIndex
  ).filter(
    (approvalIndex) =>
      !state.deployed ||
      installSequenceOf(
        state,
        getSliceWalletDeviceInstallNonceKey({ approvalIndex, permissionId })
      ) === 0n
  )
  return {
    permissionId,
    uninstall: heldDeviceOf(state, credentialIdHash)?.permission ?? null,
    unused
  }
}

/**
 * Ends a passkey independently of registry evidence: uninstall it wherever
 * held and burn every unused approval key, indexes zero through three.
 * Each uninstall remains one step; the state must cover all four keys.
 */
export const buildSliceWalletDeviceRemovalSteps = ({
  account,
  removed,
  state
}: {
  account: Address
  removed: readonly { credentialIdHash: Hex }[]
  state: Omit<SliceWalletAccountState, "digest">
}): (readonly SliceWalletAccountTargetCall[])[] => {
  const pending = new Map(
    removed.map((entry) => {
      const removal = removalOf(state, entry)
      return [removal.permissionId, removal]
    })
  )
  const steps: (readonly SliceWalletAccountTargetCall[])[] = []
  for (const { uninstall } of pending.values()) {
    if (uninstall !== null)
      steps.push(encodeKernelPermissionUninstallCalls(account, uninstall))
  }
  for (const { permissionId, unused } of pending.values()) {
    for (const approvalIndex of unused)
      steps.push([
        encodeSliceWalletDeviceApprovalBurnCall({
          account,
          approvalIndex,
          permissionId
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
  state: Omit<SliceWalletAccountState, "digest">,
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
    isAddressEqual(callPolicy, sliceWalletKernelAddresses.scopedCallPolicy) &&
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
  installsActing = false,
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
  installsActing?: boolean
  recoveryMethods: readonly SliceWalletAccountTargetRecovery[]
  state: Omit<SliceWalletAccountState, "digest">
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
    targetRoot: target.root,
    targetRootSalt: target.rootSalt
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
    const installedForOperation =
      installsActing &&
      acting !== undefined &&
      sameHex(acting.credentialIdHash, target.root.credentialIdHash) &&
      sameHex(acting.publicKey, target.root.publicKey)
    const permission =
      held === null
        ? installedForOperation
          ? getSliceWalletDevicePermissionData(target.root)
          : null
        : removedToo
          ? null
          : held.permission
    return permission === null
      ? []
      : encodeKernelPermissionUninstallCalls(account, permission)
  }
  if (standing === "set")
    add([
      ...buildRecoveryRotationCalls(
        { credential: target.root, salt: target.rootSalt },
        {
          chainId,
          ...(factoryVersion === undefined ? {} : { factoryVersion })
        }
      ),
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
  state: Omit<SliceWalletAccountState, "digest">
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
      targetRoot: parsed.root,
      targetRootSalt: parsed.rootSalt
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
  state: Omit<SliceWalletAccountState, "digest">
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
      targetRoot: target.root,
      targetRootSalt: target.rootSalt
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
  state: Omit<SliceWalletAccountState, "digest">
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
  state: Omit<SliceWalletAccountState, "digest">
}): {
  recovery: readonly SliceWalletAccountTargetRecovery[]
  /** The owner holding the chain's root alone (`getSliceWalletP256SignerId`). */
  rootOwner: Address | null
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
    rootOwner: rootOwnerOf(state, creation?.root)
  }
}

/**
 * The calls that bring one chain to `target`, built from that chain's own
 * state and nothing else, and how to send them. Only what differs is
 * called, in this order:
 *
 * 1. each removed passkey the chain still holds as a device: its uninstall;
 * 2. each removed passkey's approval keys still unused there: their burns;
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
  installsActing = false,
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
  /**
   * The operation's validation installs `acting` as a device before these
   * calls run (an enabling operation or an approval handed in first).
   * When it becomes the root, its uninstall stays in the root's same step.
   * This describes the send; it grants no authority to apply the target.
   */
  installsActing?: boolean
  /** The most calls one operation holds. */
  limit?: number
  /** What the passkey was doing: its calls ride in the last operation. */
  own?: readonly SliceWalletAccountTargetCall[]
  recoveryMethods?: readonly SliceWalletAccountTargetRecovery[]
  state: Omit<SliceWalletAccountState, "digest">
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
    installsActing,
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
 * Keeps a removed passkey until every home chain holds no device permission
 * for it and has spent all four approval keys. Missing reads and chains
 * without the account keep the entry. Past sixteen entries, drop the oldest
 * entries that only chains without the account hold back. The current write
 * keeps its own removals, even when all their work was completed before it.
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
      needing: chains.filter(({ state }) => {
        if (state === null || !state.deployed) return true
        const { uninstall, unused } = removalOf(state, entry)
        return uninstall !== null || unused.length > 0
      })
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
