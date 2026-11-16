import {
  type Address,
  concat,
  type Hex,
  hashTypedData,
  hexToBytes,
  isAddressEqual,
  isHex,
  numberToHex,
  pad,
  parseAbi,
  size
} from "viem"
import { multicall } from "viem/actions"
import { getAction } from "viem/utils"
import {
  getSliceWalletAccountTargetKey,
  sliceWalletAccountTargetVersionKey
} from "./protocol/accountTargetMarkers"
import {
  assertSliceWalletDeviceApprovalIndex,
  encodeSliceWalletDeviceApprovalBurnCall,
  getSliceWalletDeviceInstallNonceKey,
  getSliceWalletDevicePermissionData
} from "./protocol/devicePermission"
import {
  type SliceWalletRegisteredRootCredential,
  sliceWalletKernelAddresses
} from "./protocol/index"
import {
  buildKernelInstallTypedData,
  getKernelPermissionInstalls,
  getKernelPermissionNonceKey,
  getKernelPermissionValidationId,
  kernelEntryPoint,
  kernelValidationType
} from "./protocol/kernel"
import {
  decodeSliceWalletPasskeyApproval,
  getSliceWalletRootConfigurationHash,
  getSliceWalletRootMessageApprovalHash,
  sliceWalletRootCreationSalt,
  verifySliceWalletPasskeyApproval
} from "./protocol/weightedRoot"
import type { SliceWalletPublicClient } from "./types/account"
import type {
  SliceWalletDeviceAction,
  SliceWalletDeviceApproval,
  SliceWalletDeviceCall,
  SliceWalletDeviceCredential,
  SliceWalletDeviceState
} from "./types/device"

/** A passkey's approval is a few hundred bytes; nothing near this is one. */
const maximumApprovalSignatureSize = 4_096

/**
 * What the main passkey signs to approve a device passkey: the install
 * digest of `buildSliceWalletDeviceApprovalTypedData`, under the root's
 * `configuration` hash, as WeightedValidator checks a Kernel install
 * approval. Every chain holding that configuration accepts it.
 */
export const getSliceWalletDeviceApprovalChallenge = ({
  account,
  approvalIndex,
  configuration,
  credential
}: {
  account: Address
  approvalIndex: number
  configuration: Hex
  credential: SliceWalletDeviceCredential
}) =>
  getSliceWalletRootMessageApprovalHash({
    configuration,
    hash: hashTypedData(
      buildSliceWalletDeviceApprovalTypedData({
        account,
        approvalIndex,
        credential
      })
    ),
    validator: sliceWalletKernelAddresses.weightedValidator
  })

/**
 * What the main passkey signs to approve a device passkey on every chain:
 * Kernel's `InstallPackages` of the device's permission, under the account's
 * domain without a chain id, at the first nonce of the device's own key.
 * Signing its EIP-712 hash as the passkey's WebAuthn challenge gives the
 * approval's `signature`. It reads no chain: an account that exists nowhere
 * yet can approve a device.
 */
export const buildSliceWalletDeviceApprovalTypedData = ({
  account,
  approvalIndex = 0,
  credential
}: {
  account: Address
  approvalIndex?: number
  credential: SliceWalletDeviceCredential
}) => {
  const permission = getSliceWalletDevicePermissionData(credential)
  return buildKernelInstallTypedData({
    account,
    nonce:
      getSliceWalletDeviceInstallNonceKey({
        approvalIndex,
        permissionId: permission.id
      }) << 64n,
    packages: getKernelPermissionInstalls(permission)
  })
}

type JsonRecord = { readonly [key: string]: unknown }

const isRecord = (value: unknown): value is JsonRecord =>
  typeof value === "object" && value !== null && !Array.isArray(value)

const readHex = (value: unknown, field: string) => {
  if (typeof value !== "string" || !isHex(value, { strict: true }))
    throw new Error(`Device approval field ${field} is not hex.`)
  return value.toLowerCase() as Hex
}

/**
 * A device approval read back from what was stored, its fields checked:
 * the index, the signing root's credential id hash (32 bytes) and
 * uncompressed P-256 key, the configuration it was signed under (32 bytes),
 * and a signature in the packed passkey approval's encoding.
 * It throws on anything else. Whether the signature is that root's, for a
 * given account and device, is `verifySliceWalletDeviceApproval`'s to say.
 */
export const parseSliceWalletDeviceApproval = (
  value: unknown
): SliceWalletDeviceApproval => {
  if (!isRecord(value) || !isRecord(value.root))
    throw new Error("A device approval is not an object naming its root.")
  if (typeof value.index !== "number")
    throw new Error("Device approval field index is not a number.")
  assertSliceWalletDeviceApprovalIndex(value.index)
  const credentialIdHash = readHex(
    value.root.credentialIdHash,
    "root.credentialIdHash"
  )
  const publicKey = readHex(value.root.publicKey, "root.publicKey")
  const configuration = readHex(value.configuration, "configuration")
  const signature = readHex(value.signature, "signature")
  if (size(configuration) !== 32)
    throw new Error("A device approval's configuration is 32 bytes.")
  const publicKeyBytes = hexToBytes(publicKey)
  if (size(credentialIdHash) !== 32)
    throw new Error("A device approval's root credential id hash is 32 bytes.")
  if (publicKeyBytes.length !== 65 || publicKeyBytes[0] !== 4)
    throw new Error(
      "A device approval's root key is an uncompressed P-256 key."
    )
  if (size(signature) > maximumApprovalSignatureSize)
    throw new Error("A device approval's signature is too long.")
  try {
    decodeSliceWalletPasskeyApproval(signature)
  } catch {
    throw new Error("A device approval's signature is not a passkey approval.")
  }
  return {
    configuration,
    index: value.index,
    root: { credentialIdHash, publicKey },
    signature
  }
}

/**
 * A device approval as the ID registry and the device store it: plain JSON,
 * its hex in lowercase. `parseSliceWalletDeviceApproval` reads it back.
 */
export const serializeSliceWalletDeviceApproval = (
  approval: SliceWalletDeviceApproval
) => {
  const { configuration, index, root, signature } =
    parseSliceWalletDeviceApproval(approval)
  return {
    configuration,
    index,
    root: {
      credentialIdHash: root.credentialIdHash,
      publicKey: root.publicKey
    },
    signature
  }
}

const isSameRoot = (
  left: SliceWalletRegisteredRootCredential,
  right: SliceWalletRegisteredRootCredential
) =>
  left.credentialIdHash.toLowerCase() ===
    right.credentialIdHash.toLowerCase() &&
  left.publicKey.toLowerCase() === right.publicKey.toLowerCase()

/**
 * Whether `approval` is `rootCredential`'s approval of the device
 * `credential` for `account`: it names that root, and its signature is that
 * passkey's assertion, made at Slice ID's origin, over the approval's typed
 * data for exactly this account, device and index. It reads no chain, so it
 * does not say that the root is (still) the account's root anywhere, or that
 * the approval is unused: `readSliceWalletDeviceState` and
 * `resolveSliceWalletDeviceAction` do, for a chain.
 */
export const verifySliceWalletDeviceApproval = ({
  account,
  approval,
  credential,
  idOrigin,
  rootCredential
}: {
  account: Address
  approval: SliceWalletDeviceApproval
  credential: SliceWalletDeviceCredential
  idOrigin: string
  rootCredential: SliceWalletRegisteredRootCredential
}) => {
  try {
    if (!isSameRoot(approval.root, rootCredential)) return false
    return verifySliceWalletPasskeyApproval({
      approval: approval.signature,
      challenge: getSliceWalletDeviceApprovalChallenge({
        account,
        approvalIndex: approval.index,
        configuration: approval.configuration,
        credential
      }),
      idOrigin,
      publicKey: rootCredential.publicKey
    })
  } catch {
    // An index, key or signature that isn't one verifies nothing.
    return false
  }
}

/**
 * The views one device state read calls: Kernel v4's (c960b42) on the
 * account, the WebAuthn modules' records of it and EntryPoint's nonces.
 */
const deviceStateAbi = parseAbi([
  "function getNonce(address sender, uint192 key) view returns (uint256)",
  "function nonce(uint192 key) view returns (uint256)",
  "function root() view returns (bytes21)",
  "function validNonceFrom() view returns (uint64)",
  "function validationInfo(bytes21 vId) view returns ((uint32 nonce, bool installed, address scopedExecutionHook, address signer, address[] policies))",
  "function webAuthnSignerStorage(bytes32 id, address kernel) view returns (uint256 pubKeyX, uint256 pubKeyY)",
  "function configurationHash(address kernel) view returns (bytes32)",
  "function weightedStorage(address kernel) view returns (uint24 totalWeight, uint24 threshold, address firstGuardian)"
])

const rootValidatorValidationId = concat([
  numberToHex(kernelValidationType.validator, { size: 1 }),
  sliceWalletKernelAddresses.weightedValidator
]).toLowerCase()

const toPublicKey = ([x, y]: readonly [bigint, bigint]) =>
  x === 0n && y === 0n
    ? null
    : concat([
        "0x04",
        numberToHex(x, { size: 32 }),
        numberToHex(y, { size: 32 })
      ])

/**
 * A device passkey on one chain, from one request: a single Multicall3 call
 * of nine views, whatever the account's age or history. It tells whether
 * the account has code, whether it holds the device, where the install-nonce
 * key of the device's approval at `approvalIndex` and Kernel's floor stand,
 * the chain's root configuration and sole owner, and EntryPoint's next nonce for the device's
 * plain and enabling operations.
 *
 * With `accountTarget`, the same request also reads the account's target as
 * the chain records it (`SliceWalletDeviceState.accountTarget`): one more
 * view for the version it holds, and another, when a target's `hash` is
 * given, for whether it holds exactly that target.
 *
 * It throws when EntryPoint doesn't answer, or when the account answers only
 * some of its own views: a state is never taken in part.
 */
export const readSliceWalletDeviceState = async ({
  account,
  accountTarget,
  approvalIndex = 0,
  blockNumber,
  client,
  credential
}: {
  account: Address
  /**
   * Also read the target's markers: the version alone with `hash` null, and
   * whether the chain holds the target with that hash otherwise.
   */
  accountTarget?: { hash: Hex | null }
  approvalIndex?: number
  blockNumber?: bigint
  client: SliceWalletPublicClient
  credential: SliceWalletDeviceCredential
}): Promise<SliceWalletDeviceState> => {
  const permission = getSliceWalletDevicePermissionData(credential)
  const installNonceKey = getSliceWalletDeviceInstallNonceKey({
    approvalIndex,
    permissionId: permission.id
  })
  const abi = deviceStateAbi
  const entryPointNonce = (enable: boolean) =>
    ({
      abi,
      address: kernelEntryPoint.address,
      args: [
        account,
        getKernelPermissionNonceKey({
          enable,
          enableReplayable: enable,
          permissionId: permission.id
        })
      ],
      functionName: "getNonce"
    }) as const
  const installNonceOf = (key: bigint) =>
    ({ abi, address: account, args: [key], functionName: "nonce" }) as const
  // The target's markers, after the nine views every read makes.
  const markerKeys =
    accountTarget === undefined
      ? []
      : [
          sliceWalletAccountTargetVersionKey,
          ...(accountTarget.hash === null
            ? []
            : [getSliceWalletAccountTargetKey(accountTarget.hash)])
        ]
  const results = await getAction(
    client,
    multicall,
    "multicall"
  )({
    allowFailure: true,
    ...(blockNumber === undefined ? {} : { blockNumber }),
    contracts: [
      { abi, address: account, functionName: "root" },
      {
        abi,
        address: account,
        args: [getKernelPermissionValidationId(permission.id)],
        functionName: "validationInfo"
      },
      installNonceOf(installNonceKey),
      { abi, address: account, functionName: "validNonceFrom" },
      {
        abi,
        address: sliceWalletKernelAddresses.weightedValidator,
        args: [account],
        functionName: "configurationHash"
      },
      {
        abi,
        address: sliceWalletKernelAddresses.weightedValidator,
        args: [account],
        functionName: "weightedStorage"
      },
      {
        abi,
        address: permission.signer.address,
        args: [pad(permission.id, { dir: "right", size: 32 }), account],
        functionName: "webAuthnSignerStorage"
      },
      entryPointNonce(false),
      entryPointNonce(true),
      // Typed as the nine views alone: the markers are read back below.
      ...(markerKeys.map(installNonceOf) as [])
    ]
  })
  const [
    root,
    validation,
    installNonce,
    installNonceFloor,
    rootConfiguration,
    rootStorage,
    deviceKey,
    plainNonce,
    enablingNonce
  ] = results
  const markers = (results as readonly unknown[]).slice(9) as readonly (
    | { result: bigint; status: "success" }
    | { status: "failure" }
  )[]
  if (plainNonce.status !== "success" || enablingNonce.status !== "success")
    throw new Error("EntryPoint did not answer the device's nonces.")
  // An account without code answers nothing, to every view.
  const deployed = root.status === "success"
  if (
    [validation, installNonce, installNonceFloor, ...markers].some(
      ({ status }) => (status === "success") !== deployed
    )
  )
    throw new Error("The account answered only some of its views.")
  // A key's sequence, Kernel's floor included: 0 where there is no code.
  const sequenceOf = (marker: (typeof markers)[number] | undefined) =>
    marker?.status === "success" ? marker.result & 0xffff_ffff_ffff_ffffn : 0n
  const [versionMarker, targetMarker] = markers
  const installedKey =
    deviceKey.status === "success" ? toPublicKey(deviceKey.result) : null
  const [policy, ...otherPolicies] =
    validation.status === "success" ? validation.result.policies : []
  return {
    ...(accountTarget === undefined
      ? {}
      : {
          accountTarget: {
            floor:
              installNonceFloor.status === "success"
                ? installNonceFloor.result
                : 0n,
            holdsTarget:
              accountTarget.hash === null
                ? null
                : sequenceOf(targetMarker) === 1n,
            version: sequenceOf(versionMarker)
          }
        }),
    approvalIndex,
    deployed,
    entryPointNonce: {
      enabling: enablingNonce.result,
      plain: plainNonce.result
    },
    // Where every key starts, on a chain that holds nothing of the account.
    installNonce:
      installNonce.status === "success"
        ? installNonce.result
        : installNonceKey << 64n,
    installNonceFloor:
      installNonceFloor.status === "success" ? installNonceFloor.result : 0n,
    installed:
      validation.status === "success" &&
      validation.result.installed &&
      isAddressEqual(validation.result.signer, permission.signer.address) &&
      policy !== undefined &&
      otherPolicies.length === 0 &&
      isAddressEqual(policy, sliceWalletKernelAddresses.devicePolicy) &&
      installedKey?.toLowerCase() === credential.publicKey.toLowerCase(),
    permissionId: permission.id,
    rootConfiguration:
      root.status === "success" &&
      root.result.toLowerCase() === rootValidatorValidationId &&
      rootConfiguration.status === "success"
        ? rootConfiguration.result
        : null,
    rootOwner:
      root.status === "success" &&
      root.result.toLowerCase() === rootValidatorValidationId &&
      rootStorage.status === "success" &&
      rootStorage.result[0] === 1
        ? rootStorage.result[2]
        : null
  }
}

/**
 * How a device passkey sends its next operation on the chain `state` was
 * read from: see `SliceWalletDeviceAction`. `creationRoot` is the root the
 * account is created with, which is its root where it has no code: Kernel
 * checks an approval against the root the chain holds when the operation
 * runs, and an account deployed by that operation holds its creation's.
 *
 * `state` must have been read for `approval`'s index. A decision is as fresh
 * as its state: anyone holding the approval can hand it to the account
 * (Kernel's `installModule` with a signature takes no caller check), which
 * installs the device and turns the next decision to `plain`.
 */
export const resolveSliceWalletDeviceAction = ({
  approval,
  creationRoot,
  state
}: {
  approval?: SliceWalletDeviceApproval | undefined
  creationRoot: SliceWalletRegisteredRootCredential
  state: SliceWalletDeviceState
}): SliceWalletDeviceAction => {
  if (state.installed) return { mode: "plain" }
  if (approval === undefined)
    return { mode: "unavailable", reason: "no_approval" }
  if (approval.index !== state.approvalIndex)
    throw new Error("The device's state was read for another approval.")
  const installNonce =
    getSliceWalletDeviceInstallNonceKey({
      approvalIndex: approval.index,
      permissionId: state.permissionId
    }) << 64n
  if (state.installNonce !== installNonce)
    return { mode: "unavailable", reason: "approval_spent" }
  // Where the account has no code, its root is the creation's passkey under
  // the creation salt.
  const rootConfiguration = state.deployed
    ? state.rootConfiguration
    : getSliceWalletRootConfigurationHash({
        publicKey: creationRoot.publicKey,
        salt: sliceWalletRootCreationSalt
      })
  if (rootConfiguration?.toLowerCase() !== approval.configuration.toLowerCase())
    return { mode: "unavailable", reason: "approval_of_another_root" }
  return { approval, installNonce, mode: "enable" }
}

/**
 * The account's call that ends a device's approval on the chain `state` was
 * read from (for that approval's index): `setNonce` moving the device's
 * install-nonce key past the approval's nonce. Empty when the approval is
 * already spent or burned there, where the same call would revert.
 *
 * A removal sends it beside the device's uninstall, and alone where the
 * device was never installed. It runs inside an operation of the account, so
 * on a chain where the account has no code it burns nothing until an
 * operation deploys the account there. A device installed without its
 * approval (by the account itself) leaves the approval unused: its removal
 * needs both the uninstall and this.
 */
export const buildSliceWalletDeviceApprovalBurnCalls = ({
  account,
  state
}: {
  account: Address
  state: SliceWalletDeviceState
}): readonly SliceWalletDeviceCall[] => {
  const { approvalIndex, permissionId } = state
  const installNonceKey = getSliceWalletDeviceInstallNonceKey({
    approvalIndex,
    permissionId
  })
  if (state.installNonce !== installNonceKey << 64n) return []
  return [
    encodeSliceWalletDeviceApprovalBurnCall({
      account,
      approvalIndex,
      permissionId
    })
  ]
}

// Kernel v4 InvalidNonce(), reverting an operation's validation.
const approvalSpentRejection = /AA23 reverted:?\s+0x756688fe\b/i

/**
 * Whether an enabling operation was refused because its approval's nonce is
 * no longer the account's: Kernel reverts its validation with
 * `InvalidNonce()` ("AA23 reverted"), at any depth of the error's causes.
 * That happens when the approval was handed to the account, or burned,
 * between the operation's state read and its inclusion. The operation can
 * never run; prepare the next one from a new state read.
 */
export const isSliceWalletDeviceApprovalSpentRejection = (error: unknown) => {
  const seen = new Set<unknown>()
  let current: unknown = error
  while (current !== undefined && current !== null && !seen.has(current)) {
    seen.add(current)
    if (typeof current === "string") return approvalSpentRejection.test(current)
    if (!(current instanceof Error)) return false
    const details =
      "details" in current && typeof current.details === "string"
        ? current.details
        : ""
    if (approvalSpentRejection.test(`${current.message} ${details}`))
      return true
    current = current.cause
  }
  return false
}
