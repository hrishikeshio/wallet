import {
  type Address,
  concat,
  decodeAbiParameters,
  encodeAbiParameters,
  getAddress,
  type Hex,
  hexToBigInt,
  isAddress,
  isAddressEqual,
  keccak256,
  size,
  slice,
  toFunctionSelector,
  toHex,
  zeroAddress
} from "viem"
import {
  encodeSliceWalletCompositeKey,
  getSliceWalletCompositeKeyId
} from "./compositeKey"
import { sliceWalletKernelAddresses } from "./constants"
import { kernelValidatorLifecycleAbi } from "./kernel/abi"
import { resolveSliceWalletDeployment } from "./kernel/deploymentProfiles"
import { getKernelPermissionInstalls } from "./kernel/permission"
import { sliceWalletLeanSphincsKeyBytes } from "./leanSphincs"
import { getSliceWalletOwnerId, sliceWalletOwnerVerifiers } from "./ownerKey"
import type {
  SliceKernelClient,
  SliceKernelInstall,
  SliceKernelPermissionData,
  SliceKernelPolicy
} from "./types/kernel"
import type {
  SliceTimelockPolicy,
  SliceTimelockPolicyParameters,
  SliceWalletRecoveryGuardianKey,
  SliceWalletRecoveryGuardians
} from "./types/recovery"

export const sliceRecoveryTimelockDelaySec = 3 * 24 * 60 * 60
export const sliceRecoveryTimelockExpirationSec = 30 * 24 * 60 * 60
export const sliceWalletTimelockPolicyAddress =
  sliceWalletKernelAddresses.timelockPolicy

export const toSliceTimelockPolicy = ({
  delaySec = sliceRecoveryTimelockDelaySec,
  expirationSec = sliceRecoveryTimelockExpirationSec,
  guardian = zeroAddress,
  policyAddress = sliceWalletTimelockPolicyAddress
}: SliceTimelockPolicyParameters = {}): SliceTimelockPolicy => ({
  address: policyAddress,
  data: encodeAbiParameters(
    [
      { name: "delay", type: "uint48" },
      { name: "expirationPeriod", type: "uint48" },
      { name: "guardian", type: "address" }
    ],
    [delaySec, expirationSec, guardian]
  ),
  kind: "timelock",
  sliceTimelockPolicyParams: {
    delaySec,
    expirationSec,
    guardian,
    policyAddress,
    type: "slice-timelock"
  }
})

const recoveryCallPolicyParameter = {
  components: [
    { name: "callType", type: "bytes1" },
    { name: "target", type: "address" },
    { name: "selector", type: "bytes4" },
    { name: "valueLimit", type: "uint256" },
    {
      components: [
        { name: "condition", type: "uint8" },
        { name: "offset", type: "uint64" },
        { name: "params", type: "bytes32[]" }
      ],
      name: "rules",
      type: "tuple[]"
    }
  ],
  name: "permissions",
  type: "tuple[]"
} as const

/**
 * The recovery permission's ScopedCallPolicy: the account may record a proposal
 * with TimelockPolicy's `createProposal`, and its execution may only rotate
 * the root, uninstalling and installing WeightedValidator. The
 * timelock checks the proposal's id against its own and refuses a
 * `createProposal` outside the operation it validated.
 */
export const createRecoveryCallPolicy = ({
  chainId = 8453,
  factoryVersion
}: {
  chainId?: number
  factoryVersion?: string
} = {}): SliceKernelPolicy => {
  const deployment = resolveSliceWalletDeployment({ chainId, factoryVersion })
  return {
    address: deployment.manifest.contracts.scopedCallPolicy.address,
    data: encodeAbiParameters(
      [recoveryCallPolicyParameter],
      [
        [
          {
            callType: "0x00",
            rules: [],
            selector: toFunctionSelector(
              "createProposal(bytes32,bytes,uint256)"
            ),
            target: deployment.manifest.contracts.timelockPolicy.address,
            valueLimit: 0n
          },
          {
            callType: "0x00",
            rules: [],
            selector: toFunctionSelector(kernelValidatorLifecycleAbi[1]),
            target: deployment.rootValidator,
            valueLimit: 0n
          },
          {
            callType: "0x00",
            rules: [],
            selector: toFunctionSelector(kernelValidatorLifecycleAbi[0]),
            target: deployment.rootValidator,
            valueLimit: 0n
          }
        ]
      ]
    ),
    kind: "call"
  }
}

/** The most guardians a recovery names. */
export const sliceWalletRecoveryGuardianLimit = 16

/**
 * The most signatures one recovery operation carries, the last guardian's
 * included. Each composite key's is about 8 KB and 200,000 gas: eight
 * passkey guardians' pass the 128 KiB JSON-RPC body Slice ID's RPC route
 * takes, the operation hex-encoded, and ten the operation's fixed
 * verification gas (`sliceWalletRecoveryOperationGas`). A set may name more
 * guardians, as long as no more of them than this need to sign.
 */
export const sliceWalletRecoveryApprovalLimit = 7

// WeightedSigner keeps weights, their total and the threshold in uint24.
const maxRecoveryWeight = 0xffffff

const recoveryGuardiansParameters = [
  { name: "guardians", type: "address[]" },
  { name: "weights", type: "uint24[]" },
  { name: "threshold", type: "uint24" },
  { name: "salt", type: "bytes32" }
] as const

/**
 * The canonical form of a guardian set: checksummed signer ids in ascending
 * order, integer weights, and a threshold the guardians can reach together.
 * Refuses an empty or oversized set, the zero address and a guardian listed
 * twice.
 */
export const normalizeSliceWalletRecoveryGuardians = ({
  guardians,
  threshold
}: SliceWalletRecoveryGuardians): SliceWalletRecoveryGuardians => {
  if (
    guardians.length === 0 ||
    guardians.length > sliceWalletRecoveryGuardianLimit
  ) {
    throw new Error(
      `A recovery names between 1 and ${sliceWalletRecoveryGuardianLimit} guardians.`
    )
  }
  const normalized = guardians
    .map(({ address, weight }) => {
      const checksummed = getAddress(address)
      if (isAddressEqual(checksummed, zeroAddress)) {
        throw new Error("A recovery guardian cannot be the zero address.")
      }
      if (
        !Number.isSafeInteger(weight) ||
        weight < 1 ||
        weight > maxRecoveryWeight
      ) {
        throw new Error(
          "A recovery guardian's weight must be a positive integer."
        )
      }
      return { address: checksummed, weight }
    })
    .sort((left, right) => compareAddresses(left.address, right.address))
  for (let index = 1; index < normalized.length; index += 1) {
    const previous = normalized[index - 1]
    const current = normalized[index]
    if (
      previous !== undefined &&
      current !== undefined &&
      isAddressEqual(previous.address, current.address)
    ) {
      throw new Error("A recovery guardian is listed twice.")
    }
  }
  const totalWeight = normalized.reduce(
    (total, { weight }) => total + weight,
    0
  )
  if (
    !Number.isSafeInteger(threshold) ||
    threshold < 1 ||
    threshold > totalWeight ||
    totalWeight > maxRecoveryWeight
  ) {
    throw new Error("A recovery threshold must be reachable by its guardians.")
  }
  return { guardians: normalized, threshold }
}

/**
 * A guardian set read from JSON (storage, messages, a registry answer):
 * exactly `{ guardians: [{ address, weight }], threshold }`, normalized.
 */
export const parseSliceWalletRecoveryGuardians = (
  value: unknown
): SliceWalletRecoveryGuardians => {
  const isRecord = (input: unknown): input is Record<string, unknown> =>
    typeof input === "object" && input !== null && !Array.isArray(input)
  const hasOnly = (input: Record<string, unknown>, keys: readonly string[]) =>
    Object.keys(input).every((key) => keys.includes(key))
  if (
    !isRecord(value) ||
    !hasOnly(value, ["guardians", "threshold"]) ||
    !Array.isArray(value.guardians) ||
    typeof value.threshold !== "number"
  )
    throw new Error("Recovery guardians are invalid.")
  return normalizeSliceWalletRecoveryGuardians({
    guardians: value.guardians.map((guardian: unknown) => {
      if (
        !isRecord(guardian) ||
        !hasOnly(guardian, ["address", "weight"]) ||
        typeof guardian.address !== "string" ||
        !isAddress(guardian.address) ||
        typeof guardian.weight !== "number"
      )
        throw new Error("Recovery guardians are invalid.")
      return { address: guardian.address, weight: guardian.weight }
    }),
    threshold: value.threshold
  })
}

/**
 * A recovery code's composite key (`compositeKey.ts`): its secp256k1 key's
 * address (index 0) and its leanSPHINCS key under the leanSPHINCS verifier
 * (index 1), both signing, with no salt. Its id
 * (`getSliceWalletCompositeKeyId`) is the code's guardian.
 */
export const getSliceWalletRecoveryCodeCompositeKey = ({
  address,
  leanSphincs
}: {
  address: Address
  leanSphincs: Hex
}): Hex => {
  if (size(leanSphincs) !== sliceWalletLeanSphincsKeyBytes)
    throw new Error("A recovery code's leanSPHINCS key is 32 bytes.")
  return encodeSliceWalletCompositeKey({
    members: [
      getAddress(address),
      concat([sliceWalletOwnerVerifiers.leanSphincs, leanSphincs])
    ],
    threshold: 2
  })
}

/**
 * A guardian's id in WeightedSigner: a recovery code's composite key's, a
 * passkey's as an owner's (`getSliceWalletOwnerId`), or a wallet's address.
 */
export const getSliceWalletRecoveryGuardianId = (
  key: SliceWalletRecoveryGuardianKey
): Address => {
  if (key.kind === "wallet") return getAddress(key.address)
  if (key.kind === "passkey") return getSliceWalletOwnerId(key.publicKey)
  return getSliceWalletCompositeKeyId(
    getSliceWalletRecoveryCodeCompositeKey(key)
  )
}

/**
 * The guardian set of these keys, each one guardian at its weight (1 when
 * not given), recovering once the weights of those that sign reach
 * `threshold`. Slice ID weighs a recovery code with n other guardians and
 * k of them chosen in one of two ways: the code at weight k and threshold
 * k, so the code alone or any k of the others recover; or, to require the
 * code, the code at weight n − k + 1 and threshold n + 1, so only the code
 * with k of the others does.
 */
export const createSliceWalletRecoveryGuardians = ({
  keys,
  threshold
}: {
  keys: readonly (SliceWalletRecoveryGuardianKey & { weight?: number })[]
  threshold: number
}): SliceWalletRecoveryGuardians =>
  normalizeSliceWalletRecoveryGuardians({
    guardians: keys.map(({ weight = 1, ...key }) => ({
      address: getSliceWalletRecoveryGuardianId(key),
      weight
    })),
    threshold
  })

/** A recovery code alone: the one guardian, enough alone. */
export const createSliceWalletRecoveryKeyGuardians = ({
  address,
  leanSphincs
}: {
  address: Address
  leanSphincs: Hex
}): SliceWalletRecoveryGuardians =>
  createSliceWalletRecoveryGuardians({
    keys: [{ address, kind: "recovery-code", leanSphincs }],
    threshold: 1
  })

/**
 * WeightedSigner's install data for a recovery: the guardians (each a key's
 * signer id, an Ethereum key's address), their weights and the threshold,
 * and as its salt the setup's generation (`sliceWalletRecoveryGenerationLimit`).
 * The same setup is the same bytes on every chain, so every chain holds one
 * configuration hash and takes the same approvals; setting the same
 * guardians up again takes the next generation, and so another
 * configuration hash, which no earlier approval holds.
 */
export const encodeSliceWalletRecoveryGuardians = (
  recoveryGuardians: SliceWalletRecoveryGuardians,
  generation = 0
) => {
  assertRecoveryGeneration(generation)
  const { guardians, threshold } =
    normalizeSliceWalletRecoveryGuardians(recoveryGuardians)
  return encodeAbiParameters(recoveryGuardiansParameters, [
    guardians.map(({ address }) => address),
    guardians.map(({ weight }) => weight),
    threshold,
    toHex(generation, { size: 32 })
  ])
}

/**
 * Reads install data back, refusing any but the canonical encoding of a
 * guardian set at one of its generations.
 */
export const decodeSliceWalletRecoveryGuardians = (
  data: Hex
): { generation: number; recoveryGuardians: SliceWalletRecoveryGuardians } => {
  let decoded: {
    generation: number
    recoveryGuardians: SliceWalletRecoveryGuardians
  }
  try {
    const [addresses, weights, threshold, salt] = decodeAbiParameters(
      recoveryGuardiansParameters,
      data
    )
    if (addresses.length !== weights.length) throw new Error()
    decoded = {
      generation: Number(hexToBigInt(salt)),
      recoveryGuardians: normalizeSliceWalletRecoveryGuardians({
        guardians: addresses.map((address, index) => ({
          address,
          weight: weights[index] ?? 0
        })),
        threshold
      })
    }
    if (
      encodeSliceWalletRecoveryGuardians(
        decoded.recoveryGuardians,
        decoded.generation
      ).toLowerCase() !== data.toLowerCase()
    )
      throw new Error()
  } catch {
    throw new Error("Recovery guardian data is not canonical.")
  }
  return decoded
}

/**
 * The configuration hash of a setup of `recoveryGuardians`: the keccak of
 * its install data, which WeightedSigner stores and every guardian
 * approval binds.
 */
export const getSliceWalletRecoveryConfigurationHash = ({
  generation,
  recoveryGuardians
}: {
  generation: number
  recoveryGuardians: SliceWalletRecoveryGuardians
}) =>
  keccak256(encodeSliceWalletRecoveryGuardians(recoveryGuardians, generation))

/** Whether two guardian sets are the same guardians, weights and threshold. */
export const isSameSliceWalletRecoveryGuardians = (
  left: SliceWalletRecoveryGuardians,
  right: SliceWalletRecoveryGuardians
) =>
  encodeSliceWalletRecoveryGuardians(left).toLowerCase() ===
  encodeSliceWalletRecoveryGuardians(right).toLowerCase()

/** The guardians' total weight: what a threshold can be at most. */
export const getSliceWalletRecoveryGuardianWeight = ({
  guardians
}: Pick<SliceWalletRecoveryGuardians, "guardians">) =>
  guardians.reduce((total, { weight }) => total + weight, 0)

const compareAddresses = (left: Address, right: Address) => {
  const difference = hexToBigInt(left) - hexToBigInt(right)
  return difference < 0n ? -1 : difference > 0n ? 1 : 0
}

/**
 * How many times an account can set up one recovery configuration (the same
 * guardians, weights, threshold and timelock) over its life: its generations
 * 0 to 7.
 *
 * A removed permission id can never be installed again: ScopedCallPolicy
 * marks it deprecated for the account. So every setup of a configuration
 * takes an id of its own, and a configuration that returns (a wallet removed
 * and added back) installs under its next generation. A new recovery key or
 * a different set of wallets is another configuration, at generation 0
 * again: only an exact repeat moves the generation.
 *
 * The limit bounds every read. Setup reads each generation's state to pick a
 * fresh one, and recovery reads each one to find which is installed, both in
 * one call per chain: nothing lists a Kernel account's permissions, so a
 * generation past the last one read would be a recovery nobody can find.
 * Eight keeps those reads small and is more repeats than an account makes;
 * past it, setup asks for a different configuration (one more or one fewer
 * wallet, or a new key) and installs nothing.
 */
export const sliceWalletRecoveryGenerationLimit = 8

const assertRecoveryGeneration = (generation: number) => {
  if (
    !Number.isInteger(generation) ||
    generation < 0 ||
    generation >= sliceWalletRecoveryGenerationLimit
  )
    throw new Error(
      `A recovery generation is 0 to ${sliceWalletRecoveryGenerationLimit - 1}.`
    )
}

/**
 * The first four bytes of the hash of the permission's modules: each policy
 * and the signer, with its install data. The signer's carries the
 * generation as its salt, so each setup of the same guardians has an id of
 * its own.
 */
const getRecoveryPermissionId = ({
  policies,
  signerData,
  signerModule
}: {
  policies: readonly SliceKernelPolicy[]
  signerData: Hex
  signerModule: Address
}) =>
  slice(
    keccak256(
      encodeAbiParameters(
        [
          { name: "policies", type: "bytes[]" },
          { name: "signerModule", type: "address" },
          { name: "signerData", type: "bytes" }
        ],
        [
          policies.map((policy) => concat([policy.address, policy.data])),
          signerModule,
          signerData
        ]
      )
    ),
    0,
    4
  )

type RecoveryPermissionParameters = {
  chainId?: number
  factoryVersion?: string
  recoveryGuardians: SliceWalletRecoveryGuardians
  recoveryTimelock?: SliceTimelockPolicyParameters
}

/**
 * The recovery permission: the call policy (the root validator's rotation
 * alone), the timelock, and WeightedSigner holding the guardians under the
 * generation's salt. Its id derives from all three, so each guardian set is
 * its own permission and each new setup of the same set another one. An
 * account is created with generation 0.
 */
export const createRecoveryPermission = ({
  chainId = 8453,
  factoryVersion,
  generation = 0,
  recoveryGuardians,
  recoveryTimelock
}: RecoveryPermissionParameters & {
  /** Which setup of this configuration (`sliceWalletRecoveryGenerationLimit`). */
  generation?: number
}): SliceKernelPermissionData => {
  assertRecoveryGeneration(generation)
  const deployment = resolveSliceWalletDeployment({ chainId, factoryVersion })
  const signerModule = deployment.manifest.contracts.weightedSigner.address
  const policies = [
    createRecoveryCallPolicy({
      chainId,
      factoryVersion: deployment.profile.id
    }),
    toSliceTimelockPolicy({
      ...recoveryTimelock,
      policyAddress: deployment.manifest.contracts.timelockPolicy.address
    })
  ]
  const signerData = encodeSliceWalletRecoveryGuardians(
    recoveryGuardians,
    generation
  )
  return {
    id: getRecoveryPermissionId({
      policies,
      signerData,
      signerModule
    }),
    policies,
    signer: { address: signerModule, data: signerData }
  }
}

/** A configuration's recovery permission at every generation, in order. */
export const getSliceWalletRecoveryPermissionGenerations = (
  parameters: RecoveryPermissionParameters
) =>
  Array.from({ length: sliceWalletRecoveryGenerationLimit }, (_, generation) =>
    createRecoveryPermission({ ...parameters, generation })
  )

/**
 * Which generation of a configuration a permission id is: null when it is
 * none of them (another configuration's, or other timelock settings).
 */
export const getSliceWalletRecoveryPermissionGeneration = ({
  permissionId,
  ...parameters
}: RecoveryPermissionParameters & { permissionId: Hex }) => {
  const generation = getSliceWalletRecoveryPermissionGenerations(
    parameters
  ).findIndex(({ id }) => id.toLowerCase() === permissionId.toLowerCase())
  return generation === -1 ? null : generation
}

type BuildRecoveryPermissionInitConfigParameters = {
  chainId?: number
  client?: SliceKernelClient
  factoryVersion?: string
  /** Which setup of this configuration; an account's creation is the first. */
  generation?: number
  recoveryGuardians: SliceWalletRecoveryGuardians
  recoveryTimelock?: SliceTimelockPolicyParameters
}

export const buildRecoveryPermissionInitConfig = async ({
  chainId,
  factoryVersion,
  generation,
  recoveryGuardians,
  recoveryTimelock
}: BuildRecoveryPermissionInitConfigParameters) => {
  const permission = createRecoveryPermission({
    ...(chainId === undefined ? {} : { chainId }),
    ...(factoryVersion === undefined ? {} : { factoryVersion }),
    ...(generation === undefined ? {} : { generation }),
    recoveryGuardians,
    ...(recoveryTimelock === undefined ? {} : { recoveryTimelock })
  })
  return {
    initConfig: getKernelPermissionInstalls(permission),
    permissionId: permission.id
  }
}

/**
 * Reads the guardians from an account's recovery install packages, refusing
 * anything but the canonical recovery permission for them: the first
 * generation, the only one an account is created with.
 */
export const assertRecoveryPermissionInitConfig = async ({
  chainId,
  client: _client,
  factoryVersion,
  initConfig
}: {
  chainId?: number
  client?: SliceKernelClient
  factoryVersion?: string
  initConfig: readonly SliceKernelInstall[]
}) => {
  const deployment = resolveSliceWalletDeployment({
    chainId: chainId ?? 8453,
    factoryVersion
  })
  const signer = initConfig.at(-1)
  if (
    initConfig.length !== 3 ||
    signer === undefined ||
    !isAddressEqual(
      signer.module,
      deployment.manifest.contracts.weightedSigner.address
    ) ||
    size(signer.moduleData) <= 32
  ) {
    throw new Error("Wallet recovery init config is not canonical.")
  }
  let recoveryGuardians: SliceWalletRecoveryGuardians
  try {
    recoveryGuardians = decodeSliceWalletRecoveryGuardians(
      slice(signer.moduleData, 32)
    ).recoveryGuardians
  } catch {
    throw new Error("Wallet recovery init config is not canonical.")
  }
  const expected = await buildRecoveryPermissionInitConfig({
    chainId: chainId ?? 8453,
    factoryVersion: deployment.profile.id,
    recoveryGuardians
  })
  const canonical = expected.initConfig.every((install, index) => {
    const received = initConfig[index]
    return (
      received !== undefined &&
      install.moduleType === received.moduleType &&
      isAddressEqual(install.module, received.module) &&
      install.moduleData.toLowerCase() === received.moduleData.toLowerCase() &&
      install.internalData.toLowerCase() === received.internalData.toLowerCase()
    )
  })
  if (!canonical) {
    throw new Error("Wallet recovery init config is not canonical.")
  }
  return { permissionId: expected.permissionId, recoveryGuardians }
}
