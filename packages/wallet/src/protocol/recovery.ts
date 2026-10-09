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
  zeroAddress
} from "viem"
import { sliceWalletKernelAddresses } from "./constants"
import { kernelWebAuthnValidatorLifecycleAbi } from "./kernel/abi"
import { resolveSliceWalletDeployment } from "./kernel/deploymentProfiles"
import { getKernelPermissionInstalls } from "./kernel/permission"
import type {
  SliceKernelClient,
  SliceKernelInstall,
  SliceKernelPermissionData,
  SliceKernelPolicy
} from "./types/kernel"
import type {
  SliceTimelockPolicy,
  SliceTimelockPolicyParameters,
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
 * The recovery permission's CallPolicy: the account may record a proposal
 * with TimelockPolicy's `createProposal`, and its execution may only rotate
 * the root, uninstalling and installing the WebAuthn root validator. The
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
    address: deployment.manifest.contracts.callPolicy.address,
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
            selector: toFunctionSelector(
              kernelWebAuthnValidatorLifecycleAbi[1]
            ),
            target: deployment.rootValidator,
            valueLimit: 0n
          },
          {
            callType: "0x00",
            rules: [],
            selector: toFunctionSelector(
              kernelWebAuthnValidatorLifecycleAbi[0]
            ),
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

// WeightedECDSASigner keeps weights, their total and the threshold in uint24.
const maxRecoveryWeight = 0xffffff

const recoveryGuardiansParameters = [
  { name: "guardians", type: "address[]" },
  { name: "weights", type: "uint24[]" },
  { name: "threshold", type: "uint24" }
] as const

/**
 * The canonical form of a guardian set: checksummed addresses in ascending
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
 * The guardian set recovery setup installs: one guardian, weight 1, enough
 * alone. A recovery key created in the browser, or one wallet.
 */
export const createSliceWalletRecoveryKeyGuardians = (
  address: Address
): SliceWalletRecoveryGuardians =>
  normalizeSliceWalletRecoveryGuardians({
    guardians: [{ address, weight: 1 }],
    threshold: 1
  })

/** WeightedECDSASigner's install data: guardians, their weights, the threshold. */
export const encodeSliceWalletRecoveryGuardians = (
  recoveryGuardians: SliceWalletRecoveryGuardians
) => {
  const { guardians, threshold } =
    normalizeSliceWalletRecoveryGuardians(recoveryGuardians)
  return encodeAbiParameters(recoveryGuardiansParameters, [
    guardians.map(({ address }) => address),
    guardians.map(({ weight }) => weight),
    threshold
  ])
}

/** Reads install data back, refusing any but the canonical encoding. */
export const decodeSliceWalletRecoveryGuardians = (
  data: Hex
): SliceWalletRecoveryGuardians => {
  let recoveryGuardians: SliceWalletRecoveryGuardians
  try {
    const [addresses, weights, threshold] = decodeAbiParameters(
      recoveryGuardiansParameters,
      data
    )
    if (addresses.length !== weights.length) throw new Error()
    recoveryGuardians = normalizeSliceWalletRecoveryGuardians({
      guardians: addresses.map((address, index) => ({
        address,
        weight: weights[index] ?? 0
      })),
      threshold
    })
  } catch {
    throw new Error("Recovery guardian data is not canonical.")
  }
  if (
    encodeSliceWalletRecoveryGuardians(recoveryGuardians).toLowerCase() !==
    data.toLowerCase()
  ) {
    throw new Error("Recovery guardian data is not canonical.")
  }
  return recoveryGuardians
}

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

/**
 * The recovery permission: the call policy (the root validator's rotation
 * alone), the timelock, and WeightedECDSASigner holding the guardians. Its
 * id derives from all three, so each guardian set is its own permission.
 */
export const createRecoveryPermission = ({
  chainId = 8453,
  factoryVersion,
  recoveryGuardians,
  recoveryTimelock
}: {
  chainId?: number
  factoryVersion?: string
  recoveryGuardians: SliceWalletRecoveryGuardians
  recoveryTimelock?: SliceTimelockPolicyParameters
}): SliceKernelPermissionData => {
  const deployment = resolveSliceWalletDeployment({ chainId, factoryVersion })
  const signerModule = deployment.manifest.contracts.weightedEcdsaSigner.address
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
  const signerData = encodeSliceWalletRecoveryGuardians(recoveryGuardians)
  return {
    id: getRecoveryPermissionId({ policies, signerData, signerModule }),
    policies,
    signer: { address: signerModule, data: signerData }
  }
}

type BuildRecoveryPermissionInitConfigParameters = {
  chainId?: number
  client?: SliceKernelClient
  factoryVersion?: string
  recoveryGuardians: SliceWalletRecoveryGuardians
  recoveryTimelock?: SliceTimelockPolicyParameters
}

export const buildRecoveryPermissionInitConfig = async ({
  chainId,
  factoryVersion,
  recoveryGuardians,
  recoveryTimelock
}: BuildRecoveryPermissionInitConfigParameters) => {
  const permission = createRecoveryPermission({
    ...(chainId === undefined ? {} : { chainId }),
    ...(factoryVersion === undefined ? {} : { factoryVersion }),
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
 * anything but the canonical recovery permission for them.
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
      deployment.manifest.contracts.weightedEcdsaSigner.address
    ) ||
    size(signer.moduleData) <= 32
  ) {
    throw new Error("Wallet recovery init config is not canonical.")
  }
  let recoveryGuardians: SliceWalletRecoveryGuardians
  try {
    recoveryGuardians = decodeSliceWalletRecoveryGuardians(
      slice(signer.moduleData, 32)
    )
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
