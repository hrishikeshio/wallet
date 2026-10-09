import {
  type Address,
  concat,
  decodeAbiParameters,
  decodeFunctionResult,
  encodeFunctionData,
  type Hex,
  isAddressEqual,
  isHex,
  numberToHex,
  pad,
  size,
  type WalletClient,
  zeroAddress
} from "viem"
import {
  type BundlerClient,
  entryPoint09Abi,
  entryPoint09Address,
  type SmartAccount,
  toPackedUserOperation,
  type UserOperation
} from "viem/account-abstraction"
import { toAccount } from "viem/accounts"
import { getCode, multicall, readContract } from "viem/actions"
import { getAction } from "viem/utils"
import { createKernelV4Account } from "./kernel/account"
import { encodeKernelCalls } from "./kernel/execution"
import { encodeSliceWalletRootValidatorData } from "./protocol/accountPrediction"
import {
  buildRecoveryPermissionInitConfig,
  createRecoveryPermission,
  getSliceWalletRecoveryFinalizationTypedData,
  normalizeSliceWalletRecoveryGuardians,
  type SliceKernelAccount,
  type SliceKernelClient,
  type SliceKernelFactoryArgs,
  type SliceKernelPermission,
  type SliceKernelPermissionData,
  type SliceKernelValidator,
  type SliceTimelockPolicyParameters,
  type SliceWalletRecoveryGuardians,
  type SliceWalletRegisteredRootCredential,
  sliceWalletTimelockPolicyAddress
} from "./protocol/index"
import {
  buildKernelInstallTypedData,
  encodeKernelInstallPackagesCall,
  encodeKernelPermissionSignature,
  encodeKernelPermissionUninstallCalls,
  getKernelPermissionInstalls,
  kernelAccountAbi,
  kernelDummyEcdsaSignature,
  kernelWebAuthnValidatorLifecycleAbi,
  resolveSliceWalletDeployment
} from "./protocol/kernel"
import { createSliceWalletRootValidator } from "./rootValidator"
import { getSliceWalletRotationNextNonce } from "./rotation/log"
import {
  getSliceWalletRotationNonceKey,
  prepareSliceWalletReplayableOperationGroups
} from "./rotation/operation"
import type {
  CreateDeployedRecoveryPermissionAccountParameters,
  CreateRecoveryPermissionAccountParameters,
  RecoveryUserOperationGas,
  SliceRecoveryProposalStatus,
  SliceWalletRecoveryCall,
  SliceWalletRecoveryProposal
} from "./types/recovery"
import type { SliceWalletRegistryCredential } from "./types/registry"
import type {
  SliceWalletReplayableUserOperation,
  SliceWalletRotationLog
} from "./types/rotation"

const timelockPolicySignatureIndex = 1

const timelockPolicyAbi = [
  {
    inputs: [
      { name: "id", type: "bytes32" },
      { name: "account", type: "address" },
      { name: "callData", type: "bytes" },
      { name: "nonce", type: "uint256" }
    ],
    name: "cancelProposal",
    outputs: [],
    stateMutability: "nonpayable",
    type: "function"
  },
  {
    inputs: [
      { name: "account", type: "address" },
      { name: "callData", type: "bytes" },
      { name: "nonce", type: "uint256" },
      { name: "id", type: "bytes32" },
      { name: "wallet", type: "address" }
    ],
    name: "getProposal",
    outputs: [
      { name: "status", type: "uint8" },
      { name: "validAfter", type: "uint256" },
      { name: "validUntil", type: "uint256" }
    ],
    stateMutability: "view",
    type: "function"
  }
] as const

const timelockPolicyConfigAbi = [
  {
    inputs: [
      { name: "", type: "bytes32" },
      { name: "", type: "address" }
    ],
    name: "timelockConfig",
    outputs: [
      { name: "delay", type: "uint48" },
      { name: "expirationPeriod", type: "uint48" },
      { name: "guardian", type: "address" },
      { name: "initialized", type: "bool" }
    ],
    stateMutability: "view",
    type: "function"
  }
] as const

const recoveryProposalStatuses = [
  "none",
  "pending",
  "executed",
  "cancelled"
] as const satisfies readonly SliceRecoveryProposalStatus[]

const getRecoveryProposalStatus = (
  status: number
): SliceRecoveryProposalStatus => {
  const proposalStatus = recoveryProposalStatuses[status]
  if (proposalStatus === undefined) {
    throw new Error(`Unknown recovery proposal status: ${status}.`)
  }
  return proposalStatus
}

const toTimelockPolicyId = (permissionId: Hex) =>
  pad(permissionId, { dir: "right", size: 32 })

export const getSliceWalletRegistryRecoveryInitConfig = async ({
  chainId,
  client,
  credential
}: {
  chainId?: number
  client: SliceKernelClient
  credential: SliceWalletRegistryCredential
}) => {
  if (
    credential.recoveryPermissionId === null ||
    credential.recoveryGuardians === null
  ) {
    return undefined
  }
  const recovery = await buildRecoveryPermissionInitConfig({
    chainId: chainId ?? client.chain?.id ?? 8453,
    factoryVersion: credential.factoryVersion,
    client,
    recoveryGuardians: credential.recoveryGuardians
  })
  if (
    recovery.permissionId.toLowerCase() !==
    credential.recoveryPermissionId.toLowerCase()
  ) {
    throw new Error("Registry recovery metadata is inconsistent.")
  }
  return recovery.initConfig
}

const missingDeployedRoot = async () => {
  throw new Error(
    "Recovery of a deployed account cannot use the root validator."
  )
}

const deployedRecoveryAccountMarker = Symbol("SliceWalletDeployedRecovery")
const isDeployedRecoveryAccount = (account: SmartAccount) =>
  (
    account as SmartAccount & {
      [deployedRecoveryAccountMarker]?: true
    }
  )[deployedRecoveryAccountMarker] === true

const createDeployedRecoveryRootValidator = (
  address: Address
): SliceKernelValidator => ({
  address,
  getEnableData: async () => "0x",
  getStubSignature: missingDeployedRoot,
  signHash: missingDeployedRoot
})

const createRecoveryKernelAccount = ({
  address,
  accountIndex,
  chainId,
  client,
  enableSignature,
  factoryVersion,
  getCounterfactualFactoryArgs,
  permission,
  rootValidator
}: {
  address: Address
  accountIndex: bigint
  chainId: number
  client: SliceKernelClient
  enableSignature?: Hex
  factoryVersion?: string
  getCounterfactualFactoryArgs?: () => Promise<SliceKernelFactoryArgs>
  permission: SliceKernelPermission
  rootValidator: SliceKernelValidator
}) => {
  const deployment = resolveSliceWalletDeployment({ chainId, factoryVersion })
  return createKernelV4Account({
    address,
    client,
    ...(enableSignature === undefined ? {} : { enableSignature }),
    entryPoint: deployment.entryPoint,
    ...(deployment.erc6492BootstrapFactory === undefined
      ? {}
      : {
          erc6492BootstrapFactory: deployment.erc6492BootstrapFactory
        }),
    factory: deployment.factory,
    ...(getCounterfactualFactoryArgs === undefined
      ? {}
      : { getCounterfactualFactoryArgs }),
    implementation: deployment.implementation,
    nonce: accountIndex,
    permission,
    permissionPreinstalled: true,
    rootValidator,
    staker: deployment.staker
  })
}

/**
 * The recovery permission with one guardian as its Kernel signer: a
 * guardian whose weight alone reaches the threshold (the recovery key, or a
 * wallet set up alone), finalizing each chain-bound operation by itself.
 * Recoveries that need several guardians collect their approvals and attach
 * them with `attachSliceWalletRecoverySignature` instead.
 */
const createRecoveryGuardianPermission = ({
  chainId,
  factoryVersion,
  getConfigurationEpoch,
  guardian,
  recoveryGuardians,
  recoveryTimelock
}: Pick<
  CreateRecoveryPermissionAccountParameters,
  | "chainId"
  | "factoryVersion"
  | "getConfigurationEpoch"
  | "guardian"
  | "recoveryGuardians"
  | "recoveryTimelock"
>): SliceKernelPermission => {
  const permission = createRecoveryPermission({
    chainId,
    ...(factoryVersion === undefined ? {} : { factoryVersion }),
    recoveryGuardians,
    ...(recoveryTimelock === undefined ? {} : { recoveryTimelock })
  })
  const { guardians, threshold } =
    normalizeSliceWalletRecoveryGuardians(recoveryGuardians)
  const weight =
    guardians.find(({ address }) => isAddressEqual(address, guardian.address))
      ?.weight ?? 0
  if (weight < threshold) {
    throw new Error(
      "This guardian can't recover the account alone: the other guardians must approve."
    )
  }
  const signerModule = permission.signer.address
  return {
    ...permission,
    signer: {
      ...permission.signer,
      account: toAccount({
        address: guardian.address,
        // Kernel's permission signer signs the operation hash; this guardian
        // finalizes it as WeightedECDSASigner reads it, under the chain-bound
        // domain these operations use.
        async signMessage({ message }) {
          if (typeof message === "string" || typeof message.raw !== "string")
            throw new Error("A recovery guardian signs operation hashes only.")
          return guardian.signTypedData(
            getSliceWalletRecoveryFinalizationTypedData({
              chainId,
              configurationEpoch: await getConfigurationEpoch(),
              replayable: false,
              signerModule,
              userOperationHash: message.raw
            })
          )
        },
        async signTransaction() {
          throw new Error("A recovery guardian does not sign transactions.")
        },
        signTypedData: (typedData) => guardian.signTypedData(typedData)
      }),
      stubSignature: kernelDummyEcdsaSignature
    }
  }
}

export const createRecoveryPermissionAccount = async ({
  address,
  accountIndex,
  chainId,
  client,
  credential,
  enableSignature,
  factoryVersion,
  getConfigurationEpoch,
  getCounterfactualFactoryArgs,
  guardian,
  recoveryGuardians,
  recoveryTimelock
}: CreateRecoveryPermissionAccountParameters) => {
  const permission = createRecoveryGuardianPermission({
    chainId,
    ...(factoryVersion === undefined ? {} : { factoryVersion }),
    getConfigurationEpoch,
    guardian,
    recoveryGuardians,
    ...(recoveryTimelock === undefined ? {} : { recoveryTimelock })
  })
  const account = await createRecoveryKernelAccount({
    address,
    accountIndex,
    chainId,
    client,
    ...(enableSignature === undefined ? {} : { enableSignature }),
    ...(getCounterfactualFactoryArgs === undefined
      ? {}
      : { getCounterfactualFactoryArgs }),
    ...(factoryVersion === undefined ? {} : { factoryVersion }),
    permission,
    rootValidator: createSliceWalletRootValidator({
      chainId,
      credential,
      ...(factoryVersion === undefined ? {} : { factoryVersion })
    })
  })
  return { ...account, recoveryPermissionId: permission.id }
}

export const createDeployedRecoveryPermissionAccount = async ({
  address,
  accountIndex,
  chainId,
  client,
  factoryVersion,
  getConfigurationEpoch,
  guardian,
  recoveryGuardians,
  recoveryTimelock
}: CreateDeployedRecoveryPermissionAccountParameters) => {
  const permission = createRecoveryGuardianPermission({
    chainId,
    ...(factoryVersion === undefined ? {} : { factoryVersion }),
    getConfigurationEpoch,
    guardian,
    recoveryGuardians,
    ...(recoveryTimelock === undefined ? {} : { recoveryTimelock })
  })
  const account = await createRecoveryKernelAccount({
    address,
    accountIndex,
    chainId,
    client,
    ...(factoryVersion === undefined ? {} : { factoryVersion }),
    getCounterfactualFactoryArgs: async () => ({
      factory: undefined,
      factoryData: undefined
    }),
    permission,
    rootValidator: createDeployedRecoveryRootValidator(
      resolveSliceWalletDeployment({ chainId, factoryVersion }).rootValidator
    )
  })
  return {
    ...account,
    [deployedRecoveryAccountMarker]: true,
    recoveryPermissionId: permission.id
  }
}

type BuildRecoveryPermissionCallsParameters = {
  account: Address
  chainId?: number
  client: SliceKernelClient
  factoryVersion?: string
  recoveryGuardians: SliceWalletRecoveryGuardians
  recoveryTimelock?: SliceTimelockPolicyParameters
}

const getRecoveryPermissionInstalled = async ({
  account,
  client,
  permission
}: {
  account: Address
  client: SliceKernelClient
  permission: SliceKernelPermissionData
}) => {
  const code = await getAction(client, getCode, "getCode")({ address: account })
  if (code === undefined || code === "0x") return false
  const installed = await getAction(
    client,
    multicall,
    "multicall"
  )({
    allowFailure: false,
    contracts: getKernelPermissionInstalls(permission).map((install) => ({
      abi: kernelAccountAbi,
      address: account,
      args: [install.moduleType, install.module, permission.id] as const,
      functionName: "isModuleInstalled" as const
    }))
  })
  return installed.every(Boolean)
}

export const buildRecoveryPermissionInstallCalls = async ({
  account,
  chainId,
  client,
  factoryVersion,
  recoveryGuardians,
  recoveryTimelock
}: BuildRecoveryPermissionCallsParameters): Promise<{
  calls: SliceWalletRecoveryCall[]
  permissionId: Hex
}> => {
  const permission = createRecoveryPermission({
    ...(chainId === undefined ? {} : { chainId }),
    ...(factoryVersion === undefined ? {} : { factoryVersion }),
    recoveryGuardians,
    ...(recoveryTimelock === undefined ? {} : { recoveryTimelock })
  })
  const installed = await getRecoveryPermissionInstalled({
    account,
    client,
    permission
  })
  return {
    calls: installed
      ? []
      : [
          {
            data: encodeKernelInstallPackagesCall(
              getKernelPermissionInstalls(permission)
            ),
            to: account,
            value: 0n
          }
        ],
    permissionId: permission.id
  }
}

export const buildRecoveryPermissionUninstallCalls = async ({
  account,
  chainId,
  client,
  factoryVersion,
  recoveryGuardians,
  recoveryTimelock
}: BuildRecoveryPermissionCallsParameters): Promise<{
  calls: SliceWalletRecoveryCall[]
  permissionId: Hex
}> => {
  const permission = createRecoveryPermission({
    ...(chainId === undefined ? {} : { chainId }),
    ...(factoryVersion === undefined ? {} : { factoryVersion }),
    recoveryGuardians,
    ...(recoveryTimelock === undefined ? {} : { recoveryTimelock })
  })
  const installed = await getRecoveryPermissionInstalled({
    account,
    client,
    permission
  })
  return {
    calls: installed
      ? encodeKernelPermissionUninstallCalls(account, permission)
      : [],
    permissionId: permission.id
  }
}

export const buildRecoveryEnableTypedData = async (
  parameters: Omit<
    CreateRecoveryPermissionAccountParameters,
    | "enableSignature"
    | "getConfigurationEpoch"
    | "getCounterfactualFactoryArgs"
    | "guardian"
  >
) => {
  const permission = createRecoveryPermission({
    chainId: parameters.chainId,
    ...(parameters.factoryVersion === undefined
      ? {}
      : { factoryVersion: parameters.factoryVersion }),
    recoveryGuardians: parameters.recoveryGuardians,
    ...(parameters.recoveryTimelock === undefined
      ? {}
      : { recoveryTimelock: parameters.recoveryTimelock })
  })
  const code = await getAction(
    parameters.client,
    getCode,
    "getCode"
  )({
    address: parameters.address
  })
  const nonce =
    code === undefined || code === "0x"
      ? 0n
      : await getAction(
          parameters.client,
          readContract,
          "readContract"
        )({
          abi: kernelAccountAbi,
          address: parameters.address,
          args: [0n],
          functionName: "nonce"
        })
  return buildKernelInstallTypedData({
    account: parameters.address,
    chainId: parameters.chainId,
    nonce,
    packages: getKernelPermissionInstalls(permission)
  })
}

export const buildRecoveryRotationCalls = (
  newCredential: SliceWalletRegisteredRootCredential,
  deploymentSelector: { chainId?: number; factoryVersion?: string } = {}
): SliceWalletRecoveryCall[] => {
  const deployment = resolveSliceWalletDeployment({
    chainId: deploymentSelector.chainId ?? 8453,
    factoryVersion: deploymentSelector.factoryVersion
  })
  return [
    {
      data: encodeFunctionData({
        abi: kernelWebAuthnValidatorLifecycleAbi,
        args: ["0x"],
        functionName: "onUninstall"
      }),
      to: deployment.rootValidator,
      value: 0n
    },
    {
      data: encodeFunctionData({
        abi: kernelWebAuthnValidatorLifecycleAbi,
        args: [encodeSliceWalletRootValidatorData(newCredential)],
        functionName: "onInstall"
      }),
      to: deployment.rootValidator,
      value: 0n
    }
  ]
}

export const buildRecoveryNoOpCall = (): SliceWalletRecoveryCall => ({
  data: "0x",
  to: zeroAddress,
  value: 0n
})

export const buildRecoveryNoOpCallData = () =>
  encodeKernelCalls([buildRecoveryNoOpCall()])

export const encodeRecoveryProposalSignature = ({
  callData,
  nonce
}: {
  callData: Hex
  nonce: bigint
}) =>
  concat([
    numberToHex(size(callData), { size: 32 }),
    callData,
    numberToHex(nonce, { size: 32 })
  ])

export const encodeRecoveryProposalUserOperationSignature = ({
  callData,
  nonce,
  signature
}: {
  callData: Hex
  nonce: bigint
  signature: Hex
}) => {
  if (!isHex(signature)) {
    throw new Error("Recovery proposal signature is invalid.")
  }
  let decodedSignatures: readonly Hex[]
  try {
    ;[decodedSignatures] = decodeAbiParameters(
      [{ name: "signatures", type: "bytes[]" }],
      signature
    )
  } catch {
    throw new Error("Recovery proposal signatures require permission mode.")
  }
  if (decodedSignatures.length !== 3) {
    throw new Error("Recovery proposal signatures require permission mode.")
  }
  const signatures = [...decodedSignatures]
  signatures[timelockPolicySignatureIndex] = encodeRecoveryProposalSignature({
    callData,
    nonce
  })
  return encodeKernelPermissionSignature({
    policySignatures: signatures.slice(0, -1),
    signerSignature: signatures.at(-1) ?? "0x"
  })
}

export const withRecoveryProposalSignature = <
  const TAccount extends SmartAccount
>({
  account,
  callData,
  nonce
}: {
  account: TAccount
  callData: Hex
  nonce: bigint
}): TAccount => ({
  ...account,
  signUserOperation: async (userOperation) =>
    encodeRecoveryProposalUserOperationSignature({
      callData,
      nonce,
      signature: await account.signUserOperation(userOperation)
    })
})

/**
 * The recovery permission's replayable nonce key: every chain's proposals
 * and executions share its sequence, so each is signed once for all of them.
 */
export const getSliceWalletRecoveryNonceKey = (permissionId: Hex) =>
  getSliceWalletRotationNonceKey({ kind: "permission", permissionId })

/**
 * The operations that propose a recovery on every chain: one per group, a
 * no-op at the permission's next replayable nonce that proposes `calls` at
 * the nonce after it. Each group's `hash` is what the recovery signer (every
 * guardian) signs once; `attachSliceWalletRecoverySignature` then completes
 * the operation with `proposal`.
 */
export const prepareSliceWalletRecoveryProposal = ({
  account,
  calls,
  chainGas,
  groupOf,
  log,
  permissionId
}: {
  account: Address
  /** What the execution will run: the rotation of the root. */
  calls: readonly SliceWalletRecoveryCall[]
  chainGas: readonly { chainId: number; gas: RecoveryUserOperationGas }[]
  groupOf?: (chainId: number) => string
  log: SliceWalletRotationLog
  permissionId: Hex
}) => {
  const nonce = getSliceWalletRotationNextNonce({
    authority: { kind: "permission", permissionId },
    entries: log.entries
  })
  const proposal: SliceWalletRecoveryProposal = {
    callData: encodeKernelCalls(calls),
    nonce: nonce + 1n
  }
  return {
    groups: prepareSliceWalletReplayableOperationGroups({
      account,
      callData: buildRecoveryNoOpCallData(),
      chainGas,
      ...(groupOf === undefined ? {} : { groupOf }),
      nonce
    }),
    proposal
  }
}

/**
 * The operations that execute a matured proposal, one per group: exactly
 * the callData and nonce the proposal committed to.
 */
export const prepareSliceWalletRecoveryExecution = ({
  account,
  chainGas,
  groupOf,
  proposal
}: {
  account: Address
  chainGas: readonly { chainId: number; gas: RecoveryUserOperationGas }[]
  groupOf?: (chainId: number) => string
  proposal: SliceWalletRecoveryProposal
}) =>
  prepareSliceWalletReplayableOperationGroups({
    account,
    callData: proposal.callData,
    chainGas,
    ...(groupOf === undefined ? {} : { groupOf }),
    nonce: proposal.nonce
  })

/**
 * A recovery operation's full signature: the recovery permission's call
 * policy slot (empty), its timelock slot (the proposal for a proposal, empty
 * for an execution) and the signer's signature over the group's `hash`, as
 * the signer module verifies it (one ECDSA signature, or M guardians'
 * encoded by their signer). The timelock encoding lives here alone.
 */
export const attachSliceWalletRecoverySignature = ({
  proposal,
  signerSignature,
  userOperation
}: {
  /** Set for a proposal: what it proposes. */
  proposal?: SliceWalletRecoveryProposal
  signerSignature: Hex
  userOperation: SliceWalletReplayableUserOperation
}): SliceWalletReplayableUserOperation => {
  if (
    proposal !== undefined &&
    (userOperation.callData.toLowerCase() !==
      buildRecoveryNoOpCallData().toLowerCase() ||
      proposal.nonce !== userOperation.nonce + 1n)
  ) {
    throw new Error("A recovery proposal is a no-op proposing the next nonce.")
  }
  const policySignatures: Hex[] = ["0x", "0x"]
  if (proposal !== undefined)
    policySignatures[timelockPolicySignatureIndex] =
      encodeRecoveryProposalSignature(proposal)
  return {
    ...userOperation,
    signature: encodeKernelPermissionSignature({
      policySignatures,
      signerSignature
    })
  }
}

export const buildRecoveryCancelCall = ({
  account,
  callData,
  nonce,
  permissionId
}: {
  account: Address
  callData: Hex
  nonce: bigint
  permissionId: Hex
}): SliceWalletRecoveryCall => ({
  data: encodeFunctionData({
    abi: timelockPolicyAbi,
    args: [toTimelockPolicyId(permissionId), account, callData, nonce],
    functionName: "cancelProposal"
  }),
  to: sliceWalletTimelockPolicyAddress,
  value: 0n
})

export const proposeRecovery = ({
  account,
  bundlerClient,
  callData,
  nonce,
  paymaster
}: {
  account: SmartAccount
  bundlerClient: BundlerClient
  callData: Hex
  nonce: bigint
  paymaster?: Parameters<BundlerClient["sendUserOperation"]>[0]["paymaster"]
}) =>
  bundlerClient.sendUserOperation({
    account: withRecoveryProposalSignature({ account, callData, nonce }),
    calls: [buildRecoveryNoOpCall()],
    ...(paymaster === undefined ? {} : { paymaster })
  })

export const executeRecovery = ({
  account,
  bundlerClient,
  calls,
  paymaster
}: {
  account: SmartAccount
  bundlerClient: BundlerClient
  calls: readonly SliceWalletRecoveryCall[]
  paymaster?: Parameters<BundlerClient["sendUserOperation"]>[0]["paymaster"]
}) =>
  bundlerClient.sendUserOperation({
    account,
    calls,
    ...(paymaster === undefined ? {} : { paymaster })
  })

/**
 * A recovery operation its signer submits to EntryPoint itself
 * (`submitRecoveryHandleOps`). An account not deployed yet deploys through
 * KernelFactory directly: no bundler validates the operation, so it needs no
 * staked factory, and recovery never depends on Slice's Staker being
 * provisioned or approving KernelFactory on the chain.
 */
export const buildRecoveryUserOperation = async ({
  account,
  calls,
  chainId,
  gas
}: {
  account: SliceKernelAccount
  calls: readonly SliceWalletRecoveryCall[]
  chainId: number
  gas: RecoveryUserOperationGas
}) => {
  const { factory, factoryData } = await account.getCounterfactualFactoryArgs()
  if (
    isDeployedRecoveryAccount(account) &&
    (factory !== undefined || factoryData !== undefined)
  ) {
    throw new Error("A deployed recovery account cannot include factory data.")
  }
  const userOperationBase = {
    sender: account.address,
    nonce: await account.getNonce(),
    ...(factory === undefined ? {} : { factory }),
    ...(factoryData === undefined ? {} : { factoryData }),
    callData: await account.encodeCalls(calls),
    ...gas,
    signature: "0x"
  } satisfies UserOperation<"0.9">
  return {
    ...userOperationBase,
    signature: await account.signUserOperation({
      ...userOperationBase,
      chainId
    })
  } satisfies UserOperation<"0.9">
}

export const buildRecoveryProposalUserOperation = ({
  account,
  callData,
  chainId,
  gas,
  nonce
}: {
  account: SliceKernelAccount
  callData: Hex
  chainId: number
  gas: RecoveryUserOperationGas
  nonce: bigint
}) =>
  buildRecoveryUserOperation({
    account: withRecoveryProposalSignature({ account, callData, nonce }),
    calls: [buildRecoveryNoOpCall()],
    chainId,
    gas
  })

export const depositRecoveryEntryPoint = ({
  account,
  value,
  walletClient
}: {
  account: Address
  value: bigint
  walletClient: WalletClient
}) =>
  walletClient.writeContract({
    account: walletClient.account ?? null,
    address: entryPoint09Address,
    abi: entryPoint09Abi,
    chain: walletClient.chain ?? null,
    functionName: "depositTo",
    args: [account],
    value
  })

export const submitRecoveryHandleOps = ({
  beneficiary,
  gas,
  userOperation,
  walletClient
}: {
  beneficiary: Address
  gas?: bigint
  userOperation: UserOperation<"0.9">
  walletClient: WalletClient
}) =>
  walletClient.writeContract({
    account: walletClient.account ?? null,
    address: entryPoint09Address,
    abi: entryPoint09Abi,
    chain: walletClient.chain ?? null,
    functionName: "handleOps",
    args: [[toPackedUserOperation(userOperation)], beneficiary],
    ...(gas === undefined ? {} : { gas })
  })

export const getRecoveryState = async ({
  account,
  callData,
  client,
  nonce,
  permissionId
}: {
  account: Address
  callData: Hex
  client: SliceKernelClient
  nonce: bigint
  permissionId: Hex
}) => {
  const [status, validAfter, validUntil] = await getAction(
    client,
    readContract,
    "readContract"
  )({
    abi: timelockPolicyAbi,
    address: sliceWalletTimelockPolicyAddress,
    args: [account, callData, nonce, toTimelockPolicyId(permissionId), account],
    functionName: "getProposal"
  })
  return { status: getRecoveryProposalStatus(status), validAfter, validUntil }
}

export const getRecoveryConfig = async ({
  account,
  client,
  permissionId
}: {
  account: Address
  client: SliceKernelClient
  permissionId: Hex
}) => {
  const [delaySec, expirationSec, guardian, initialized] = await getAction(
    client,
    readContract,
    "readContract"
  )({
    abi: timelockPolicyConfigAbi,
    address: sliceWalletTimelockPolicyAddress,
    args: [toTimelockPolicyId(permissionId), account],
    functionName: "timelockConfig"
  })
  return { delaySec, expirationSec, guardian, initialized }
}

export const decodeRecoveryStateResult = (data: Hex) => {
  const [status, validAfter, validUntil] = decodeFunctionResult({
    abi: timelockPolicyAbi,
    data,
    functionName: "getProposal"
  })
  return { status: getRecoveryProposalStatus(status), validAfter, validUntil }
}
