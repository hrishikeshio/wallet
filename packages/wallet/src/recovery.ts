import {
  type Address,
  decodeFunctionResult,
  encodeFunctionData,
  type Hex,
  isAddressEqual,
  pad,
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
  getKernelPermissionNonceKey,
  kernelAccountAbi,
  kernelDummyEcdsaSignature,
  kernelWebAuthnValidatorLifecycleAbi,
  parseKernelReplayablePermissionNonce,
  resolveSliceWalletDeployment
} from "./protocol/kernel"
import {
  sliceWalletRecoveryProposalStatuses,
  sliceWalletTimelockPolicyAbi,
  sliceWalletTimelockPolicyConfigAbi
} from "./protocol/recoveryAbi"
import { createSliceWalletRootValidator } from "./rootValidator"
import { prepareSliceWalletReplayableOperationGroups } from "./rotation/operation"
import type {
  CreateDeployedRecoveryPermissionAccountParameters,
  CreateRecoveryPermissionAccountParameters,
  RecoveryUserOperationGas,
  SliceRecoveryProposalStatus,
  SliceWalletRecoveryCall,
  SliceWalletRecoveryProposal
} from "./types/recovery"
import type { SliceWalletRegistryCredential } from "./types/registry"
import type { SliceWalletReplayableUserOperation } from "./types/rotation"

const getRecoveryProposalStatus = (
  status: number
): SliceRecoveryProposalStatus => {
  const proposalStatus = sliceWalletRecoveryProposalStatuses[status]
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
  generation,
  getConfigurationEpoch,
  guardian,
  recoveryGuardians,
  recoveryTimelock
}: Pick<
  CreateRecoveryPermissionAccountParameters,
  | "chainId"
  | "factoryVersion"
  | "generation"
  | "getConfigurationEpoch"
  | "guardian"
  | "recoveryGuardians"
  | "recoveryTimelock"
>): SliceKernelPermission => {
  const permission = createRecoveryPermission({
    chainId,
    ...(factoryVersion === undefined ? {} : { factoryVersion }),
    ...(generation === undefined ? {} : { generation }),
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
  generation,
  getConfigurationEpoch,
  getCounterfactualFactoryArgs,
  guardian,
  recoveryGuardians,
  recoveryTimelock
}: CreateRecoveryPermissionAccountParameters) => {
  const permission = createRecoveryGuardianPermission({
    chainId,
    ...(factoryVersion === undefined ? {} : { factoryVersion }),
    ...(generation === undefined ? {} : { generation }),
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
  generation,
  getConfigurationEpoch,
  guardian,
  recoveryGuardians,
  recoveryTimelock
}: CreateDeployedRecoveryPermissionAccountParameters) => {
  const permission = createRecoveryGuardianPermission({
    chainId,
    ...(factoryVersion === undefined ? {} : { factoryVersion }),
    ...(generation === undefined ? {} : { generation }),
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
  /** Which setup of this configuration; a removed one is never installed again. */
  generation?: number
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
  generation,
  recoveryGuardians,
  recoveryTimelock
}: BuildRecoveryPermissionCallsParameters): Promise<{
  calls: SliceWalletRecoveryCall[]
  permissionId: Hex
}> => {
  const permission = createRecoveryPermission({
    ...(chainId === undefined ? {} : { chainId }),
    ...(factoryVersion === undefined ? {} : { factoryVersion }),
    ...(generation === undefined ? {} : { generation }),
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
  generation,
  recoveryGuardians,
  recoveryTimelock
}: BuildRecoveryPermissionCallsParameters): Promise<{
  calls: SliceWalletRecoveryCall[]
  permissionId: Hex
}> => {
  const permission = createRecoveryPermission({
    ...(chainId === undefined ? {} : { chainId }),
    ...(factoryVersion === undefined ? {} : { factoryVersion }),
    ...(generation === undefined ? {} : { generation }),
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
    ...(parameters.generation === undefined
      ? {}
      : { generation: parameters.generation }),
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

/**
 * Every recovery operation's gas, the same on every chain. No fee: the
 * operation charges the account nothing (TimelockPolicy refuses a proposal
 * that would) and whoever sends it to EntryPoint pays for the transaction.
 * Limits that cover every chain's worst case, at no cost, so an operation
 * signed now still runs after the delay.
 */
export const sliceWalletRecoveryOperationGas = {
  callGasLimit: 2_000_000n,
  maxFeePerGas: 0n,
  maxPriorityFeePerGas: 0n,
  preVerificationGas: 100_000n,
  verificationGasLimit: 2_000_000n
} as const satisfies RecoveryUserOperationGas

/**
 * The call that proposes a recovery: the account records `callData` at
 * `nonce` with TimelockPolicy's `createProposal`, for the recovery
 * permission's own id. The proposal is part of the operation the recovery
 * signer signs, and starts its delay when the operation runs.
 */
export const buildRecoveryProposalCall = ({
  callData,
  nonce,
  permissionId
}: SliceWalletRecoveryProposal & {
  permissionId: Hex
}): SliceWalletRecoveryCall => ({
  data: encodeFunctionData({
    abi: sliceWalletTimelockPolicyAbi,
    args: [toTimelockPolicyId(permissionId), callData, nonce],
    functionName: "createProposal"
  }),
  to: sliceWalletTimelockPolicyAddress,
  value: 0n
})

/**
 * A recovery request's own EntryPoint key: the recovery permission's
 * replayable key under the request's nonce key (Kernel's 2-byte `nonceKey`,
 * 1 to 65,535), which nothing else uses. Every such key is a sequence of
 * its own starting at 0, so a request's proposal runs at sequence 0 and its
 * execution at 1 on every chain, whatever ran there before: one signed
 * proposal and one signed execution serve every chain, and no other
 * request's operations can take their nonces. Nonce key 0 is never a
 * request's: it stays the key a permission's own account changes run on
 * (`getSliceWalletRotationNonceKey`).
 */
export const getSliceWalletRecoveryNonceKey = ({
  permissionId,
  requestKey
}: {
  permissionId: Hex
  requestKey: bigint
}) => {
  if (requestKey < 1n)
    throw new Error("A recovery request's nonce key is 1 to 65,535.")
  return getKernelPermissionNonceKey({
    customKey: requestKey,
    permissionId,
    replayable: true
  })
}

/**
 * What a recovery request's nonce names: its permission, its own nonce key
 * and the sequence (0 for its proposal, 1 for its execution). Null for any
 * nonce that isn't a request's.
 */
export const parseSliceWalletRecoveryNonce = (nonce: bigint) => {
  const parsed = parseKernelReplayablePermissionNonce(nonce)
  return parsed === null || parsed.customKey === 0n
    ? null
    : {
        permissionId: parsed.permissionId,
        requestKey: parsed.customKey,
        sequence: parsed.sequence
      }
}

/**
 * The calls with which the account retires a recovery request for good,
 * the same on every chain: two `incrementNonce` of the request's key on
 * EntryPoint, which only ever moves the caller's own nonces. One per
 * sequence the request uses. A chain its proposal never reached stands at 0
 * and ends at 2; one it reached stands at 1 and ends at 3. Past 1
 * everywhere, neither signed operation can validate on any chain again,
 * whatever TimelockPolicy holds there: EntryPoint's sequences only grow. A
 * single burn would leave a chain the proposal never reached at 1, the
 * execution's own nonce, with only the missing proposal in its way.
 */
export const buildRecoveryRequestBurnCalls = (request: {
  permissionId: Hex
  requestKey: bigint
}): SliceWalletRecoveryCall[] => {
  const burn: SliceWalletRecoveryCall = {
    data: encodeFunctionData({
      abi: entryPoint09Abi,
      args: [getSliceWalletRecoveryNonceKey(request)],
      functionName: "incrementNonce"
    }),
    to: entryPoint09Address,
    value: 0n
  }
  return [burn, burn]
}

/** One replayable operation for every chain, with the recovery gas. */
const prepareSliceWalletRecoveryOperationGroups = ({
  account,
  callData,
  chainIds,
  nonce
}: {
  account: Address
  callData: Hex
  chainIds: readonly number[]
  nonce: bigint
}) =>
  prepareSliceWalletReplayableOperationGroups({
    account,
    callData,
    chainGas: chainIds.map((chainId) => ({
      chainId,
      gas: sliceWalletRecoveryOperationGas
    })),
    groupOf: () => "all",
    nonce
  })

/**
 * The operation that proposes a recovery on every chain of `chainIds`: at
 * sequence 0 of the request's own key, the account's `createProposal` of
 * `calls` at sequence 1. Its one group's `hash` is what the recovery signer
 * (every guardian) signs once; `attachSliceWalletRecoverySignature` then
 * completes it.
 */
export const prepareSliceWalletRecoveryProposal = ({
  account,
  calls,
  chainIds,
  nonce,
  permissionId
}: {
  account: Address
  /** What the execution will run: the rotation of the root. */
  calls: readonly SliceWalletRecoveryCall[]
  chainIds: readonly number[]
  /** The request's key at sequence 0, unused on every chain. */
  nonce: bigint
  permissionId: Hex
}) => {
  const request = parseSliceWalletRecoveryNonce(nonce)
  if (
    request === null ||
    request.permissionId.toLowerCase() !== permissionId.toLowerCase()
  )
    throw new Error("The recovery nonce belongs to another validation key.")
  if (request.sequence !== 0n)
    throw new Error("A recovery request starts its own key's sequence.")
  const proposal: SliceWalletRecoveryProposal = {
    callData: encodeKernelCalls(calls),
    nonce: nonce + 1n
  }
  return {
    groups: prepareSliceWalletRecoveryOperationGroups({
      account,
      callData: encodeKernelCalls([
        buildRecoveryProposalCall({ ...proposal, permissionId })
      ]),
      chainIds,
      nonce
    }),
    proposal
  }
}

/**
 * The operation that executes a matured proposal on every chain of
 * `chainIds`: exactly the callData and nonce the proposal committed to. It
 * can be signed with the proposal and sent by anyone once the delay passes.
 */
export const prepareSliceWalletRecoveryExecution = ({
  account,
  chainIds,
  proposal
}: {
  account: Address
  chainIds: readonly number[]
  proposal: SliceWalletRecoveryProposal
}) =>
  prepareSliceWalletRecoveryOperationGroups({
    account,
    callData: proposal.callData,
    chainIds,
    nonce: proposal.nonce
  })

/**
 * A recovery operation's full signature: the recovery permission's call
 * policy and timelock slots (both empty: a proposal travels in the signed
 * callData) and the signer's signature over the group's `hash`, as the
 * signer module verifies it (M guardians, encoded by their signer).
 */
export const attachSliceWalletRecoverySignature = ({
  signerSignature,
  userOperation
}: {
  signerSignature: Hex
  userOperation: SliceWalletReplayableUserOperation
}): SliceWalletReplayableUserOperation => ({
  ...userOperation,
  signature: encodeKernelPermissionSignature({
    policySignatures: ["0x", "0x"],
    signerSignature
  })
})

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
    abi: sliceWalletTimelockPolicyAbi,
    args: [toTimelockPolicyId(permissionId), account, callData, nonce],
    functionName: "cancelProposal"
  }),
  to: sliceWalletTimelockPolicyAddress,
  value: 0n
})

/**
 * Proposes a recovery through a bundler. A bundler charges the operation a
 * fee, which only a paymaster may pay: TimelockPolicy refuses a proposal
 * that charges the account.
 */
export const proposeRecovery = ({
  account,
  bundlerClient,
  callData,
  nonce,
  paymaster,
  permissionId
}: {
  account: SmartAccount
  bundlerClient: BundlerClient
  callData: Hex
  nonce: bigint
  paymaster: NonNullable<
    Parameters<BundlerClient["sendUserOperation"]>[0]["paymaster"]
  >
  permissionId: Hex
}) =>
  bundlerClient.sendUserOperation({
    account,
    calls: [buildRecoveryProposalCall({ callData, nonce, permissionId })],
    paymaster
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

/**
 * The operation that proposes `callData` at `nonce`, for its signer to send
 * to EntryPoint itself: the account's `createProposal`, with the recovery
 * gas, so it charges the account nothing.
 */
export const buildRecoveryProposalUserOperation = ({
  account,
  callData,
  chainId,
  nonce,
  permissionId
}: {
  account: SliceKernelAccount
  callData: Hex
  chainId: number
  nonce: bigint
  permissionId: Hex
}) =>
  buildRecoveryUserOperation({
    account,
    calls: [buildRecoveryProposalCall({ callData, nonce, permissionId })],
    chainId,
    gas: sliceWalletRecoveryOperationGas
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
    abi: sliceWalletTimelockPolicyAbi,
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
    abi: sliceWalletTimelockPolicyConfigAbi,
    address: sliceWalletTimelockPolicyAddress,
    args: [toTimelockPolicyId(permissionId), account],
    functionName: "timelockConfig"
  })
  return { delaySec, expirationSec, guardian, initialized }
}

export const decodeRecoveryStateResult = (data: Hex) => {
  const [status, validAfter, validUntil] = decodeFunctionResult({
    abi: sliceWalletTimelockPolicyAbi,
    data,
    functionName: "getProposal"
  })
  return { status: getRecoveryProposalStatus(status), validAfter, validUntil }
}
