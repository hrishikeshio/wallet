import {
  type Address,
  getAddress,
  type Hex,
  type NonceManager,
  type SignableMessage,
  type TypedDataDefinition
} from "viem"
import { toSmartAccount, type UserOperation } from "viem/account-abstraction"
import { getChainId } from "viem/actions"
import { getAction } from "viem/utils"
import { SliceWalletExecutionKeyRemovedError } from "../execution/utils/slicePermissionErrors"
import type {
  SliceKernelAccount,
  SliceKernelClient,
  SliceKernelFactoryArgs,
  SliceKernelInstall,
  SliceKernelPermission,
  SliceKernelValidator
} from "../protocol/index"
import {
  encodeKernelEnableSignature,
  encodeKernelPermissionSignature,
  getKernelEntryPointNonce,
  getKernelFactoryArgs,
  getKernelPermissionFeeWindow,
  getKernelPermissionInstallState,
  getKernelPermissionInstalls,
  getKernelPermissionNonceKey,
  getKernelRootNonceKey,
  getKernelStakerFactoryArgs,
  getKernelUserOperationSigningHash,
  kernelEntryPoint,
  kernelModuleType,
  predictKernelAddress
} from "../protocol/kernel"
import { serializeKernelErc6492Signature } from "./erc6492Bootstrap"
import {
  decodeKernelCalls,
  encodeKernelCalls,
  encodeKernelHookedCalls
} from "./execution"
import {
  signKernelMessage,
  signKernelPermissionMessage,
  signKernelPermissionTypedData,
  signKernelTypedData
} from "./signatures"

/**
 * viem's smart account asks its nonce key manager for a key on every
 * `getNonce` called without one. Kernel's key names the validation, so that
 * key is always 0 and `getNonce` picks the root's or the permission's own.
 * viem's `createNonceManager` can't stand in: it hands out one more than the
 * key it last handed out, 0 included, so an account's second operation would
 * land on key 1 and Kernel would validate it as the root.
 */
const kernelNonceKeyManager: NonceManager = {
  consume: async () => 0,
  get: async () => 0,
  increment: () => {},
  reset: () => {}
}

const getEffectiveChainId = async (client: SliceKernelClient) =>
  client.chain?.id ?? getAction(client, getChainId, "getChainId")({})

const wrapPermissionSignature = async ({
  account,
  chainId,
  client,
  enableSignature,
  permission,
  preinstalled,
  signature
}: {
  account: Address
  chainId: number
  client: SliceKernelClient
  enableSignature?: Hex
  permission: SliceKernelPermission
  preinstalled: boolean
  signature: Hex
}) => {
  if (preinstalled) return signature
  const state = await getKernelPermissionInstallState({
    account,
    client,
    permission
  })
  if (state.installed) return signature
  // Not installed, and nothing to enable it with: the account doesn't hold it.
  if (enableSignature === undefined) {
    throw new SliceWalletExecutionKeyRemovedError({
      account,
      chainId,
      permissionId: permission.id
    })
  }
  return encodeKernelEnableSignature({
    enableSignature,
    installNonce: state.installNonce,
    packages: getKernelPermissionInstalls(permission),
    userOperationSignature: signature
  })
}

/**
 * A Kernel v4 account. Its counterfactual deployment is the KernelFactory
 * call: ERC-6492 signatures carry it, so verifiers on any chain with Kernel
 * simulate it without a stake or approval. UserOperations deploy it through
 * `staker`, Slice's staked Staker, because bundlers require a staked factory
 * (ERC-7562); where none is provisioned (`staker` null), a deployment cannot go
 * through a bundler.
 */
export const createKernelV4Account = async ({
  address,
  client,
  enableSignature,
  entryPoint = kernelEntryPoint,
  erc6492BootstrapFactory,
  factory,
  getCounterfactualFactoryArgs: getCounterfactualFactoryArgsOverride,
  implementation,
  initialPackages = [],
  nonce = 0n,
  permission,
  permissionPreinstalled = false,
  rootValidator,
  staker
}: {
  address?: Address
  client: SliceKernelClient
  enableSignature?: Hex
  entryPoint?: {
    abi: typeof kernelEntryPoint.abi
    address: Address
    version: typeof kernelEntryPoint.version
  }
  erc6492BootstrapFactory?: Address
  /** KernelFactory. */
  factory: Address
  /** Another account's counterfactual deployment, e.g. the root's. */
  getCounterfactualFactoryArgs?: () => Promise<SliceKernelFactoryArgs>
  implementation: Address
  initialPackages?: readonly SliceKernelInstall[]
  nonce?: bigint
  permission?: SliceKernelPermission
  permissionPreinstalled?: boolean
  rootValidator: SliceKernelValidator
  staker: Address | null
}): Promise<SliceKernelAccount> => {
  const rootPackage = {
    internalData: "0x",
    module: rootValidator.address,
    moduleData: await rootValidator.getEnableData(),
    moduleType: kernelModuleType.validator
  } as const satisfies SliceKernelInstall
  const packages = [rootPackage, ...initialPackages]
  const accountAddress = getAddress(
    address ??
      predictKernelAddress({ factory, implementation, nonce, packages })
  )
  const chainId = await getEffectiveChainId(client)
  const counterfactualFactoryArgs =
    async (): Promise<SliceKernelFactoryArgs> =>
      getCounterfactualFactoryArgsOverride === undefined
        ? getKernelFactoryArgs({ factory, nonce, packages })
        : getCounterfactualFactoryArgsOverride()
  const getCounterfactualFactoryArgs =
    async (): Promise<SliceKernelFactoryArgs> =>
      (await account.isDeployed())
        ? { factory: undefined, factoryData: undefined }
        : counterfactualFactoryArgs()

  const sign = ({ hash }: { hash: Hex }) =>
    permission === undefined
      ? signKernelMessage({
          account: accountAddress,
          chainId,
          message: { raw: hash },
          validator: rootValidator
        })
      : signKernelPermissionMessage({
          account: accountAddress,
          chainId,
          message: { raw: hash },
          permission
        })
  const signMessage = ({ message }: { message: SignableMessage }) =>
    permission === undefined
      ? signKernelMessage({
          account: accountAddress,
          chainId,
          message,
          validator: rootValidator
        })
      : signKernelPermissionMessage({
          account: accountAddress,
          chainId,
          message,
          permission
        })
  const signTypedData = (source: TypedDataDefinition) =>
    permission === undefined
      ? signKernelTypedData({
          account: accountAddress,
          chainId,
          source,
          validator: rootValidator
        })
      : signKernelPermissionTypedData({
          account: accountAddress,
          chainId,
          permission,
          source
        })

  const account: SliceKernelAccount = await toSmartAccount({
    client,
    decodeCalls: async (data) => decodeKernelCalls(data),
    ...(permission !== undefined ||
    rootValidator.getVerificationGas === undefined
      ? {}
      : {
          userOperation: {
            estimateGas: async ({ factory }) => ({
              verificationGasLimit: rootValidator.getVerificationGas?.(
                factory == null ? null : packages
              )
            })
          }
        }),
    encodeCalls: async (calls) =>
      permission?.hook === undefined
        ? encodeKernelCalls(calls)
        : encodeKernelHookedCalls(calls),
    entryPoint,
    extend: {
      getCounterfactualFactoryArgs,
      initialPackages: packages,
      ...(permission === undefined ? {} : { permission }),
      rootValidator
    },
    getAddress: async () => accountAddress,
    getFactoryArgs: async () => {
      const deployment = await counterfactualFactoryArgs()
      if (
        deployment.factory === undefined ||
        deployment.factoryData === undefined
      ) {
        return { factory: undefined, factoryData: undefined }
      }
      if (staker === null) {
        throw new Error(
          `No Slice Staker is provisioned on chain ${chainId}, so a UserOperation cannot deploy this account.`
        )
      }
      return getKernelStakerFactoryArgs({
        factory: deployment.factory,
        factoryData: deployment.factoryData,
        staker
      })
    },
    getNonce: async ({ key } = {}) => {
      const nonceKey =
        key !== undefined && key !== 0n
          ? key
          : permission === undefined
            ? getKernelRootNonceKey()
            : getKernelPermissionNonceKey({
                enable:
                  !permissionPreinstalled &&
                  !(
                    await getKernelPermissionInstallState({
                      account: accountAddress,
                      client,
                      permission
                    })
                  ).installed,
                // The fee period the operation is charged to, which the key
                // signs with the rest of the operation.
                feeWindow: getKernelPermissionFeeWindow(permission),
                permissionId: permission.id
              })
      return getKernelEntryPointNonce({
        account: accountAddress,
        client,
        key: nonceKey
      })
    },
    getStubSignature: async () => {
      if (permission === undefined) return rootValidator.getStubSignature()
      const signature = encodeKernelPermissionSignature({
        policySignatures: permission.policies.map(() => "0x"),
        signerSignature: permission.signer.stubSignature
      })
      return wrapPermissionSignature({
        account: accountAddress,
        chainId,
        client,
        ...(enableSignature === undefined ? {} : { enableSignature }),
        permission,
        preinstalled: permissionPreinstalled,
        signature
      })
    },
    nonceKeyManager: kernelNonceKeyManager,
    sign,
    signMessage,
    signTypedData: (source) => signTypedData(source as TypedDataDefinition),
    signUserOperation: async (userOperation) => {
      const operationChainId = userOperation.chainId ?? chainId
      if (operationChainId !== chainId) {
        throw new Error(
          "Kernel operation chain does not match the wallet chain."
        )
      }
      const { chainId: _chainId, ...unsigned } = userOperation
      const operation = {
        ...unsigned,
        sender: unsigned.sender ?? accountAddress,
        signature: "0x"
      } as UserOperation<"0.9">
      // A replayable nonce makes Kernel check the chain-agnostic hash.
      const hash = getKernelUserOperationSigningHash({
        chainId,
        entryPointAddress: entryPoint.address,
        userOperation: operation
      })
      if (permission === undefined) {
        return rootValidator.signHash(hash, {
          purpose: "user_operation",
          userOperation: operation
        })
      }
      const signature = encodeKernelPermissionSignature({
        policySignatures: permission.policies.map(() => "0x"),
        signerSignature: await permission.signer.account.signMessage({
          message: { raw: hash }
        })
      })
      return wrapPermissionSignature({
        account: accountAddress,
        chainId,
        client,
        ...(enableSignature === undefined ? {} : { enableSignature }),
        permission,
        preinstalled: permissionPreinstalled,
        signature
      })
    }
  })

  // viem wraps signatures in the UserOperation factory's call; a verifier
  // needs the KernelFactory call instead (see above).
  const withDeployment = async (signature: Hex) => {
    const deployment = await getCounterfactualFactoryArgs()
    return deployment.factory === undefined ||
      deployment.factoryData === undefined
      ? signature
      : serializeKernelErc6492Signature({
          ...(erc6492BootstrapFactory === undefined
            ? {}
            : { bootstrapFactory: erc6492BootstrapFactory }),
          factory: deployment.factory,
          factoryData: deployment.factoryData,
          kernelFactory: factory,
          signature
        })
  }
  account.sign = async (parameters) => withDeployment(await sign(parameters))
  account.signMessage = async (parameters) =>
    withDeployment(await signMessage(parameters))
  account.signTypedData = async (parameters) =>
    withDeployment(await signTypedData(parameters as TypedDataDefinition))
  return account
}
