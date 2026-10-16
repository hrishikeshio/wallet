import { concat, type Hex, hexToBytes, isAddressEqual, numberToHex } from "viem"
import { getCode, multicall, readContract } from "viem/actions"
import { getAction } from "viem/utils"
import { toSliceWalletWebAuthnSigner } from "./permissionSigners"
import {
  getSliceWalletDevicePermissionData,
  getSliceWalletDevicePermissionId
} from "./protocol/devicePermission"
import {
  getSliceWalletChainPolicy,
  type SliceKernelPermission,
  sliceWalletKernelAddresses
} from "./protocol/index"
import {
  encodeKernelInstallPackagesCall,
  encodeKernelPermissionUninstallCalls,
  getKernelPermissionInstalls,
  kernelAccountAbi,
  kernelModuleType
} from "./protocol/kernel"
import { buildRecoveryRotationCalls } from "./recovery"
import type {
  BuildSliceWalletDeviceCallsParameters,
  CreateSliceWalletDeviceSignerParameters,
  CreateSliceWalletDeviceValidatorParameters,
  SliceWalletDeviceCall,
  SliceWalletDeviceCredential
} from "./types/device"

const assertCredentialIdHash = (credentialIdHash: Hex) => {
  if (hexToBytes(credentialIdHash).length !== 32) {
    throw new Error("Device credential id hash must be 32 bytes.")
  }
}

export const toSliceWalletDeviceSigner = ({
  account,
  credential
}: CreateSliceWalletDeviceSignerParameters) => {
  assertCredentialIdHash(credential.credentialIdHash)
  return toSliceWalletWebAuthnSigner({
    account,
    credentialIdHash: credential.credentialIdHash,
    publicKey: credential.publicKey
  })
}

export const createSliceWalletDeviceValidator = async ({
  chainId,
  credential,
  signer
}: CreateSliceWalletDeviceValidatorParameters): Promise<SliceKernelPermission> => {
  const manifest = getSliceWalletChainPolicy(chainId)
  const permission = getSliceWalletDevicePermissionData(credential)
  if (
    !isAddressEqual(permission.signer.address, signer.address) ||
    !isAddressEqual(signer.address, manifest.contracts.webAuthnSigner.address)
  ) {
    throw new Error("Device signer does not use the pinned WebAuthnSigner.")
  }
  if (signer.data.toLowerCase() !== permission.signer.data.toLowerCase()) {
    throw new Error("Device signer data does not match the credential.")
  }
  return { ...permission, signer }
}

const getDeviceInstallation = async (
  parameters: BuildSliceWalletDeviceCallsParameters
) => {
  const permission = await createSliceWalletDeviceValidator(parameters)
  if (parameters.state !== undefined) {
    const { state } = parameters
    const held = state.permissions.get(permission.id.toLowerCase())
    if (state.chainId !== parameters.chainId || held === undefined)
      throw new Error(
        "The account state does not cover this device permission."
      )
    if (
      held.installed &&
      (held.publicKey === null ||
        concat([
          "0x04",
          numberToHex(held.publicKey.x, { size: 32 }),
          numberToHex(held.publicKey.y, { size: 32 })
        ]).toLowerCase() !== parameters.credential.publicKey.toLowerCase() ||
        !isAddressEqual(held.signer, permission.signer.address) ||
        held.policies.length !== permission.policies.length ||
        held.policies.some(
          (policy, index) =>
            !isAddressEqual(
              policy,
              permission.policies[index]?.address ??
                "0x0000000000000000000000000000000000000000"
            )
        ))
    )
      throw new Error(
        "The held device permission does not match the credential."
      )
    return { installed: state.deployed && held.installed, permission }
  }
  const code = await getAction(
    parameters.client,
    getCode,
    "getCode"
  )({
    address: parameters.account
  })
  if (code === undefined || code === "0x") {
    return { installed: false, permission }
  }
  const installed = await getAction(
    parameters.client,
    multicall,
    "multicall"
  )({
    allowFailure: false,
    contracts: getKernelPermissionInstalls(permission).map((install) => ({
      abi: kernelAccountAbi,
      address: parameters.account,
      args: [install.moduleType, install.module, permission.id] as const,
      functionName: "isModuleInstalled" as const
    }))
  })
  return { installed: installed.every(Boolean), permission }
}

export const isSliceWalletDevicePermissionIdAvailable = async (parameters: {
  account: `0x${string}`
  client: CreateSliceWalletDeviceValidatorParameters["client"]
  credentialIdHash: Hex
}) => {
  const code = await getAction(
    parameters.client,
    getCode,
    "getCode"
  )({
    address: parameters.account
  })
  if (code === undefined || code === "0x") return true
  return !(await getAction(
    parameters.client,
    readContract,
    "readContract"
  )({
    abi: kernelAccountAbi,
    address: parameters.account,
    args: [
      kernelModuleType.signer,
      sliceWalletKernelAddresses.webAuthnSigner,
      getSliceWalletDevicePermissionId(parameters.credentialIdHash)
    ],
    functionName: "isModuleInstalled"
  }))
}

export const isSliceWalletDeviceActive = async (
  parameters: BuildSliceWalletDeviceCallsParameters
) => (await getDeviceInstallation(parameters)).installed

export const buildDeviceInstallCalls = async (
  parameters: BuildSliceWalletDeviceCallsParameters
): Promise<{
  calls: readonly SliceWalletDeviceCall[]
  permissionId: Hex
}> => {
  const { installed, permission } = await getDeviceInstallation(parameters)
  return {
    calls: installed
      ? []
      : [
          {
            data: encodeKernelInstallPackagesCall(
              getKernelPermissionInstalls(permission)
            ),
            to: parameters.account,
            value: 0n
          }
        ],
    permissionId: permission.id
  }
}

export const buildDeviceUninstallCalls = async (
  parameters: BuildSliceWalletDeviceCallsParameters
): Promise<{
  calls: readonly SliceWalletDeviceCall[]
  permissionId: Hex
}> => {
  const { installed, permission } = await getDeviceInstallation(parameters)
  return {
    calls: installed
      ? encodeKernelPermissionUninstallCalls(parameters.account, permission)
      : [],
    permissionId: permission.id
  }
}

export const buildDevicePromotionCalls = async ({
  newRootCredential,
  ...parameters
}: BuildSliceWalletDeviceCallsParameters & {
  newRootCredential: SliceWalletDeviceCredential
}) => {
  const { installed, permission } = await getDeviceInstallation(parameters)
  if (!installed) {
    throw new Error("The promoted device permission is not installed.")
  }
  return {
    calls: [
      ...buildRecoveryRotationCalls(newRootCredential, {
        chainId: parameters.chainId,
        factoryVersion: parameters.factoryVersion
      }),
      ...encodeKernelPermissionUninstallCalls(parameters.account, permission)
    ],
    permissionId: permission.id
  }
}
