import {
  concat,
  type Hex,
  hexToBytes,
  isAddressEqual,
  keccak256,
  slice,
  stringToHex
} from "viem"
import { getCode, multicall, readContract } from "viem/actions"
import { getAction } from "viem/utils"
import {
  encodeSliceWalletWebAuthnSignerData,
  toSliceWalletWebAuthnSigner
} from "./permissionSigners"
import {
  getSliceWalletChainPolicy,
  type SliceKernelPermission,
  type SliceKernelPermissionData,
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

export const getSliceWalletDevicePermissionId = (
  credentialIdHash: Hex
): Hex => {
  assertCredentialIdHash(credentialIdHash)
  return slice(
    keccak256(
      concat([stringToHex("slice-wallet-device-v1"), credentialIdHash])
    ),
    0,
    4
  )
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

/**
 * A device passkey's permission as an account installs it: SudoPolicy, and
 * WebAuthnSigner keeping the passkey's key, under the id its credential
 * fixes. The modules are at the same addresses on every chain, so the same
 * packages install it everywhere.
 */
export const getSliceWalletDevicePermissionData = (
  credential: SliceWalletDeviceCredential
): SliceKernelPermissionData => ({
  id: getSliceWalletDevicePermissionId(credential.credentialIdHash),
  policies: [
    { address: sliceWalletKernelAddresses.sudoPolicy, data: "0x", kind: "sudo" }
  ],
  signer: {
    address: sliceWalletKernelAddresses.webAuthnSigner,
    data: encodeSliceWalletWebAuthnSignerData(credential)
  }
})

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
  const uninstall = await buildDeviceUninstallCalls(parameters)
  if (uninstall.calls.length === 0) {
    throw new Error("The promoted device permission is not installed.")
  }
  return {
    calls: [
      ...buildRecoveryRotationCalls(newRootCredential, {
        chainId: parameters.chainId,
        factoryVersion: parameters.factoryVersion
      }),
      ...uninstall.calls
    ],
    permissionId: uninstall.permissionId
  }
}
