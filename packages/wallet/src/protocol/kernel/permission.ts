import {
  concat,
  decodeAbiParameters,
  encodeAbiParameters,
  encodeFunctionData,
  type Hex,
  numberToHex,
  pad,
  size,
  slice
} from "viem"
import type {
  SliceKernelInstall,
  SliceKernelPermissionData
} from "../types/kernel"
import {
  gasPolicyConfigurationParameters,
  kernelAccountAbi,
  kernelInstallAbiParameter
} from "./abi"
import { kernelModuleType, kernelValidationType } from "./constants"

const kernelExecuteSelector = "0xe9ae5c53" as const

const assertPermissionId = (permissionId: Hex) => {
  if (size(permissionId) !== 4) {
    throw new Error("Kernel permission id must be four bytes.")
  }
}

const toPermissionModuleData = (permissionId: Hex, data: Hex) =>
  concat([pad(permissionId, { dir: "right", size: 32 }), data])

/** The 21-byte Kernel `ValidationId` of a permission: type `0x02`, then its id. */
export const getKernelPermissionValidationId = (permissionId: Hex) =>
  pad(
    concat([
      numberToHex(kernelValidationType.permission, { size: 1 }),
      permissionId
    ]),
    { dir: "right", size: 21 }
  )

/**
 * `IAccountExecute.executeUserOp((address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes),bytes32)`:
 * the EntryPoint hands an operation whose calldata starts with it to the
 * account whole, and Kernel runs the validation's scoped hook around the
 * execution behind it.
 */
export const kernelExecuteUserOpSelector = "0x8dd7712f" as const

/**
 * The execution behind `executeUserOp`, or the calldata as it is: what
 * Kernel runs either way. Empty behind a selector with nothing after it.
 */
export const unwrapKernelExecuteUserOp = (callData: Hex): Hex =>
  size(callData) >= 4 &&
  slice(callData, 0, 4).toLowerCase() === kernelExecuteUserOpSelector
    ? size(callData) === 4
      ? "0x"
      : slice(callData, 4)
    : callData

/** Kernel's scope of a hook that wraps one validation's executions. */
const validationHookScope = "0x01" as const

/**
 * A permission's scoped execution hook as Kernel installs it: its target is
 * the scope and the permission's `ValidationId` (22 bytes), and the hook is
 * handed its id, those bytes padded to 32, ahead of its own data.
 */
/**
 * What Kernel keys a permission's scoped hook by: the validation scope, then
 * the permission's `ValidationId` (22 bytes).
 */
export const getKernelPermissionHookTarget = (permissionId: Hex) =>
  concat([validationHookScope, getKernelPermissionValidationId(permissionId)])

const toPermissionHookInstall = (
  permissionId: Hex,
  hook: NonNullable<SliceKernelPermissionData["hook"]>
): SliceKernelInstall => {
  const target = getKernelPermissionHookTarget(permissionId)
  return {
    internalData: target,
    module: hook.address,
    moduleData: concat([pad(target, { dir: "right", size: 32 }), hook.data]),
    moduleType: kernelModuleType.hook
  }
}

/**
 * What Kernel's `isModuleInstalled` looks one of a permission's installs up
 * by: the permission's id, or, for its scoped hook, the hook's target.
 */
export const getKernelPermissionInstallContext = (
  permissionId: Hex,
  install: SliceKernelInstall
) =>
  install.moduleType === kernelModuleType.hook
    ? install.internalData
    : permissionId

export const getKernelPermissionInstalls = (
  permission: SliceKernelPermissionData
): readonly SliceKernelInstall[] => {
  assertPermissionId(permission.id)
  return [
    ...permission.policies.map((policy) => ({
      internalData: permission.id,
      module: policy.address,
      moduleData: toPermissionModuleData(permission.id, policy.data),
      moduleType: kernelModuleType.policy
    })),
    {
      internalData: concat([permission.id, kernelExecuteSelector]),
      module: permission.signer.address,
      moduleData: toPermissionModuleData(permission.id, permission.signer.data),
      moduleType: kernelModuleType.signer
    },
    // Kernel installs a validation's hook once the validation is installed.
    ...(permission.hook === undefined
      ? []
      : [toPermissionHookInstall(permission.id, permission.hook)])
  ]
}

/**
 * The fee period an operation of the permission is charged to, which its
 * nonce key names (`getKernelPermissionNonceKey`'s `feeWindow`): where its
 * GasPolicy allowance refills each period, `nowSec / period`; zero for one
 * that never refills, or a permission without one. GasPolicy holds the
 * operation to that period, so one that lands in the next is refused and
 * sent again with that period's key.
 */
export const getKernelPermissionFeeWindow = (
  permission: Pick<SliceKernelPermissionData, "policies">,
  nowSec = Math.floor(Date.now() / 1_000)
) => {
  const gas = permission.policies.find(({ kind }) => kind === "gas")
  // A budget for the permission's whole life is three words; one that
  // refills names its period in a fourth.
  if (gas === undefined || size(gas.data) !== 128) return 0n
  const [, , , period] = decodeAbiParameters(
    gasPolicyConfigurationParameters,
    gas.data
  )
  return period === 0 ? 0n : BigInt(Math.floor(nowSec / period))
}

export const encodeKernelPermissionSignature = ({
  policySignatures,
  signerSignature
}: {
  policySignatures: readonly Hex[]
  signerSignature: Hex
}) =>
  encodeAbiParameters(
    [{ name: "signatures", type: "bytes[]" }],
    [[...policySignatures, signerSignature]]
  )

export const encodeKernelEnableSignature = ({
  enableSignature,
  installNonce,
  packages,
  userOperationSignature
}: {
  enableSignature: Hex
  installNonce: bigint
  packages: readonly SliceKernelInstall[]
  userOperationSignature: Hex
}) =>
  encodeAbiParameters(kernelEnableSignatureAbiParameters, [
    installNonce,
    packages,
    enableSignature,
    userOperationSignature
  ])

const kernelEnableSignatureAbiParameters = [
  { name: "nonce", type: "uint256" },
  kernelInstallAbiParameter,
  { name: "enableSignature", type: "bytes" },
  { name: "userOpSignature", type: "bytes" }
] as const

/**
 * An enabling operation's signature, taken apart: what
 * `encodeKernelEnableSignature` put together. Throws on anything that isn't
 * that encoding; whether it is the canonical one is the caller's to check,
 * by encoding the answer again.
 */
export const decodeKernelEnableSignature = (signature: Hex) => {
  const [installNonce, packages, enableSignature, userOperationSignature] =
    decodeAbiParameters(kernelEnableSignatureAbiParameters, signature)
  return { enableSignature, installNonce, packages, userOperationSignature }
}

export const encodeKernelInstallPackagesCall = (
  packages: readonly SliceKernelInstall[]
) =>
  encodeFunctionData({
    abi: kernelAccountAbi,
    args: [packages],
    functionName: "installModule"
  })

const encodeKernelUninstallData = (install: SliceKernelInstall) =>
  encodeAbiParameters(
    [
      { name: "installData", type: "bytes" },
      { name: "internalData", type: "bytes" }
    ],
    [install.moduleData, install.internalData]
  )

export const encodeKernelPermissionUninstallCalls = (
  account: `0x${string}`,
  permission: SliceKernelPermissionData
) => {
  const installs = getKernelPermissionInstalls(permission)
  const policies = installs.slice(0, permission.policies.length)
  const signer = installs[permission.policies.length]
  if (signer === undefined) {
    throw new Error("Kernel permission signer install is missing.")
  }
  // Kernel removes a permission's signer only once its hook and policies
  // are gone.
  const hook = installs.slice(permission.policies.length + 1)
  const uninstallOrder = [...hook, ...policies.reverse(), signer]
  return uninstallOrder.map((install) => ({
    data: encodeFunctionData({
      abi: kernelAccountAbi,
      args: [
        install.moduleType,
        install.module,
        encodeKernelUninstallData(install)
      ],
      functionName: "uninstallModule"
    }),
    to: account,
    value: 0n
  }))
}

export const kernelPermissionExecuteSelector = kernelExecuteSelector
