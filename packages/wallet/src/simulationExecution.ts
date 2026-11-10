import {
  type Address,
  concat,
  decodeAbiParameters,
  decodeEventLog,
  encodeFunctionData,
  type Hex,
  isAddressEqual,
  pad,
  size,
  toHex
} from "viem"
import { toPackedUserOperation } from "viem/account-abstraction"
import { weightedP256DummySignature } from "./permissionSigners"
import {
  sliceWalletEntryPoint,
  sliceWalletKernelAddresses,
  sliceWalletSimulationCaller,
  sliceWalletSimulationStaticCallCode,
  sliceWalletSimulationStaticCallProxy,
  sliceWalletSimulationValidatorCode
} from "./protocol/constants"
import { getSliceWalletDevicePermissionData } from "./protocol/devicePermission"
import { parseSliceWalletDeviceEnablingUserOperation } from "./protocol/execution/utils/sliceDeviceEnablingOperation"
import {
  getKernelNonceValidation,
  isKernelRootValidationNonce
} from "./protocol/execution/utils/sliceUserOperationPolicy"
import type { SliceWalletProtocolValue } from "./protocol/index"
import {
  encodeKernelEnableSignature,
  encodeKernelPermissionSignature,
  getKernelPermissionInstalls,
  getKernelPermissionNonceKey,
  kernelInstallAbiParameter,
  kernelModuleType,
  kernelPermissionExecuteSelector,
  kernelValidationMode,
  kernelValidationType
} from "./protocol/kernel"
import type { SliceWalletUnsignedUserOperation } from "./types/frame"

type ProtocolRecord = { readonly [key: string]: SliceWalletProtocolValue }

type SimulatedLog = {
  address: Address
  data: Hex
  topics: readonly Hex[]
}

const maximumSimulationTransactionGas = 50_000_000n
const maximumInstalledPermissionPolicies = 4

/**
 * A simulated block's gas limit: the gas its calls ask for together, so a
 * chain whose blocks hold less than the execution call's 50M, as a local
 * fork's 40M, still runs it.
 */
export const getSliceWalletSimulationBlockGasLimit = (
  calls: readonly { readonly gas: string }[]
) => calls.reduce((total, { gas }) => total + BigInt(gas), 0n)

export const getSliceWalletSimulationValidatorAddresses = (nonce: bigint) => {
  if (isKernelRootValidationNonce(nonce)) {
    return [sliceWalletKernelAddresses.webAuthnRootValidator] as const
  }
  const { validationMode, validationType } = getKernelNonceValidation(nonce)
  // A permission's own operation, an app grant's enabling one (0x08), or a
  // device passkey's (0x0c): each is checked by one of these two signers.
  if (
    (validationMode !== kernelValidationMode.normal &&
      validationMode !== kernelValidationMode.enable &&
      validationMode !== kernelValidationMode.enableReplayable) ||
    validationType !== kernelValidationType.permission
  ) {
    throw new Error("Wallet simulation does not support this validation mode.")
  }
  return [
    sliceWalletKernelAddresses.weightedP256Signer,
    sliceWalletKernelAddresses.webAuthnSigner
  ] as const
}

const parseSliceWalletEnableSimulationSignature = (
  nonce: bigint,
  signature: Hex
) => {
  const { permissionId, validationMode, validationType } =
    getKernelNonceValidation(nonce)
  if (
    validationMode !== kernelValidationMode.enable ||
    validationType !== kernelValidationType.permission ||
    permissionId === undefined
  ) {
    return null
  }
  try {
    const [installNonce, packages, enableSignature] = decodeAbiParameters(
      [
        { name: "nonce", type: "uint256" },
        kernelInstallAbiParameter,
        { name: "enableSignature", type: "bytes" },
        { name: "userOpSignature", type: "bytes" }
      ],
      signature
    )
    const policyPackages = packages.slice(0, -1)
    const signerPackage = packages.at(-1)
    const expectedPolicyModules = [
      sliceWalletKernelAddresses.callPolicy,
      sliceWalletKernelAddresses.timestampPolicy,
      ...(policyPackages.length === 3
        ? [sliceWalletKernelAddresses.rateLimitPolicy]
        : [])
    ]
    const permissionModulePrefix = pad(permissionId, {
      dir: "right",
      size: 32
    })
    if (
      (policyPackages.length !== 2 && policyPackages.length !== 3) ||
      signerPackage === undefined ||
      size(enableSignature) === 0 ||
      size(enableSignature) > 4_096 ||
      signerPackage.moduleType !== kernelModuleType.signer ||
      !isAddressEqual(
        signerPackage.module,
        sliceWalletKernelAddresses.weightedP256Signer
      ) ||
      signerPackage.internalData.toLowerCase() !==
        concat([permissionId, kernelPermissionExecuteSelector]).toLowerCase() ||
      signerPackage.moduleData
        .slice(0, permissionModulePrefix.length)
        .toLowerCase() !== permissionModulePrefix.toLowerCase() ||
      policyPackages.some(
        (install, index) =>
          install.moduleType !== kernelModuleType.policy ||
          install.internalData.toLowerCase() !== permissionId.toLowerCase() ||
          expectedPolicyModules[index] === undefined ||
          !isAddressEqual(install.module, expectedPolicyModules[index]) ||
          install.moduleData
            .slice(0, permissionModulePrefix.length)
            .toLowerCase() !== permissionModulePrefix.toLowerCase()
      )
    ) {
      return null
    }
    return {
      enableSignature,
      installNonce,
      packages,
      permissionId,
      policyCount: policyPackages.length
    }
  } catch {
    return null
  }
}

const toSliceWalletEnableSimulationSignature = (
  nonce: bigint,
  preparedSignature: Hex
) => {
  const parsed = parseSliceWalletEnableSimulationSignature(
    nonce,
    preparedSignature
  )
  if (parsed === null) return null
  const normalNonce =
    getKernelPermissionNonceKey({ permissionId: parsed.permissionId }) << 64n
  return encodeKernelEnableSignature({
    enableSignature: parsed.enableSignature,
    installNonce: parsed.installNonce,
    packages: parsed.packages,
    userOperationSignature: getSliceWalletSimulationSignature(
      normalNonce,
      parsed.policyCount
    )
  })
}

/**
 * A device passkey's enabling operation, with the device's own signature
 * replaced by the simulation's: the packages and the root's approval stay as
 * prepared, so the simulation installs the device through the real approval
 * check (a spent or foreign approval fails there as it would on chain).
 */
const toSliceWalletDeviceEnableSimulationSignature = (
  nonce: bigint,
  preparedSignature: Hex
) => {
  const enabling = parseSliceWalletDeviceEnablingUserOperation({
    nonce,
    signature: preparedSignature
  })
  if (enabling === null) return null
  return encodeKernelEnableSignature({
    enableSignature: enabling.approvalSignature,
    installNonce: enabling.installNonce,
    packages: getKernelPermissionInstalls(
      getSliceWalletDevicePermissionData(enabling.credential)
    ),
    // The device permission holds one policy (SudoPolicy).
    userOperationSignature: encodeKernelPermissionSignature({
      policySignatures: ["0x"],
      signerSignature: weightedP256DummySignature
    })
  })
}

/** The simulation's form of an enabling operation's prepared signature. */
const toSliceWalletEnablingSimulationSignature = (
  nonce: bigint,
  preparedSignature: Hex
) =>
  getKernelNonceValidation(nonce).validationMode ===
  kernelValidationMode.enableReplayable
    ? toSliceWalletDeviceEnableSimulationSignature(nonce, preparedSignature)
    : toSliceWalletEnableSimulationSignature(nonce, preparedSignature)

export const getSliceWalletSimulationSignature = (
  nonce: bigint,
  permissionPolicyCount = maximumInstalledPermissionPolicies,
  preparedSignature?: Hex
): Hex => {
  if (isKernelRootValidationNonce(nonce)) return "0x"
  getSliceWalletSimulationValidatorAddresses(nonce)
  const { validationMode } = getKernelNonceValidation(nonce)
  if (validationMode !== kernelValidationMode.normal) {
    const simulationSignature =
      preparedSignature === undefined
        ? null
        : toSliceWalletEnablingSimulationSignature(nonce, preparedSignature)
    if (simulationSignature === null) {
      throw new Error(
        "Wallet enable-mode simulation requires its prepared signature."
      )
    }
    return simulationSignature
  }
  if (
    !Number.isSafeInteger(permissionPolicyCount) ||
    permissionPolicyCount < 1 ||
    permissionPolicyCount > maximumInstalledPermissionPolicies
  ) {
    throw new Error("Wallet simulation permission policy count is invalid.")
  }
  return encodeKernelPermissionSignature({
    policySignatures: Array.from(
      { length: permissionPolicyCount },
      () => "0x" as const
    ),
    signerSignature: weightedP256DummySignature
  })
}

export const isSliceWalletSimulationSignature = (
  nonce: bigint,
  signature: Hex
) => {
  if (isKernelRootValidationNonce(nonce)) return signature === "0x"
  getSliceWalletSimulationValidatorAddresses(nonce)
  if (
    getKernelNonceValidation(nonce).validationMode !==
    kernelValidationMode.normal
  ) {
    return (
      toSliceWalletEnablingSimulationSignature(
        nonce,
        signature
      )?.toLowerCase() === signature.toLowerCase()
    )
  }
  return Array.from(
    { length: maximumInstalledPermissionPolicies },
    (_, index) => index + 1
  ).some(
    (policyCount) =>
      getSliceWalletSimulationSignature(nonce, policyCount).toLowerCase() ===
      signature.toLowerCase()
  )
}

const transactionIntrinsicGas = (data: Hex) => {
  let gas = 21_000n
  for (let index = 2; index < data.length; index += 2) {
    gas += data.slice(index, index + 2) === "00" ? 4n : 16n
  }
  return gas
}

export const getSliceWalletSimulationPlan = (
  userOperation: SliceWalletUnsignedUserOperation,
  {
    permissionPolicyCount,
    userOperationSignature
  }: { permissionPolicyCount?: number; userOperationSignature?: Hex } = {}
) => {
  if (
    (userOperation.factory === undefined) !==
    (userOperation.factoryData === undefined)
  ) {
    throw new Error("Wallet simulation requires complete factory fields.")
  }
  const signature = getSliceWalletSimulationSignature(
    userOperation.nonce,
    permissionPolicyCount,
    userOperationSignature
  )
  const validatorAddresses = getSliceWalletSimulationValidatorAddresses(
    userOperation.nonce
  )
  const data = encodeFunctionData({
    abi: sliceWalletEntryPoint.abi,
    args: [
      [toPackedUserOperation({ ...userOperation, signature })],
      sliceWalletSimulationCaller
    ],
    functionName: "handleOps"
  })
  const intrinsicGas = transactionIntrinsicGas(data)
  return {
    // The validation module selected by the nonce is stubbed only in the
    // simulation input. The prepared operation and its authorization hash are
    // never changed. Snapshot reads use a separate static-call forwarder.
    stateOverrides: {
      ...Object.fromEntries(
        validatorAddresses.map((address) => [
          address,
          { code: sliceWalletSimulationValidatorCode }
        ])
      ),
      [sliceWalletSimulationStaticCallProxy]: {
        code: sliceWalletSimulationStaticCallCode
      }
    } satisfies ProtocolRecord,
    transactions: [
      {
        call: {
          data,
          from: sliceWalletSimulationCaller,
          gas: toHex(maximumSimulationTransactionGas),
          to: sliceWalletEntryPoint.address
        } satisfies ProtocolRecord,
        executionGas: maximumSimulationTransactionGas - intrinsicGas,
        intrinsicGas,
        label: "wallet operation" as const
      }
    ]
  }
}

export const getSliceWalletUserOperationSimulationResult = (
  logs: readonly SimulatedLog[],
  account: Address
) => {
  for (const log of logs) {
    if (
      log.address.toLowerCase() !== sliceWalletEntryPoint.address.toLowerCase()
    ) {
      continue
    }
    try {
      const decoded = decodeEventLog({
        abi: sliceWalletEntryPoint.abi,
        data: log.data,
        topics: log.topics as [Hex, ...Hex[]]
      })
      if (
        decoded.eventName === "UserOperationEvent" &&
        decoded.args.sender.toLowerCase() === account.toLowerCase()
      ) {
        return {
          gasCost: decoded.args.actualGasCost,
          gasUsed: decoded.args.actualGasUsed,
          success: decoded.args.success
        }
      }
    } catch {}
  }
  return null
}
