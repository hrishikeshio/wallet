import {
  type Address,
  decodeEventLog,
  encodeFunctionData,
  type Hex,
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
import {
  getKernelNonceValidation,
  isKernelRootValidationNonce
} from "./protocol/execution/utils/sliceUserOperationPolicy"
import type { SliceWalletProtocolValue } from "./protocol/index"
import {
  encodeKernelPermissionSignature,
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

export const getSliceWalletSimulationValidatorAddresses = (nonce: bigint) => {
  if (isKernelRootValidationNonce(nonce)) {
    return [sliceWalletKernelAddresses.webAuthnRootValidator] as const
  }
  const { validationMode, validationType } = getKernelNonceValidation(nonce)
  if (
    validationMode !== kernelValidationMode.normal ||
    validationType !== kernelValidationType.permission
  ) {
    throw new Error("Wallet simulation does not support this validation mode.")
  }
  return [
    sliceWalletKernelAddresses.weightedP256Signer,
    sliceWalletKernelAddresses.webAuthnSignerV004
  ] as const
}

export const getSliceWalletSimulationSignature = (
  nonce: bigint,
  permissionPolicyCount = maximumInstalledPermissionPolicies
): Hex => {
  if (isKernelRootValidationNonce(nonce)) return "0x"
  getSliceWalletSimulationValidatorAddresses(nonce)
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
  { permissionPolicyCount }: { permissionPolicyCount?: number } = {}
) => {
  if (
    (userOperation.factory === undefined) !==
    (userOperation.factoryData === undefined)
  ) {
    throw new Error("Wallet simulation requires complete factory fields.")
  }
  const signature = getSliceWalletSimulationSignature(
    userOperation.nonce,
    permissionPolicyCount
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
