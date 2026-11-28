import { getSliceWalletChainPolicy } from "./protocol/index"
import { SliceWalletOperationValidationError } from "./protocol/operationValidationError"
import { isSliceWalletUserOperationSponsored } from "./protocol/sponsorship"
import type { SliceWalletUnsignedUserOperation } from "./types/frame"

const developmentChainIds = new Set([31_337, 31_338])
const baseExecutionSafetyEnvelope =
  getSliceWalletChainPolicy(8453).executionSafety
const localExecutionSafetyEnvelope = {
  ...baseExecutionSafetyEnvelope,
  // Alto's local v0.9 estimator simulates with 10M gas and applies a 130%
  // verification multiplier. Keep local fork signing inside those bounds
  // without widening any funded-network envelope.
  maxCallGasLimit: 10_000_000n,
  maxNativeCostWei: 470_000_000_000_000_000n,
  maxPaymasterPostOpGasLimit: 2_400_000n,
  maxPaymasterVerificationGasLimit: 6_500_000n,
  maxPrefundWei: 648_000_000_000_000_000n,
  maxVerificationGasLimit: 13_000_000n
} as const

export const getSliceWalletExecutionSafetyEnvelope = (chainId: number) =>
  developmentChainIds.has(chainId)
    ? localExecutionSafetyEnvelope
    : getSliceWalletChainPolicy(chainId).executionSafety

type GasLimits = Pick<
  SliceWalletUnsignedUserOperation,
  "callGasLimit" | "preVerificationGas" | "verificationGasLimit"
> & {
  paymasterPostOpGasLimit?: bigint | null
  paymasterVerificationGasLimit?: bigint | null
}

/**
 * Declared per-operation gas ceilings (pre-verification, verification, call,
 * and paymaster phases) that the EntryPoint enforces when charging prefund.
 */
export const getSliceWalletUserOperationDeclaredGasCeiling = (
  userOperation: GasLimits
) => {
  const paymasterVerificationGasLimit =
    userOperation.paymasterVerificationGasLimit ?? 0n
  const paymasterPostOpGasLimit = userOperation.paymasterPostOpGasLimit ?? 0n
  return (
    userOperation.callGasLimit +
    userOperation.preVerificationGas +
    userOperation.verificationGasLimit +
    paymasterVerificationGasLimit +
    paymasterPostOpGasLimit
  )
}

export const getSliceWalletUserOperationGasExposure = (
  userOperation: GasLimits & { maxFeePerGas: bigint }
) => {
  const accountGas =
    userOperation.callGasLimit +
    userOperation.preVerificationGas +
    userOperation.verificationGasLimit
  const prefundGas =
    getSliceWalletUserOperationDeclaredGasCeiling(userOperation)

  return {
    maxNativeCostWei: accountGas * userOperation.maxFeePerGas,
    maxPrefundWei: prefundGas * userOperation.maxFeePerGas
  }
}

/** The maximum network fee this operation can charge its account, in wei. */
export const getSliceWalletMaxAccountGasFee = (
  operation: GasLimits & { maxFeePerGas: bigint; paymaster?: string | null }
) =>
  isSliceWalletUserOperationSponsored(operation)
    ? 0n
    : getSliceWalletUserOperationGasExposure(operation).maxPrefundWei

export const assertSliceWalletExecutionSafety = ({
  chainId,
  userOperation
}: {
  chainId: number
  userOperation: SliceWalletUnsignedUserOperation
}) => {
  const envelope = getSliceWalletExecutionSafetyEnvelope(chainId)
  const paymasterVerificationGasLimit =
    userOperation.paymasterVerificationGasLimit ?? 0n
  const paymasterPostOpGasLimit = userOperation.paymasterPostOpGasLimit ?? 0n

  if (
    userOperation.callGasLimit > envelope.maxCallGasLimit ||
    userOperation.verificationGasLimit > envelope.maxVerificationGasLimit ||
    userOperation.preVerificationGas > envelope.maxPreVerificationGas ||
    paymasterVerificationGasLimit > envelope.maxPaymasterVerificationGasLimit ||
    paymasterPostOpGasLimit > envelope.maxPaymasterPostOpGasLimit ||
    userOperation.maxFeePerGas > envelope.maxFeePerGas ||
    userOperation.maxPriorityFeePerGas > envelope.maxPriorityFeePerGas ||
    userOperation.maxPriorityFeePerGas > userOperation.maxFeePerGas
  ) {
    throw new SliceWalletOperationValidationError(
      "Wallet operation exceeds the gas safety envelope."
    )
  }

  const exposure = getSliceWalletUserOperationGasExposure(userOperation)
  if (
    exposure.maxPrefundWei > envelope.maxPrefundWei ||
    exposure.maxNativeCostWei > envelope.maxNativeCostWei
  ) {
    throw new SliceWalletOperationValidationError(
      "Wallet operation exceeds the gas cost safety envelope."
    )
  }
  return exposure
}
