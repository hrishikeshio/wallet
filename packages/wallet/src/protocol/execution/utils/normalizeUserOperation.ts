import type { UserOperation } from "viem/account-abstraction"

/** Canonical optional fields, shared by every preparation/signing boundary. */
export const normalizeSliceWalletUserOperation = (
  operation: UserOperation<"0.9">
): UserOperation<"0.9"> => {
  if (operation.paymaster !== undefined) return operation
  const {
    paymasterData,
    paymasterPostOpGasLimit,
    paymasterSignature,
    paymasterVerificationGasLimit,
    ...selfFunded
  } = operation
  // Estimators can return empty paymaster fields for self-funded operations.
  // Only discard those inert values; never hide a malformed sponsorship request.
  if (
    (paymasterData !== undefined && paymasterData !== "0x") ||
    (paymasterPostOpGasLimit !== undefined && paymasterPostOpGasLimit !== 0n) ||
    (paymasterSignature !== undefined && paymasterSignature !== "0x") ||
    (paymasterVerificationGasLimit !== undefined &&
      paymasterVerificationGasLimit !== 0n)
  ) {
    throw new Error("Paymaster fields require a paymaster address.")
  }
  return selfFunded
}
