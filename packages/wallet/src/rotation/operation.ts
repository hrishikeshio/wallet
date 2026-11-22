import {
  type Address,
  decodeFunctionData,
  getAddress,
  type Hex,
  isAddressEqual
} from "viem"
import {
  entryPoint09Abi,
  getUserOperationHash,
  type UserOperation
} from "viem/account-abstraction"
import { assertSliceWalletExecutionSafety } from "../executionSafety"
import { decodeKernelCalls, encodeKernelCalls } from "../kernel/execution"
import {
  decodeKernelNonce,
  getKernelChainAgnosticUserOperationHash,
  kernelEntryPoint,
  kernelValidationMode,
  kernelValidationType
} from "../protocol/kernel"
import type { SliceKernelCall } from "../protocol/types/kernel"
import type {
  SliceWalletReplayableOperation,
  SliceWalletReplayableUserOperation,
  SliceWalletRotationEntry,
  SliceWalletRotationGas
} from "../types/rotation"

/** An account change's call data: the atomic batch of its calls. */
export const encodeSliceWalletChangeCallData = (
  calls: readonly SliceKernelCall[]
) => {
  if (calls.length === 0) throw new Error("A change needs a call.")
  return encodeKernelCalls(calls)
}

/** A nonempty Kernel execution on a dedicated account-change nonce. */
export const isSliceWalletChangeCallData = ({
  callData,
  nonce
}: {
  callData: Hex
  nonce: bigint
}) => {
  try {
    return (
      decodeKernelNonce(nonce).validationMode ===
        kernelValidationMode.replayable &&
      decodeKernelCalls(callData).length > 0
    )
  } catch {
    return false
  }
}

/**
 * The EntryPoint keys an entry burns: its calls to EntryPoint's
 * `incrementNonce`, which advance the account's own sequence on that key
 * without an operation (a stopped recovery request's signed operations die
 * so).
 */
export const getSliceWalletRotationEntryBurns = (
  entry: Pick<SliceWalletRotationEntry, "callData">
): bigint[] => {
  let calls: ReturnType<typeof decodeKernelCalls>
  try {
    calls = decodeKernelCalls(entry.callData)
  } catch {
    return []
  }
  return calls.flatMap((call) => {
    if (!isAddressEqual(call.to, kernelEntryPoint.address)) return []
    try {
      const decoded = decodeFunctionData({
        abi: entryPoint09Abi,
        data: call.data ?? "0x"
      })
      return decoded.functionName === "incrementNonce" ? [decoded.args[0]] : []
    } catch {
      return []
    }
  })
}

/** The most an operation can take from the account's deposit or balance. */
export const getSliceWalletReplayablePrefund = (gas: SliceWalletRotationGas) =>
  (gas.callGasLimit + gas.verificationGasLimit + gas.preVerificationGas) *
  gas.maxFeePerGas

export const toSliceWalletReplayableViemUserOperation = (
  userOperation: SliceWalletReplayableUserOperation
): UserOperation<"0.9"> => ({
  callData: userOperation.callData,
  callGasLimit: userOperation.callGasLimit,
  maxFeePerGas: userOperation.maxFeePerGas,
  maxPriorityFeePerGas: userOperation.maxPriorityFeePerGas,
  nonce: userOperation.nonce,
  preVerificationGas: userOperation.preVerificationGas,
  sender: userOperation.sender,
  signature: userOperation.signature,
  verificationGasLimit: userOperation.verificationGasLimit
})

/** The EntryPoint's own (chain-bound) hash: what receipts and events name. */
export const getSliceWalletReplayableEntryPointHash = ({
  chainId,
  userOperation
}: {
  chainId: number
  userOperation: SliceWalletReplayableUserOperation
}) =>
  getUserOperationHash({
    chainId,
    entryPointAddress: kernelEntryPoint.address,
    entryPointVersion: "0.9",
    userOperation: toSliceWalletReplayableViemUserOperation(userOperation)
  })

/** Refuses anything but a replayable root or permission operation. */
export const assertSliceWalletReplayableUserOperation = (
  userOperation: SliceWalletReplayableUserOperation
) => {
  const { validationMode, validationType } = decodeKernelNonce(
    userOperation.nonce
  )
  // Replayable alone: an enable-mode operation would install modules inline.
  if (
    validationMode !== kernelValidationMode.replayable ||
    (validationType !== kernelValidationType.root &&
      validationType !== kernelValidationType.permission)
  ) {
    throw new Error(
      "A rotation must use a replayable root or permission nonce."
    )
  }
  const extra = userOperation as Record<string, unknown>
  if (
    [
      "factory",
      "factoryData",
      "initCode",
      "paymaster",
      "paymasterAndData"
    ].some((field) => extra[field] !== undefined)
  ) {
    throw new Error(
      "A replayable operation never deploys or names a paymaster: those bytes differ by chain."
    )
  }
}

/** The chain-agnostic hash Kernel checks for a replayable operation. */
export const getSliceWalletReplayableOperationHash = (
  userOperation: SliceWalletReplayableUserOperation
) => {
  assertSliceWalletReplayableUserOperation(userOperation)
  return getKernelChainAgnosticUserOperationHash({
    entryPointAddress: kernelEntryPoint.address,
    userOperation: toSliceWalletReplayableViemUserOperation({
      ...userOperation,
      signature: "0x"
    })
  })
}

/**
 * One replayable operation for `chainIds`: `callData` at `nonce` with
 * `gas`, and the chain-agnostic hash its signers sign once. Every chain must
 * accept the gas (`assertSliceWalletExecutionSafety`).
 */
export const prepareSliceWalletReplayableOperation = ({
  account,
  callData,
  chainIds,
  gas,
  nonce
}: {
  account: Address
  callData: Hex
  chainIds: readonly number[]
  gas: SliceWalletRotationGas
  nonce: bigint
}): SliceWalletReplayableOperation => {
  const userOperation: SliceWalletReplayableUserOperation = {
    ...gas,
    callData,
    nonce,
    sender: getAddress(account),
    signature: "0x"
  }
  for (const chainId of chainIds)
    assertSliceWalletExecutionSafety({ chainId, userOperation })
  return {
    chainIds,
    hash: getSliceWalletReplayableOperationHash(userOperation),
    userOperation
  }
}
