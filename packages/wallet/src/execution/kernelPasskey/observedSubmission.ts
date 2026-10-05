import type { Hex } from "viem"
import {
  getUserOperationHash,
  type UserOperation
} from "viem/account-abstraction"
import { sliceKernelConfig } from "../../protocol/index"
import type { CreateSliceKernelPasskeyTransportParameters } from "../../types/accountClient"
import { isSliceBundlerAdmissionRejection } from "../utils/bundlerRejection"
import { SliceAccountClientExecutionError } from "../utils/sliceAccountClient"

export const submitObservedUserOperation = async ({
  account,
  chainId,
  beforeSubmitUserOperation,
  sendPreparedUserOperation,
  userOperation
}: {
  account: CreateSliceKernelPasskeyTransportParameters["account"]
  chainId: number
  beforeSubmitUserOperation: NonNullable<
    CreateSliceKernelPasskeyTransportParameters["beforeSubmitUserOperation"]
  >
  sendPreparedUserOperation: (operation: UserOperation<"0.9">) => Promise<Hex>
  userOperation: UserOperation<"0.9">
}) => {
  // The observer and transport see the same immutable signed operation.
  const operation = Object.freeze({
    ...userOperation,
    ...(userOperation.authorization === undefined
      ? {}
      : {
          authorization: Object.freeze({ ...userOperation.authorization })
        })
  })
  let userOperationHash: Hex | undefined
  try {
    userOperationHash = getUserOperationHash({
      chainId,
      entryPointAddress: sliceKernelConfig.entryPoint,
      entryPointVersion: "0.9",
      userOperation: operation
    })
    await beforeSubmitUserOperation({
      account: account.address,
      chainId,
      userOperation: operation,
      userOperationHash
    })
  } catch (error) {
    throw new SliceAccountClientExecutionError(
      error instanceof Error ? error.message : "Payment persistence failed.",
      {
        ...(error instanceof Error ? { cause: error } : {}),
        account: account.address,
        ...(userOperationHash === undefined ? {} : { userOperationHash }),
        wasBroadcast: false
      }
    )
  }

  let submittedHash: Hex
  try {
    submittedHash = await sendPreparedUserOperation(operation)
  } catch (error) {
    // Internal/server errors retain the journal: only a provable refusal establishes non-submission.
    const rejected = isSliceBundlerAdmissionRejection(error)
    throw new SliceAccountClientExecutionError(
      error instanceof Error ? error.message : "Payment submission is unknown.",
      {
        ...(error instanceof Error ? { cause: error } : {}),
        account: account.address,
        userOperationHash,
        ...(rejected ? { fallbackReason: "bundler-rejected" } : {}),
        wasBroadcast: !rejected
      }
    )
  }
  if (submittedHash.toLowerCase() !== userOperationHash.toLowerCase()) {
    throw new SliceAccountClientExecutionError(
      "Bundler returned a hash that differs from the signed payment.",
      { account: account.address, userOperationHash, wasBroadcast: true }
    )
  }
  return userOperationHash
}
