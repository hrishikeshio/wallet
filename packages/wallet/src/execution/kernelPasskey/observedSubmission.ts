import { BaseError, type Hex, RpcRequestError } from "viem"
import {
  getUserOperationHash,
  type UserOperation
} from "viem/account-abstraction"
import {
  sliceBundlerRetryDataCode,
  sliceBundlerRetryRpcCode
} from "../../protocol/execution"
import { sliceKernelConfig } from "../../protocol/index"
import type { CreateSliceKernelPasskeyTransportParameters } from "../../types/accountClient"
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
    const rpcError =
      error instanceof BaseError
        ? (error.walk(
            (cause) => cause instanceof RpcRequestError
          ) as RpcRequestError | null)
        : null
    // Only ERC-7769 admission errors or the pinned Slice fee-admission marker
    // establish non-submission. Internal/server errors retain the journal.
    const rejected =
      rpcError !== null &&
      ([
        -32602, -32500, -32501, -32502, -32503, -32504, -32505, -32507, -32508
      ].includes(rpcError.code) ||
        (rpcError.code === sliceBundlerRetryRpcCode &&
          typeof rpcError.data === "object" &&
          rpcError.data !== null &&
          "code" in rpcError.data &&
          rpcError.data.code === sliceBundlerRetryDataCode &&
          "provider" in rpcError.data &&
          rpcError.data.provider === "alto-v2" &&
          "version" in rpcError.data &&
          rpcError.data.version === "1" &&
          "reason" in rpcError.data &&
          (rpcError.data.reason === "fee_floor" ||
            rpcError.data.reason === "replacement_underpriced")))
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
