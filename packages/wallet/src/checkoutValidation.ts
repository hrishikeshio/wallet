import { type Address, isAddressEqual } from "viem"
import { getUserOperationHash } from "viem/account-abstraction"
import { assertSliceWalletExecutionSafety } from "./executionSafety"
import {
  decodeSliceWalletRootUserOperationCalls,
  sliceWalletEntryPoint,
  type WalletCall
} from "./protocol/index"
import type { SliceWalletUnsignedUserOperation } from "./types/frame"

/** Shared browser/server check for the exact operation the native ceremony reviews. */
export const assertSliceWalletPreparedCheckout = (
  request: {
    account: Address
    chainId: number
    calls: readonly WalletCall[]
    expiresAt: number
  },
  userOperation: SliceWalletUnsignedUserOperation
) => {
  if (Date.now() >= request.expiresAt)
    throw new Error(
      "This checkout has expired. Prepare a fresh quote before approval."
    )
  if (!isAddressEqual(userOperation.sender, request.account))
    throw new Error("Checkout sender does not match the connected account.")
  assertSliceWalletExecutionSafety({ chainId: request.chainId, userOperation })
  const calls = decodeSliceWalletRootUserOperationCalls({
    account: request.account,
    callData: userOperation.callData
  })
  if (
    calls.length !== request.calls.length ||
    calls.some((call, index) => {
      const expected = request.calls[index]
      return (
        !isAddressEqual(call.to, expected.to) ||
        (call.data ?? "0x").toLowerCase() !==
          (expected.data ?? "0x").toLowerCase() ||
        (call.value ?? 0n) !== (expected.value ?? 0n)
      )
    })
  )
    throw new Error("Prepared checkout changed the reviewed calls.")
  return getUserOperationHash({
    chainId: request.chainId,
    entryPointAddress: sliceWalletEntryPoint.address,
    entryPointVersion: sliceWalletEntryPoint.version,
    userOperation: { ...userOperation, signature: "0x" }
  })
}
