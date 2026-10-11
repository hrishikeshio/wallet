import { decodeFunctionData, isAddressEqual } from "viem"
import { entryPoint09Abi } from "viem/account-abstraction"
import { decodeKernelCalls } from "../kernel/execution"
import { kernelEntryPoint } from "../protocol/kernel"
import type { SliceWalletRotationEntry } from "../types/rotation"

/**
 * The rotation keys an entry burns: its calls to EntryPoint's
 * `incrementNonce`, which advance the account's own sequence on that key
 * without an operation (a cancelled recovery's signed proposal dies so).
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
