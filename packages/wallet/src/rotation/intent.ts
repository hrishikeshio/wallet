import {
  type Address,
  decodeFunctionData,
  type Hex,
  isAddressEqual,
  pad,
  size,
  slice
} from "viem"
import { decodeKernelCalls, encodeKernelCalls } from "../kernel/execution"
import { isAcceptedSliceRotationCall } from "../protocol/execution/utils/sliceCallPolicy"
import { isAcceptedPermissionCleanupCall } from "../protocol/execution/utils/slicePermissionCleanup"
import {
  encodeKernelInstallPackagesCall,
  kernelModuleType,
  kernelPermissionExecuteSelector,
  kernelValidationManagementAbi
} from "../protocol/kernel"
import type { SliceSmartAccountCall } from "../protocol/types/commerce"
import type { SliceWalletReplayableUserOperation } from "../types/rotation"
import { isSliceWalletAccountChangeAdmitted } from "./candidates"

/**
 * Compare admitted signed intentions while retaining every account effect.
 * Only leading detached-config cleanup for a canonical matching reinstall
 * is omitted. The original bytes still require successful Kernel execution
 * in simulation before any variant can become a pending operation.
 */
export const getSliceWalletAccountChangeIntent = ({
  account,
  chainId,
  userOperation
}: {
  account: Address
  chainId: number
  userOperation: SliceWalletReplayableUserOperation
}): Hex | null => {
  if (!isSliceWalletAccountChangeAdmitted({ account, chainId, userOperation }))
    return null
  const calls = decodeKernelCalls(userOperation.callData).map(
    ({ data = "0x", to, value = 0n }): SliceSmartAccountCall => ({
      data,
      target: to,
      value
    })
  )
  const canonicalReinstall = (call: SliceSmartAccountCall) => {
    if (
      !isAddressEqual(call.target, account) ||
      !isAcceptedSliceRotationCall(call, { chainId, sender: account })
    )
      return false
    try {
      const install = decodeFunctionData({
        abi: kernelValidationManagementAbi,
        data: call.data
      })
      if (install.functionName !== "installModule") return false
      const [packages] = install.args
      const signer = packages.at(-1)
      if (signer === undefined || size(signer.internalData) !== 8) return false
      const id = slice(signer.internalData, 0, 4).toLowerCase()
      const paddedId = pad(id as Hex, { dir: "right", size: 32 })
      return (
        encodeKernelInstallPackagesCall(packages).toLowerCase() ===
          call.data.toLowerCase() &&
        packages.every((entry) => {
          const internal = entry.internalData.toLowerCase()
          return (
            size(entry.moduleData) >= 32 &&
            slice(entry.moduleData, 0, 32).toLowerCase() === paddedId &&
            (entry.moduleType === kernelModuleType.policy
              ? internal === id
              : entry.moduleType === kernelModuleType.signer &&
                internal === `${id}${kernelPermissionExecuteSelector.slice(2)}`)
          )
        })
      )
    } catch {
      return false
    }
  }
  let prefix = 0
  while (prefix < calls.length) {
    const call = calls[prefix]
    if (
      call === undefined ||
      !isAcceptedPermissionCleanupCall({
        call,
        followingCalls: calls.slice(prefix + 1),
        isAcceptedInstallCall: canonicalReinstall
      })
    )
      break
    prefix += 1
  }
  return encodeKernelCalls(
    calls.slice(prefix).map(({ data, target, value }) => ({
      data,
      to: target,
      value
    }))
  )
}
