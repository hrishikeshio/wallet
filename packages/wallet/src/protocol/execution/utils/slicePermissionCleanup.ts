import {
  decodeFunctionData,
  encodeFunctionData,
  isAddressEqual,
  size,
  slice
} from "viem"
import { sliceWalletKernelAddresses } from "../../constants"
import {
  kernelValidationManagementAbi,
  kernelWebAuthnValidatorLifecycleAbi
} from "../../kernel/abi"
import type { SliceSmartAccountCall } from "../../types/commerce"

/** Detached upstream config may be cleared only before its matching reinstall. */
export const isAcceptedPermissionCleanupCall = ({
  call,
  followingCalls,
  isAcceptedInstallCall
}: {
  call: SliceSmartAccountCall
  followingCalls: readonly SliceSmartAccountCall[]
  isAcceptedInstallCall: (call: SliceSmartAccountCall) => boolean
}) => {
  if (
    call.value !== 0n ||
    ![
      sliceWalletKernelAddresses.weightedEcdsaSigner,
      sliceWalletKernelAddresses.webAuthnSigner,
      sliceWalletKernelAddresses.timelockPolicy
    ].some((module) => isAddressEqual(module, call.target))
  )
    return false
  try {
    const cleanup = decodeFunctionData({
      abi: kernelWebAuthnValidatorLifecycleAbi,
      data: call.data
    })
    const [data] = cleanup.args
    if (
      cleanup.functionName !== "onUninstall" ||
      size(data) !== 32 ||
      slice(data, 4) !== `0x${"00".repeat(28)}` ||
      encodeFunctionData({
        abi: kernelWebAuthnValidatorLifecycleAbi,
        args: [data],
        functionName: "onUninstall"
      }).toLowerCase() !== call.data.toLowerCase()
    )
      return false
    return followingCalls.some((installCall) => {
      if (!isAcceptedInstallCall(installCall)) return false
      const install = decodeFunctionData({
        abi: kernelValidationManagementAbi,
        data: installCall.data
      })
      return (
        install.functionName === "installModule" &&
        install.args[0].some(
          (entry) =>
            isAddressEqual(entry.module, call.target) &&
            size(entry.moduleData) >= 32 &&
            slice(entry.moduleData, 0, 32).toLowerCase() === data.toLowerCase()
        )
      )
    })
  } catch {
    return false
  }
}
