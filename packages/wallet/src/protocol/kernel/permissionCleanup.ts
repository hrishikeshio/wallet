import {
  type Address,
  encodeFunctionData,
  isAddressEqual,
  pad,
  parseAbi
} from "viem"
import { getCode, multicall } from "viem/actions"
import { getAction } from "viem/utils"
import { sliceWalletKernelAddresses } from "../constants"
import type {
  SliceKernelClient,
  SliceKernelPermissionData
} from "../types/kernel"
import { kernelAccountAbi } from "./abi"
import { getKernelPermissionInstalls } from "./permission"

const detachedConfigAbi = parseAbi([
  "function weightedStorage(bytes32 id,address kernel) view returns (uint24 totalWeight,uint24 threshold,address firstGuardian)",
  "function webAuthnSignerStorage(bytes32 id,address kernel) view returns (uint256 pubKeyX,uint256 pubKeyY)",
  "function timelockConfig(bytes32 id,address kernel) view returns (uint48 delay,uint48 expirationPeriod,address guardian,bool initialized)",
  "function onUninstall(bytes data)"
])

/**
 * The pinned upstream modules reject reinstall while their config is live.
 * Kernel can remove their authority even when an uninstall callback fails.
 * An owner-authorized installation clears only that detached config first;
 * these direct callbacks propagate failure instead of silently ignoring it.
 */
export const getKernelPermissionDetachedCleanupCalls = async ({
  account,
  client,
  permission
}: {
  account: Address
  client: SliceKernelClient
  permission: SliceKernelPermissionData
}) => {
  const installs = getKernelPermissionInstalls(permission)
  const packages = installs.flatMap((install, installIndex) => {
    const functionName = isAddressEqual(
      install.module,
      sliceWalletKernelAddresses.weightedEcdsaSigner
    )
      ? ("weightedStorage" as const)
      : isAddressEqual(
            install.module,
            sliceWalletKernelAddresses.webAuthnSigner
          )
        ? ("webAuthnSignerStorage" as const)
        : isAddressEqual(
              install.module,
              sliceWalletKernelAddresses.timelockPolicy
            )
          ? ("timelockConfig" as const)
          : undefined
    return functionName === undefined
      ? []
      : [{ functionName, install, installIndex }]
  })
  const code = await getAction(client, getCode, "getCode")({ address: account })
  if (code === undefined || code === "0x") return []
  const id = pad(permission.id, { dir: "right", size: 32 })
  const states = await getAction(
    client,
    multicall,
    "multicall"
  )({
    allowFailure: false,
    contracts: [
      ...installs.map((install) => ({
        abi: kernelAccountAbi,
        address: account,
        args: [install.moduleType, install.module, permission.id] as const,
        functionName: "isModuleInstalled" as const
      })),
      ...packages.map(({ functionName, install }) => ({
        abi: detachedConfigAbi,
        address: install.module,
        args: [id, account] as const,
        functionName
      }))
    ]
  })
  if (states.length !== installs.length + packages.length)
    throw new Error("Kernel permission cleanup responses are incomplete.")
  const moduleStates = states.slice(0, installs.length)
  if (moduleStates.some((state) => typeof state !== "boolean"))
    throw new Error("Kernel permission membership response is invalid.")
  if (moduleStates.some((state) => state === true)) {
    if (moduleStates.every((state) => state === true)) return []
    throw new Error(
      "Kernel permission is partially installed. Remove its remaining modules before reinstalling."
    )
  }
  return packages.flatMap(({ functionName, install, installIndex }, index) => {
    const installed = states[installIndex]
    const config = states[installs.length + index]
    if (typeof installed !== "boolean" || !Array.isArray(config))
      throw new Error("Kernel permission cleanup response is invalid.")
    if (installed) return []
    if (
      (functionName === "timelockConfig" && typeof config[3] !== "boolean") ||
      (functionName === "weightedStorage" && typeof config[0] !== "number") ||
      (functionName === "webAuthnSignerStorage" &&
        (typeof config[0] !== "bigint" || typeof config[1] !== "bigint"))
    )
      throw new Error("Kernel permission cleanup configuration is invalid.")
    const initialized =
      functionName === "timelockConfig"
        ? config[3] === true
        : functionName === "weightedStorage"
          ? typeof config[0] === "number" && config[0] > 0
          : config[0] !== 0n || config[1] !== 0n
    return initialized
      ? [
          {
            data: encodeFunctionData({
              abi: detachedConfigAbi,
              args: [id],
              functionName: "onUninstall"
            }),
            to: install.module,
            value: 0n
          }
        ]
      : []
  })
}
