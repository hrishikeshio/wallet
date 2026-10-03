import {
  type Address,
  concat,
  decodeAbiParameters,
  decodeFunctionData,
  type Hex,
  isAddressEqual,
  size,
  slice,
  toHex
} from "viem"
import { sliceWalletKernelAddresses } from "../../constants"
import { kernelAccountAbi } from "../../kernel/abi"
import { resolveSliceWalletDeployment } from "../../kernel/deploymentProfiles"
import { encodeKernelInstallPackagesCall } from "../../kernel/permission"
import { getSliceWalletP256SignerId } from "../../p256Server"
import { encodeSliceWalletCheckoutPermissionInstallCall } from "../../permission"
import { getWalletPermissionId } from "../../policy"
import type { SliceCheckoutPermissionInstall } from "../../types/commerce"
import type { SliceWalletFrameSession } from "../../types/frame"
import { createSliceCheckoutPolicyDescriptor } from "./policies"

/** Recognizes only the canonical checkout install; arbitrary account administration stays outside checkout. */
export const getSliceCheckoutPermissionInstall = (
  call: { data: Hex; target: Address; value: bigint },
  chainId: number
): SliceCheckoutPermissionInstall | null => {
  if (call.value !== 0n) return null
  try {
    const decoded = decodeFunctionData({
      abi: kernelAccountAbi,
      data: call.data
    })
    if (decoded.functionName !== "installModule") return null
    const [packages] = decoded.args
    if (typeof packages === "bigint") return null
    if (packages.length !== 3) return null
    const [callPolicy, timestamp, signer] = packages
    const deployment = resolveSliceWalletDeployment({ chainId })
    if (
      !callPolicy ||
      !timestamp ||
      !signer ||
      !isAddressEqual(
        callPolicy.module,
        sliceWalletKernelAddresses.callPolicyV005
      ) ||
      !isAddressEqual(
        timestamp.module,
        sliceWalletKernelAddresses.timestampPolicy
      ) ||
      !isAddressEqual(
        signer.module,
        deployment.manifest.contracts.weightedP256Signer.address
      )
    )
      return null
    const [validAfter, validUntil] = decodeAbiParameters(
      [{ type: "uint48" }, { type: "uint48" }],
      slice(timestamp.moduleData, 32)
    )
    const [x, y, coSignerAddress] = decodeAbiParameters(
      [{ type: "uint256" }, { type: "uint256" }, { type: "address" }],
      slice(signer.moduleData, 32)
    )
    const publicKey = concat([
      "0x04",
      toHex(x, { size: 32 }),
      toHex(y, { size: 32 })
    ])
    const signerId = getSliceWalletP256SignerId(publicKey)
    const policy = createSliceCheckoutPolicyDescriptor({
      account: call.target,
      chainId,
      expiresAt: validUntil,
      startsAt: validAfter
    })
    const permissionId = getWalletPermissionId(policy, signerId)
    const session: SliceWalletFrameSession = {
      account: call.target,
      chainId,
      checkout: { allowanceUsdMicros: "1", coSignerAddress },
      expiresAt: validUntil,
      grantKind: "checkout",
      permissionId,
      policy,
      publicKey,
      signerId
    }
    const timestampSize = size(timestamp.moduleData)
    if (timestampSize !== 96 && timestampSize !== 128) return null
    const limitsHash =
      timestampSize === 128 ? slice(timestamp.moduleData, 96) : undefined
    const expected = encodeSliceWalletCheckoutPermissionInstallCall(session)
    const expectedDecoded = decodeFunctionData({
      abi: kernelAccountAbi,
      data: expected.data
    })
    if (expectedDecoded.functionName !== "installModule") return null
    const expectedBase = expectedDecoded.args[0]
    if (typeof expectedBase === "bigint") return null
    const expectedPackages = expectedBase.map((item, index) =>
      index === 1 && limitsHash !== undefined
        ? { ...item, moduleData: concat([item.moduleData, limitsHash]) }
        : item
    )
    if (
      encodeKernelInstallPackagesCall(expectedPackages).toLowerCase() !==
      call.data.toLowerCase()
    )
      return null
    return {
      coSignerAddress,
      ...(limitsHash === undefined ? {} : { limitsHash }),
      permissionId,
      policy,
      publicKey,
      signerId
    }
  } catch {
    return null
  }
}
