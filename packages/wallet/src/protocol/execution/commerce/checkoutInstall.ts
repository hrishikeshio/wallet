import {
  type Address,
  concat,
  decodeAbiParameters,
  decodeFunctionData,
  type Hex,
  isAddressEqual,
  size,
  slice,
  toFunctionSelector,
  toHex,
  zeroAddress
} from "viem"
import { sliceWalletKernelAddresses } from "../../constants"
import {
  kernelAccountAbi,
  kernelCallPolicyPermissionsAbiParameter
} from "../../kernel/abi"
import { resolveSliceWalletDeployment } from "../../kernel/deploymentProfiles"
import { encodeKernelInstallPackagesCall } from "../../kernel/permission"
import { getSliceWalletP256SignerId } from "../../p256Server"
import { encodeSliceWalletCheckoutPermissionInstallCall } from "../../permission"
import { getWalletPermissionId } from "../../policy"
import type { SliceCheckoutPermissionInstall } from "../../types/commerce"
import type { SliceWalletFrameSession } from "../../types/frame"
import {
  getSliceCheckoutPolicyDescriptors,
  getSliceCheckoutPolicyTokenAddresses
} from "./policies"

const installModuleSelectors = new Set(
  kernelAccountAbi.flatMap((item) =>
    item.type === "function" && item.name === "installModule"
      ? [toFunctionSelector(item)]
      : []
  )
)

/**
 * Recognizes only a canonical checkout install, approving any token or a
 * listed few; arbitrary account administration stays outside checkout.
 */
export const getSliceCheckoutPermissionInstall = (
  call: { data: Hex; target: Address; value: bigint },
  chainId: number
): SliceCheckoutPermissionInstall | null => {
  // Every spend-intent parse runs this on the last call; most are payments, so skip decoding them.
  if (
    call.value !== 0n ||
    !installModuleSelectors.has(call.data.slice(0, 10).toLowerCase() as Hex)
  )
    return null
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
        sliceWalletKernelAddresses.scopedCallPolicy
      ) ||
      !isAddressEqual(
        timestamp.module,
        sliceWalletKernelAddresses.timestampPolicy
      ) ||
      !isAddressEqual(
        signer.module,
        deployment.manifest.contracts.cosignedSessionSigner.address
      )
    )
      return null
    // The install must commit to the account's terms (timestamp data plus
    // the 32-byte `hashSliceWalletCheckoutTerms`).
    if (size(timestamp.moduleData) !== 128) return null
    const [validAfter, validUntil] = decodeAbiParameters(
      [{ type: "uint48" }, { type: "uint48" }],
      slice(timestamp.moduleData, 32)
    )
    const [x, y, coSignerAddress] = decodeAbiParameters(
      [{ type: "uint256" }, { type: "uint256" }, { type: "address" }],
      slice(signer.moduleData, 32)
    )
    if (isAddressEqual(coSignerAddress, zeroAddress)) return null
    const publicKey = concat([
      "0x04",
      toHex(x, { size: 32 }),
      toHex(y, { size: 32 })
    ])
    const signerId = getSliceWalletP256SignerId(publicKey)
    // The token list, if any, is read from the call policy; the exact
    // calldata comparison below then binds every other rule.
    const [permissions] = decodeAbiParameters(
      [kernelCallPolicyPermissionsAbiParameter],
      slice(callPolicy.moduleData, 32)
    )
    const tokenAddresses = getSliceCheckoutPolicyTokenAddresses({
      calls: permissions.map((permission) => ({
        parameterRules: [],
        selector: permission.selector,
        target: permission.target,
        valueLimit: permission.valueLimit
      })),
      chainId
    })
    const termsHash = slice(timestamp.moduleData, 96)
    // A key made before zero approvals is installed again by a payment that
    // replaces the one installing it: its install is as canonical.
    for (const policy of getSliceCheckoutPolicyDescriptors({
      account: call.target,
      chainId,
      expiresAt: validUntil,
      startsAt: validAfter,
      ...(tokenAddresses === undefined ? {} : { tokenAddresses })
    })) {
      const permissionId = getWalletPermissionId(policy, signerId)
      const session: SliceWalletFrameSession = {
        account: call.target,
        chainId,
        checkout: { allowanceUsdMicros: "1" },
        coSignerAddress,
        expiresAt: validUntil,
        grantKind: "checkout",
        permissionId,
        policy,
        publicKey,
        signerId
      }
      const expected = encodeSliceWalletCheckoutPermissionInstallCall(session)
      const expectedDecoded = decodeFunctionData({
        abi: kernelAccountAbi,
        data: expected.data
      })
      if (expectedDecoded.functionName !== "installModule") return null
      const expectedBase = expectedDecoded.args[0]
      if (typeof expectedBase === "bigint") return null
      const expectedPackages = expectedBase.map((item, index) =>
        index === 1
          ? { ...item, moduleData: concat([item.moduleData, termsHash]) }
          : item
      )
      if (
        encodeKernelInstallPackagesCall(expectedPackages).toLowerCase() ===
        call.data.toLowerCase()
      )
        return {
          coSignerAddress,
          termsHash,
          permissionId,
          policy,
          publicKey,
          signerId,
          ...(tokenAddresses === undefined ? {} : { tokenAddresses })
        }
    }
    return null
  } catch {
    return null
  }
}
