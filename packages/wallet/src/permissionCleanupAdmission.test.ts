import { describe, expect, test } from "bun:test"
import { encodeFunctionData, type Hex, numberToHex, pad } from "viem"
import { encodeKernelCalls } from "./kernel/execution"
import { sliceWalletKernelAddresses } from "./protocol/constants"
import {
  classifySliceSmartAccountCall,
  classifySliceSmartAccountCallsBatch
} from "./protocol/execution/utils/sliceCallPolicy"
import { isAcceptedSliceRotationUserOperation } from "./protocol/execution/utils/sliceUserOperationPolicy"
import {
  encodeKernelInstallPackagesCall,
  getKernelPermissionInstalls,
  getKernelReplayableRootNonceKey,
  kernelWebAuthnValidatorLifecycleAbi
} from "./protocol/kernel"
import { createRecoveryPermission } from "./protocol/recovery"
import type { SliceSmartAccountCall } from "./protocol/types/commerce"

const sender = "0x1111111111111111111111111111111111111111" as const
const permission = createRecoveryPermission({
  chainId: 8453,
  recoveryGuardians: {
    guardians: [
      { address: "0x2222222222222222222222222222222222222222", weight: 1 }
    ],
    threshold: 1
  }
})
const cleanup = (
  data: Hex = pad(permission.id, { dir: "right", size: 32 })
): SliceSmartAccountCall => ({
  data: encodeFunctionData({
    abi: kernelWebAuthnValidatorLifecycleAbi,
    args: [data],
    functionName: "onUninstall"
  }),
  target: sliceWalletKernelAddresses.weightedEcdsaSigner,
  value: 0n
})
const install: SliceSmartAccountCall = {
  data: encodeKernelInstallPackagesCall(
    getKernelPermissionInstalls(permission)
  ),
  target: sender,
  value: 0n
}
const accepts = (calls: readonly SliceSmartAccountCall[]) =>
  isAcceptedSliceRotationUserOperation({
    chainId: 8453,
    userOperation: {
      callData: encodeKernelCalls(
        calls.map(({ target, data, value }) => ({ to: target, data, value }))
      ),
      nonce: numberToHex(getKernelReplayableRootNonceKey() << 64n),
      sender
    }
  })

describe("detached cleanup admission", () => {
  test("admits exact pinned-module cleanup only before the matching reinstall", () => {
    expect(accepts([cleanup(), install])).toBe(true)
    expect(accepts([cleanup()])).toBe(false)
    expect(accepts([install, cleanup()])).toBe(false)
    expect(
      accepts([cleanup(pad("0xdeadbeef", { dir: "right", size: 32 })), install])
    ).toBe(false)
    const batch = classifySliceSmartAccountCallsBatch([cleanup(), install], {
      allowAccountAdministration: true,
      chainId: 8453,
      sender
    })
    expect(batch).toMatchObject({
      status: "classified",
      includesAccountAdministration: true,
      unknownTargets: []
    })
  })

  test("rejects extra authority, unpadded ids and noncanonical callback calldata", () => {
    expect(accepts([{ ...cleanup(), value: 1n }, install])).toBe(false)
    expect(
      accepts([
        { ...cleanup(), target: sliceWalletKernelAddresses.callPolicy },
        install
      ])
    ).toBe(false)
    expect(accepts([cleanup(permission.id), install])).toBe(false)
    expect(
      accepts([cleanup(`${permission.id}${"00".repeat(27)}01`), install])
    ).toBe(false)
    const extra = { ...cleanup(), data: `${cleanup().data}00` as Hex }
    expect(accepts([extra, install])).toBe(false)
    expect(
      accepts([
        {
          ...cleanup(),
          data: encodeFunctionData({
            abi: kernelWebAuthnValidatorLifecycleAbi,
            args: [pad(permission.id, { dir: "right", size: 32 })],
            functionName: "onInstall"
          })
        },
        install
      ])
    ).toBe(false)
  })

  test("ordinary grants cannot use the cleanup administration path", () => {
    expect(
      classifySliceSmartAccountCall(cleanup(), {
        allowAccountAdministration: false,
        chainId: 8453,
        followingCalls: [install],
        sender
      })
    ).not.toBe("account")
  })
})
