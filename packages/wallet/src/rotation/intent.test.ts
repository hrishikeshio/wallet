import { describe, expect, it } from "bun:test"
import { encodeFunctionData, type Hex, pad } from "viem"
import { encodeKernelCalls } from "../kernel/execution"
import { encodeSliceWalletWebAuthnSignerData } from "../permissionSigners"
import { sliceWalletKernelAddresses } from "../protocol/constants"
import {
  encodeKernelInstallPackagesCall,
  getKernelPermissionInstalls,
  kernelWebAuthnValidatorLifecycleAbi
} from "../protocol/kernel"
import { buildRecoveryRequestBurnCalls } from "../recovery"
import { getSliceWalletAccountChangeIntent } from "./intent"
import { getSliceWalletRotationOperation } from "./operation"
import {
  account,
  device,
  first,
  signChange
} from "./test/accountChangeFixtures"

const phone = device(0x55)
const permission = {
  id: phone.permissionId,
  policies: [
    {
      address: sliceWalletKernelAddresses.sudoPolicy,
      data: "0x" as const,
      kind: "sudo" as const
    }
  ],
  signer: {
    address: sliceWalletKernelAddresses.webAuthnSigner,
    data: encodeSliceWalletWebAuthnSignerData(phone.credential)
  }
}
const packages = getKernelPermissionInstalls(permission)
const install = {
  data: encodeKernelInstallPackagesCall(packages),
  to: account,
  value: 0n
}
const cleanup = {
  data: encodeFunctionData({
    abi: kernelWebAuthnValidatorLifecycleAbi,
    args: [pad(phone.permissionId, { dir: "right", size: 32 })],
    functionName: "onUninstall"
  }),
  to: sliceWalletKernelAddresses.webAuthnSigner,
  value: 0n
}
const intent = async (calls: Parameters<typeof signChange>[0]["calls"]) => {
  const entry = await signChange({ calls, sequence: 0n, signer: first })
  const userOperation = getSliceWalletRotationOperation({
    chainId: 8453,
    entry
  })
  if (userOperation === null) throw new Error("missing operation")
  return getSliceWalletAccountChangeIntent({
    account,
    chainId: 8453,
    userOperation
  })
}

describe("signed reinstall intentions", () => {
  it("omits only canonical leading detached cleanup", async () => {
    expect(await intent([cleanup, install])).toBe(await intent([install]))
    expect(await intent([install])).toBe(encodeKernelCalls([install]))
    expect(await intent([cleanup])).toBeNull()
    expect(await intent([install, cleanup])).toBeNull()
    expect(
      await intent([{ ...cleanup, data: `${cleanup.data}00` }, install])
    ).toBeNull()
    expect(await intent([{ ...cleanup, value: 1n }, install])).toBeNull()
  })

  it("preserves different permission data and every additional account effect", async () => {
    expect(await intent([cleanup, install])).not.toBe(
      await intent(device(0x56).install)
    )
    const burn = buildRecoveryRequestBurnCalls({
      permissionId: phone.permissionId,
      requestKey: 0x51c3n
    })
    expect(await intent([cleanup, install, ...burn])).not.toBe(
      await intent([install])
    )
    expect(await intent([cleanup, install, ...burn])).toBe(
      await intent([install, ...burn])
    )
  })

  it("does not normalize mismatched package IDs or padded policy internal data", async () => {
    for (const mutate of [
      (index: number) =>
        index === 0 ? { internalData: "0xdeadbeef" as Hex } : {},
      (index: number) =>
        index === 0
          ? {
              internalData: pad(phone.permissionId, { dir: "right", size: 32 })
            }
          : {},
      (index: number) =>
        index === 1 ? { internalData: "0xdeadbeefe9ae5c53" as Hex } : {},
      (index: number) =>
        index === 0
          ? {
              moduleData:
                `0xdeadbeef${packages[0]?.moduleData.slice(10)}` as Hex
            }
          : {}
    ]) {
      const changed = {
        ...install,
        data: encodeKernelInstallPackagesCall(
          packages.map((entry, index) => ({ ...entry, ...mutate(index) }))
        )
      }
      const withCleanup = await intent([cleanup, changed])
      expect(withCleanup).not.toBe(await intent([changed]))
      if (withCleanup !== null)
        expect(withCleanup).toBe(encodeKernelCalls([cleanup, changed]))
    }
  })
})
