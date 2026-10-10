import { describe, expect, test } from "bun:test"
import { type Address, encodeFunctionData, type Hex, numberToHex } from "viem"
import { entryPoint09Abi, entryPoint09Address } from "viem/account-abstraction"
import { encodeKernelCalls } from "../kernel/execution"
import { sliceKernelTimelockPolicyAddress } from "../protocol/execution/utils/sliceKernelAddresses"
import { kernelTimelockPolicyCancelAbi } from "../protocol/execution/utils/slicePaymasterAbis"
import { isAcceptedSliceRotationUserOperation } from "../protocol/execution/utils/sliceUserOperationPolicy"
import {
  getKernelPermissionNonceKey,
  getKernelReplayableRootNonceKey
} from "../protocol/kernel"
import {
  buildSliceWalletRotationNonceBurnCall,
  encodeSliceWalletChangeCallData
} from "./operation"

const sender = "0x7100000000000000000000000000000000000001" as Address
const permissionId = "0xabcdef01" as Hex
const recoveryKey = getKernelPermissionNonceKey({
  permissionId,
  replayable: true
})
const rootKey = getKernelReplayableRootNonceKey()

const burn = (
  key: bigint,
  to: Address = entryPoint09Address
): { data: Hex; to: Address; value: bigint } => ({
  data: encodeFunctionData({
    abi: entryPoint09Abi,
    args: [key],
    functionName: "incrementNonce"
  }),
  to,
  value: 0n
})
const cancel = {
  data: encodeFunctionData({
    abi: kernelTimelockPolicyCancelAbi,
    args: [`0x${"ab".repeat(32)}`, sender, "0x", 1n],
    functionName: "cancelProposal"
  }),
  to: sliceKernelTimelockPolicyAddress,
  value: 0n
}
type Call = { data: Hex; to: Address; value: bigint }

/** A root change of `calls`, with its record unless told otherwise. */
const accepts = (calls: readonly Call[], { record = true } = {}) =>
  isAcceptedSliceRotationUserOperation({
    chainId: 8453,
    userOperation: {
      callData: record
        ? encodeSliceWalletChangeCallData({ calls, nonce: rootKey << 64n })
        : encodeKernelCalls(calls),
      nonce: numberToHex(rootKey << 64n),
      sender
    }
  })

describe("burning a recovery key's next sequence", () => {
  test("the builder burns the permission's replayable key at the EntryPoint", () => {
    expect(
      buildSliceWalletRotationNonceBurnCall({
        kind: "permission",
        permissionId
      })
    ).toMatchObject(burn(recoveryKey) as never)
  })

  test("is admitted for a permission rotation key, at the EntryPoint only", () => {
    expect(accepts([cancel, burn(recoveryKey)])).toBe(true)
    expect(accepts([burn(recoveryKey)])).toBe(true)
    // The burn emits nothing: only the change's record names the account.
    expect(accepts([cancel, burn(recoveryKey)], { record: false })).toBe(false)
    expect(accepts([burn(recoveryKey)], { record: false })).toBe(false)
    // Not the root's key, a chain-bound key or a non-canonical one.
    expect(accepts([burn(rootKey)])).toBe(false)
    expect(accepts([burn(getKernelPermissionNonceKey({ permissionId }))])).toBe(
      false
    )
    expect(accepts([burn(recoveryKey | 1n)])).toBe(false)
    // Only at the EntryPoint, and without value.
    expect(accepts([burn(recoveryKey, sender)])).toBe(false)
    expect(accepts([{ ...burn(recoveryKey), value: 1n }])).toBe(false)
  })
})
