import { describe, expect, test } from "bun:test"
import { type Address, encodeFunctionData, type Hex, numberToHex } from "viem"
import { entryPoint09Abi, entryPoint09Address } from "viem/account-abstraction"
import { sliceKernelTimelockPolicyAddress } from "../protocol/execution/utils/sliceKernelAddresses"
import { kernelTimelockPolicyCancelAbi } from "../protocol/execution/utils/slicePaymasterAbis"
import { isAcceptedSliceRotationUserOperation } from "../protocol/execution/utils/sliceUserOperationPolicy"
import {
  getKernelPermissionNonceKey,
  getKernelReplayableRootNonceKey
} from "../protocol/kernel"
import {
  buildRecoveryRequestBurnCalls,
  getSliceWalletRecoveryNonceKey
} from "../recovery"
import { encodeSliceWalletChangeCallData } from "./operation"

const sender = "0x7100000000000000000000000000000000000001" as Address
const permissionId = "0xabcdef01" as Hex
const requestKey = 0x51c3n
/** A recovery request's own key: the only kind a change may burn. */
const recoveryKey = getSliceWalletRecoveryNonceKey({ permissionId, requestKey })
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

/** A root change that contains exactly these atomic calls. */
const accepts = (calls: readonly Call[]) =>
  isAcceptedSliceRotationUserOperation({
    chainId: 8453,
    userOperation: {
      callData: encodeSliceWalletChangeCallData({
        calls,
        nonce: rootKey << 64n
      }),
      nonce: numberToHex(rootKey << 64n),
      sender
    }
  })

describe("burning a recovery request's key", () => {
  test("the builder burns the request's own key twice at the EntryPoint", () => {
    expect(buildRecoveryRequestBurnCalls({ permissionId, requestKey })).toEqual(
      [burn(recoveryKey), burn(recoveryKey)]
    )
  })

  test("is admitted for a request's own key, at the EntryPoint only", () => {
    expect(
      accepts([
        cancel,
        ...buildRecoveryRequestBurnCalls({ permissionId, requestKey })
      ])
    ).toBe(true)
    expect(accepts([burn(recoveryKey)])).toBe(true)
    // Several requests' keys in the one change.
    expect(
      accepts([
        burn(recoveryKey),
        burn(recoveryKey),
        burn(getSliceWalletRecoveryNonceKey({ permissionId, requestKey: 1n })),
        burn(getSliceWalletRecoveryNonceKey({ permissionId, requestKey: 1n }))
      ])
    ).toBe(true)
    // Not the root's key, nor a key an account change runs on (a
    // permission's nonce key 0): a change never burns those.
    expect(accepts([burn(rootKey)])).toBe(false)
    expect(
      accepts([
        burn(getKernelPermissionNonceKey({ permissionId, replayable: true }))
      ])
    ).toBe(false)
    // Not a chain-bound key or a non-canonical one.
    expect(
      accepts([
        burn(
          getKernelPermissionNonceKey({ customKey: requestKey, permissionId })
        )
      ])
    ).toBe(false)
    expect(accepts([burn(recoveryKey | (1n << 16n))])).toBe(false)
    // Only at the EntryPoint, and without value.
    expect(accepts([burn(recoveryKey, sender)])).toBe(false)
    expect(accepts([{ ...burn(recoveryKey), value: 1n }])).toBe(false)
  })
})
