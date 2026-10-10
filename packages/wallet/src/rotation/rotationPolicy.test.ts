import { describe, expect, test } from "bun:test"
import { type Address, encodeFunctionData, type Hex, numberToHex } from "viem"
import { encodeKernelCalls } from "../kernel/execution"
import { sliceWalletKernelAddresses } from "../protocol/constants"
import { sliceKernelTimelockPolicyAddress } from "../protocol/execution/utils/sliceKernelAddresses"
import { kernelTimelockPolicyCancelAbi } from "../protocol/execution/utils/slicePaymasterAbis"
import {
  isAcceptedSliceRecoveryCancellationUserOperation,
  isAcceptedSliceRotationUserOperation,
  isKernelReplayableNonce,
  isKernelReplayablePermissionValidationNonce,
  isKernelReplayableRootValidationNonce,
  isKernelRootValidationNonce
} from "../protocol/execution/utils/sliceUserOperationPolicy"
import {
  encodeKernelInstallPackagesCall,
  encodeKernelPermissionUninstallCalls,
  getKernelPermissionInstalls,
  getKernelPermissionNonceKey,
  getKernelReplayableRootNonceKey,
  getKernelRootNonceKey
} from "../protocol/kernel"
import { kernelWebAuthnValidatorLifecycleAbi } from "../protocol/kernel/abi"
import {
  createRecoveryPermission,
  createSliceWalletRecoveryKeyGuardians
} from "../protocol/recovery"
import type { SliceKernelPermissionData } from "../protocol/types/kernel"
import { buildRecoveryProposalCall } from "../recovery"
import { encodeSliceWalletChangeCallData } from "./operation"

const sender = "0x7100000000000000000000000000000000000001" as Address
const chainId = 8453
const recovery = createRecoveryPermission({
  chainId,
  recoveryGuardians: createSliceWalletRecoveryKeyGuardians(
    "0x5555555555555555555555555555555555555555"
  )
})
const device: SliceKernelPermissionData = {
  id: "0x0a0b0c0d",
  policies: [
    { address: sliceWalletKernelAddresses.sudoPolicy, data: "0x", kind: "sudo" }
  ],
  signer: {
    address: sliceWalletKernelAddresses.webAuthnSigner,
    data: "0x1234"
  }
}
/** An app's session key: never a replayable change. */
const session: SliceKernelPermissionData = {
  ...device,
  id: "0x01020304",
  policies: [
    {
      address: sliceWalletKernelAddresses.rateLimitPolicy,
      data: "0x",
      kind: "sudo"
    }
  ],
  signer: {
    ...device.signer,
    address: sliceWalletKernelAddresses.weightedP256Signer
  }
}

const rootRotation = [
  {
    data: encodeFunctionData({
      abi: kernelWebAuthnValidatorLifecycleAbi,
      args: ["0x"],
      functionName: "onUninstall"
    }),
    to: sliceWalletKernelAddresses.webAuthnRootValidator,
    value: 0n
  },
  {
    data: encodeFunctionData({
      abi: kernelWebAuthnValidatorLifecycleAbi,
      args: [`0x${"11".repeat(96)}`],
      functionName: "onInstall"
    }),
    to: sliceWalletKernelAddresses.webAuthnRootValidator,
    value: 0n
  }
]
const install = (permission: SliceKernelPermissionData) => ({
  data: encodeKernelInstallPackagesCall(
    getKernelPermissionInstalls(permission)
  ),
  to: sender,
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

const rootKey = getKernelReplayableRootNonceKey()
const replayableRoot = rootKey << 64n
const replayableRecovery =
  getKernelPermissionNonceKey({
    permissionId: recovery.id,
    replayable: true
  }) << 64n
const replayableDevice =
  getKernelPermissionNonceKey({ permissionId: device.id, replayable: true }) <<
  64n

type Call = { data: Hex; to: Address; value: bigint }

const operation = (
  calls: readonly Call[],
  nonce: bigint,
  extra: Record<string, Hex> = {}
) => ({
  callData: encodeKernelCalls(calls),
  nonce: numberToHex(nonce),
  sender,
  ...extra
})

/** An operation of exactly `calls`: a recovery's, or a change with no record. */
const accepts = (
  calls: readonly Call[],
  nonce = replayableRoot,
  extra?: Record<string, Hex>
) =>
  isAcceptedSliceRotationUserOperation({
    chainId,
    userOperation: operation(calls, nonce, extra)
  })

/** A change as the root or a device signs it: `calls`, then its record. */
const acceptsChange = (
  calls: readonly Call[],
  nonce = replayableRoot,
  extra: Record<string, Hex> = {}
) =>
  isAcceptedSliceRotationUserOperation({
    chainId,
    userOperation: {
      callData: encodeSliceWalletChangeCallData({ calls, nonce }),
      nonce: numberToHex(nonce),
      sender,
      ...extra
    }
  })

const propose = ({
  callData = encodeKernelCalls(rootRotation),
  nonce = replayableRecovery + 1n,
  permissionId = recovery.id
}: {
  callData?: Hex
  nonce?: bigint
  permissionId?: Hex
} = {}) => buildRecoveryProposalCall({ callData, nonce, permissionId })

describe("replayable rotation nonces", () => {
  test("only the canonical rotation keys count", () => {
    expect(isKernelReplayableRootValidationNonce(replayableRoot | 5n)).toBe(
      true
    )
    expect(isKernelRootValidationNonce(replayableRoot)).toBe(false)
    expect(isKernelReplayableRootValidationNonce(getKernelRootNonceKey())).toBe(
      false
    )
    // Root ignores the validator bytes: any but the all-zero key is refused.
    expect(isKernelReplayableRootValidationNonce((rootKey | 1n) << 64n)).toBe(
      false
    )
    expect(
      isKernelReplayablePermissionValidationNonce(replayableRecovery)
    ).toBe(true)
    expect(
      isKernelReplayablePermissionValidationNonce(
        getKernelPermissionNonceKey({ permissionId: recovery.id }) << 64n
      )
    ).toBe(false)
    expect(
      isKernelReplayablePermissionValidationNonce(
        getKernelPermissionNonceKey({
          customKey: 1n,
          permissionId: recovery.id,
          replayable: true
        }) << 64n
      )
    ).toBe(false)
    expect(isKernelReplayableNonce(replayableRecovery)).toBe(true)
    expect(isKernelReplayableNonce(0n)).toBe(false)
  })
})

describe("replayable rotation admission", () => {
  test("accepts root rotation, recovery and device changes, and cancellation, each with its record", () => {
    expect(acceptsChange(rootRotation)).toBe(true)
    expect(acceptsChange([install(recovery)])).toBe(true)
    expect(
      acceptsChange([
        install(recovery),
        ...encodeKernelPermissionUninstallCalls(sender, device)
      ])
    ).toBe(true)
    expect(acceptsChange([install(device)])).toBe(true)
    expect(acceptsChange([cancel])).toBe(true)
    // A device passkey's own changes, on its permission's key.
    expect(acceptsChange(rootRotation, replayableDevice)).toBe(true)
    expect(
      acceptsChange(
        [
          ...rootRotation,
          ...encodeKernelPermissionUninstallCalls(sender, device)
        ],
        replayableDevice
      )
    ).toBe(true)
  })

  test("refuses a change without its record, on the root's key or a device's", () => {
    expect(accepts(rootRotation)).toBe(false)
    expect(accepts([install(recovery)])).toBe(false)
    expect(accepts([install(device)])).toBe(false)
    expect(accepts([cancel])).toBe(false)
    expect(
      accepts(
        encodeKernelPermissionUninstallCalls(sender, device),
        replayableDevice
      )
    ).toBe(false)
    expect(accepts([cancel], replayableDevice)).toBe(false)
  })

  test("a recovery's execution is the root's rotation alone, with no record", () => {
    expect(accepts(rootRotation, replayableRecovery)).toBe(true)
    // Nothing tells a recovery's key from a device's: that one shape passes
    // on a device's too. Whatever else a device signs needs its record.
    expect(accepts(rootRotation, replayableDevice)).toBe(true)
    // Nothing else the recovery permission's CallPolicy would refuse anyway.
    expect(accepts([...rootRotation, cancel], replayableRecovery)).toBe(false)
    expect(accepts([install(device)], replayableRecovery)).toBe(false)
    expect(
      accepts([{ ...(rootRotation[0] as Call), value: 1n }], replayableRecovery)
    ).toBe(false)
  })

  test("refuses anything an app is granted, or any other call", () => {
    for (const admit of [accepts, acceptsChange]) {
      expect(admit([install(session)])).toBe(false)
      expect(admit(encodeKernelPermissionUninstallCalls(sender, session))).toBe(
        false
      )
      expect(
        admit([
          {
            data: "0x",
            to: "0x9999999999999999999999999999999999999999",
            value: 1n
          }
        ])
      ).toBe(false)
      // A recovery whose call policy allows more than rotation.
      expect(
        admit([
          install({
            ...recovery,
            policies: [
              { ...recovery.policies[0], data: "0x1234" } as never,
              recovery.policies[1] as never
            ]
          })
        ])
      ).toBe(false)
    }
  })

  test("refuses a chain-bound or non-canonical key, a deployment or a paymaster", () => {
    expect(acceptsChange(rootRotation, 0n)).toBe(false)
    expect(
      acceptsChange(
        rootRotation,
        getKernelPermissionNonceKey({
          enable: true,
          permissionId: recovery.id,
          replayable: true
        }) << 64n
      )
    ).toBe(false)
    expect(
      acceptsChange(rootRotation, replayableRoot, {
        factory: sliceWalletKernelAddresses.factory,
        factoryData: "0x1234"
      })
    ).toBe(false)
    expect(
      acceptsChange(rootRotation, replayableRoot, {
        paymaster: "0x2222222222222222222222222222222222222222"
      })
    ).toBe(false)
    expect(
      accepts(rootRotation, replayableRecovery, {
        paymaster: "0x2222222222222222222222222222222222222222"
      })
    ).toBe(false)
  })

  test("accepts the recovery permission's proposal of the root's rotation at its next nonce", () => {
    expect(accepts([propose()], replayableRecovery)).toBe(true)
  })

  test("refuses any other proposal", () => {
    // Not the operation's own permission, or not its next nonce.
    expect(
      accepts([propose({ permissionId: "0x0a0b0c0d" })], replayableRecovery)
    ).toBe(false)
    expect(
      accepts([propose({ nonce: replayableRecovery + 2n })], replayableRecovery)
    ).toBe(false)
    expect(accepts([propose()], replayableRoot)).toBe(false)
    // Proposing anything but the root's rotation.
    expect(
      accepts(
        [propose({ callData: encodeKernelCalls([install(device)]) })],
        replayableRecovery
      )
    ).toBe(false)
    expect(
      accepts(
        [
          propose({
            callData: encodeKernelCalls([
              {
                data: "0x",
                to: "0x9999999999999999999999999999999999999999",
                value: 1n
              }
            ])
          })
        ],
        replayableRecovery
      )
    ).toBe(false)
    // A proposal is its operation's one call, with no value and no record.
    expect(accepts([propose(), cancel], replayableRecovery)).toBe(false)
    expect(acceptsChange([propose()], replayableRecovery)).toBe(false)
    expect(accepts([{ ...propose(), value: 1n }], replayableRecovery)).toBe(
      false
    )
    expect(
      accepts([propose()], replayableRecovery, {
        paymaster: "0x2222222222222222222222222222222222222222"
      })
    ).toBe(false)
  })

  test("a cancellation signed once for every chain is a change, never sponsored", () => {
    const cancellation = (nonce: bigint) =>
      isAcceptedSliceRecoveryCancellationUserOperation({
        chainId,
        userOperation: operation([cancel], nonce)
      })
    // The cancellation policy admits a chain-bound one alone.
    expect(cancellation(0n)).toBe(true)
    expect(cancellation(replayableRoot)).toBe(false)
    expect(cancellation(replayableRecovery)).toBe(false)
    expect(
      isAcceptedSliceRecoveryCancellationUserOperation({
        chainId,
        userOperation: {
          callData: encodeSliceWalletChangeCallData({
            calls: [cancel],
            nonce: replayableRoot
          }),
          nonce: numberToHex(replayableRoot),
          sender
        }
      })
    ).toBe(false)
    // Replayable, it goes through the rotation admission, with its record.
    expect(acceptsChange([cancel])).toBe(true)
    expect(
      acceptsChange([cancel], replayableRoot, {
        paymaster: "0x2222222222222222222222222222222222222222"
      })
    ).toBe(false)
  })
})
