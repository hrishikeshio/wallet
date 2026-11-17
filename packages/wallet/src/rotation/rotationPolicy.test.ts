import { describe, expect, test } from "bun:test"
import {
  type Address,
  encodeAbiParameters,
  encodeFunctionData,
  type Hex,
  numberToHex
} from "viem"
import { encodeKernelCalls } from "../kernel/execution"
import {
  buildSliceWalletAccountTargetMarkerCalls,
  getSliceWalletAccountTargetKey,
  sliceWalletAccountTargetVersionKey
} from "../protocol/accountTargetMarkers"
import { sliceWalletKernelAddresses } from "../protocol/constants"
import {
  encodeSliceWalletDeviceApprovalBurnCall,
  getSliceWalletDeviceInstallNonceKey
} from "../protocol/devicePermission"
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
import {
  kernelValidationManagementAbi,
  kernelValidatorLifecycleAbi
} from "../protocol/kernel/abi"
import {
  createRecoveryPermission,
  createSliceWalletRecoveryKeyGuardians
} from "../protocol/recovery"
import type { SliceKernelPermissionData } from "../protocol/types/kernel"
import { encodeSliceWalletRootInstallData } from "../protocol/weightedRoot"
import {
  buildRecoveryProposalCall,
  getSliceWalletRecoveryNonceKey
} from "../recovery"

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
    {
      address: sliceWalletKernelAddresses.devicePolicy,
      data: "0x",
      kind: "device"
    }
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
      kind: "rate-limit"
    }
  ],
  signer: {
    ...device.signer,
    address: sliceWalletKernelAddresses.cosignedCheckoutSigner
  }
}

const rootRotation = [
  {
    data: encodeFunctionData({
      abi: kernelValidatorLifecycleAbi,
      args: ["0x"],
      functionName: "onUninstall"
    }),
    to: sliceWalletKernelAddresses.weightedValidator,
    value: 0n
  },
  {
    data: encodeFunctionData({
      abi: kernelValidatorLifecycleAbi,
      // The new main passkey alone, under its salt: the only install data
      // the rule takes.
      args: [
        encodeSliceWalletRootInstallData({
          publicKey: `0x04${"22".repeat(64)}`,
          salt: `0x${"5a".repeat(32)}`
        })
      ],
      functionName: "onInstall"
    }),
    to: sliceWalletKernelAddresses.weightedValidator,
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
/** A recovery request's proposal: sequence 0 of a key of its own. */
const recoveryRequest =
  getSliceWalletRecoveryNonceKey({
    permissionId: recovery.id,
    requestKey: 0x51c3n
  }) << 64n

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

/** Whether the rotation admission takes an operation of exactly `calls`. */
const accepts = (
  calls: readonly Call[],
  nonce = replayableRoot,
  extra?: Record<string, Hex>
) =>
  isAcceptedSliceRotationUserOperation({
    chainId,
    userOperation: operation(calls, nonce, extra)
  })

const propose = ({
  callData = encodeKernelCalls(rootRotation),
  nonce = recoveryRequest + 1n,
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
  test("accepts root rotation, recovery and device changes, and cancellation", () => {
    expect(accepts(rootRotation)).toBe(true)
    // A root install that isn't one passkey alone under a salt is refused.
    const [uninstall] = rootRotation
    if (uninstall === undefined) throw new Error("Expected the uninstall.")
    for (const data of [
      `0x${"11".repeat(96)}`,
      encodeAbiParameters(
        [{ type: "address[]" }, { type: "uint24[]" }, { type: "uint24" }],
        [[`0x${"33".repeat(20)}`], [1], 1]
      )
    ] as const)
      expect(
        accepts([
          uninstall,
          {
            data: encodeFunctionData({
              abi: kernelValidatorLifecycleAbi,
              args: [data],
              functionName: "onInstall"
            }),
            to: sliceWalletKernelAddresses.weightedValidator,
            value: 0n
          }
        ])
      ).toBe(false)
    expect(accepts([install(recovery)])).toBe(true)
    expect(
      accepts([
        install(recovery),
        ...encodeKernelPermissionUninstallCalls(sender, device)
      ])
    ).toBe(true)
    expect(accepts([install(device)])).toBe(true)
    expect(accepts([cancel])).toBe(true)
    // A device passkey's own changes, on its permission's key.
    expect(accepts(rootRotation, replayableDevice)).toBe(true)
    expect(
      accepts(
        [
          ...rootRotation,
          ...encodeKernelPermissionUninstallCalls(sender, device)
        ],
        replayableDevice
      )
    ).toBe(true)
    expect(
      accepts(
        encodeKernelPermissionUninstallCalls(sender, device),
        replayableDevice
      )
    ).toBe(true)
    expect(accepts([cancel], replayableDevice)).toBe(true)
  })

  test("accepts a change that carries the account target's markers and ends a device's approval", () => {
    const targetHash = `0x${"7e".repeat(32)}` as const
    const markers = buildSliceWalletAccountTargetMarkerCalls({
      account: sender,
      targetHash,
      version: 3
    })
    const burn = encodeSliceWalletDeviceApprovalBurnCall({
      account: sender,
      permissionId: device.id
    })
    const change = [
      ...encodeKernelPermissionUninstallCalls(sender, device),
      burn,
      ...markers
    ]
    for (const nonce of [replayableRoot, replayableDevice])
      expect(accepts(change, nonce)).toBe(true)
    expect(accepts([...markers])).toBe(true)
    expect(accepts([burn])).toBe(true)

    const setNonce = (key: bigint, sequence: bigint, to = sender) => ({
      data: encodeFunctionData({
        abi: kernelValidationManagementAbi,
        args: [key, sequence],
        functionName: "setNonce"
      }),
      to,
      value: 0n
    })
    const targetKey = getSliceWalletAccountTargetKey(targetHash)
    const approvalKey = getSliceWalletDeviceInstallNonceKey({
      permissionId: device.id
    })
    expect(accepts([setNonce(sliceWalletAccountTargetVersionKey, 900n)])).toBe(
      true
    )
    for (const refused of [
      // Key 0, where app grants are approved, stays chain-bound.
      setNonce(0n, 1n),
      // Each key at a sequence it has no use for.
      setNonce(sliceWalletAccountTargetVersionKey, 0n),
      setNonce(targetKey, 2n),
      setNonce(approvalKey, 2n),
      setNonce(approvalKey, 0n),
      // Any other key.
      setNonce(1n, 1n),
      setNonce(sliceWalletAccountTargetVersionKey | 1n, 1n),
      setNonce(approvalKey | (1n << 32n), 1n),
      setNonce(4n << 184n, 1n),
      // Another account's key, or with value.
      setNonce(targetKey, 1n, sliceWalletKernelAddresses.timelockPolicy),
      { ...setNonce(targetKey, 1n), value: 1n }
    ]) {
      expect(accepts([refused])).toBe(false)
      expect(accepts([...change, refused])).toBe(false)
    }
  })

  test("a recovery's execution is the root's rotation alone, at sequence 1 of its request's key", () => {
    expect(accepts(rootRotation, recoveryRequest + 1n)).toBe(true)
    // Nothing but the rotation runs on a request's key, and only there:
    // sequence 0 is its proposal's, and a request has no later one.
    expect(accepts(rootRotation, recoveryRequest)).toBe(false)
    expect(accepts(rootRotation, recoveryRequest + 2n)).toBe(false)
    expect(accepts([...rootRotation, cancel], recoveryRequest + 1n)).toBe(false)
    expect(accepts([install(device)], recoveryRequest + 1n)).toBe(false)
    expect(accepts([cancel], recoveryRequest + 1n)).toBe(false)
    expect(
      accepts(
        [{ ...(rootRotation[0] as Call), value: 1n }],
        recoveryRequest + 1n
      )
    ).toBe(false)
    // A permission's nonce key 0 is where its own account changes run. RPC
    // admission cannot tell a recovery's permission id from a device's
    // there; the installed recovery ScopedCallPolicy refuses what isn't a
    // rotation.
    expect(accepts(rootRotation, replayableDevice)).toBe(true)
    expect(accepts([...rootRotation, cancel], replayableRecovery)).toBe(true)
    expect(accepts([install(device)], replayableRecovery)).toBe(true)
  })

  test("refuses anything an app is granted, or any other call", () => {
    expect(accepts([install(session)])).toBe(false)
    expect(accepts(encodeKernelPermissionUninstallCalls(sender, session))).toBe(
      false
    )
    expect(
      accepts([
        {
          data: "0x",
          to: "0x9999999999999999999999999999999999999999",
          value: 1n
        }
      ])
    ).toBe(false)
    // A recovery whose call policy allows more than rotation.
    expect(
      accepts([
        install({
          ...recovery,
          policies: [
            { ...recovery.policies[0], data: "0x1234" } as never,
            recovery.policies[1] as never
          ]
        })
      ])
    ).toBe(false)
  })

  test("refuses a chain-bound or non-canonical key, a deployment or a paymaster", () => {
    expect(accepts(rootRotation, 0n)).toBe(false)
    expect(
      accepts(
        rootRotation,
        getKernelPermissionNonceKey({
          enable: true,
          permissionId: recovery.id,
          replayable: true
        }) << 64n
      )
    ).toBe(false)
    expect(
      accepts(rootRotation, replayableRoot, {
        factory: sliceWalletKernelAddresses.factory,
        factoryData: "0x1234"
      })
    ).toBe(false)
    expect(
      accepts(rootRotation, replayableRoot, {
        paymaster: "0x2222222222222222222222222222222222222222"
      })
    ).toBe(false)
    expect(
      accepts(rootRotation, recoveryRequest + 1n, {
        paymaster: "0x2222222222222222222222222222222222222222"
      })
    ).toBe(false)
    // A request's key in another form: bytes Kernel ignores after the
    // permission id, or enable mode.
    expect(accepts(rootRotation, (recoveryRequest + 1n) | (1n << 100n))).toBe(
      false
    )
    expect(
      accepts(
        rootRotation,
        (getKernelPermissionNonceKey({
          customKey: 0x51c3n,
          enable: true,
          permissionId: recovery.id,
          replayable: true
        }) <<
          64n) |
          1n
      )
    ).toBe(false)
  })

  test("accepts a recovery request's proposal of the root's rotation: sequence 0 of its key, for sequence 1", () => {
    expect(accepts([propose()], recoveryRequest)).toBe(true)
  })

  test("refuses any other proposal", () => {
    // Not the operation's own permission, or not its next nonce.
    expect(
      accepts([propose({ permissionId: "0x0a0b0c0d" })], recoveryRequest)
    ).toBe(false)
    expect(
      accepts([propose({ nonce: recoveryRequest + 2n })], recoveryRequest)
    ).toBe(false)
    expect(accepts([propose()], replayableRoot)).toBe(false)
    // Not on the permission's change key (nonce key 0), as recovery ran
    // before each request had a key of its own.
    expect(
      accepts([propose({ nonce: replayableRecovery + 1n })], replayableRecovery)
    ).toBe(false)
    // Never past the start of its key: a request's proposal is its first
    // operation, and another request takes another key.
    expect(
      accepts([propose({ nonce: recoveryRequest + 2n })], recoveryRequest + 1n)
    ).toBe(false)
    // Proposing anything but the root's rotation.
    expect(
      accepts(
        [propose({ callData: encodeKernelCalls([install(device)]) })],
        recoveryRequest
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
        recoveryRequest
      )
    ).toBe(false)
    // A proposal is its operation's one call, with no value.
    expect(accepts([propose(), cancel], recoveryRequest)).toBe(false)
    expect(accepts([{ ...propose(), value: 1n }], recoveryRequest)).toBe(false)
    expect(
      accepts([propose()], recoveryRequest, {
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
    expect(cancellation(recoveryRequest)).toBe(false)
    // Replayable, it goes through the rotation admission.
    expect(accepts([cancel])).toBe(true)
    expect(
      accepts([cancel], replayableRoot, {
        paymaster: "0x2222222222222222222222222222222222222222"
      })
    ).toBe(false)
  })
})
