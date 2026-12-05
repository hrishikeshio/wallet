import { describe, expect, test } from "bun:test"
import { timelockPolicyAbi, weightedValidatorAbi } from "@slicekit/abi/wallet"
import {
  type Address,
  encodeAbiParameters,
  encodeFunctionData,
  type Hex,
  numberToHex
} from "viem"
import { entryPoint09Abi, entryPoint09Address } from "viem/account-abstraction"
import { encodeKernelCalls } from "../kernel/execution"
import {
  buildSliceWalletAccountTargetMarkerCalls,
  getSliceWalletAccountTargetKey,
  sliceWalletAccountTargetVersionKey
} from "../protocol/accountTargetMarkers"
import { sliceWalletKernelAddresses } from "../protocol/constants"
import { sliceKernelTimelockPolicyAddress } from "../protocol/execution/utils/sliceKernelAddresses"
import {
  isAcceptedSliceRecoveryCancellationUserOperation,
  isAcceptedSliceRotationUserOperation,
  isKernelReplayableNonce,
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
  createSliceWalletRecoveryGuardians
} from "../protocol/recovery"
import { sliceWalletChainRotationNonceKey } from "../protocol/rotationNonce"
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
  recoveryGuardians: createSliceWalletRecoveryGuardians({
    keys: [
      { address: "0x5555555555555555555555555555555555555555", kind: "wallet" }
    ],
    threshold: 1
  })
})
/** An app's session key: never a replayable change. */
const session: SliceKernelPermissionData = {
  id: "0x01020304",
  policies: [
    {
      address: sliceWalletKernelAddresses.rateLimitPolicy,
      data: "0x",
      kind: "rate-limit"
    }
  ],
  signer: {
    address: sliceWalletKernelAddresses.cosignedSessionSigner,
    data: "0x1234"
  }
}
/** A passkey's owner id, as an owner change names it. */
const owner = "0x2222222222222222222222222222222222222222" as Address
const ownerCall = (data: Hex) => ({
  data,
  to: sliceWalletKernelAddresses.weightedValidator,
  value: 0n
})
const addOwner = (added: Address = owner, weight = 1) =>
  ownerCall(
    encodeFunctionData({
      abi: weightedValidatorAbi,
      args: [added, weight],
      functionName: "addOwner"
    })
  )
const removeOwner = (removed: Address = owner) =>
  ownerCall(
    encodeFunctionData({
      abi: weightedValidatorAbi,
      args: [removed],
      functionName: "removeOwner"
    })
  )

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
      // The recovered owner alone, under its salt: a set of owners at
      // weight 1 and threshold 1 is the only install data the rule takes.
      // An owner's key is its passkey's, then its leanSPHINCS key.
      args: [
        encodeSliceWalletRootInstallData({
          owners: [{ publicKey: `0x04${"22".repeat(96)}` }],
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
    abi: timelockPolicyAbi,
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
    expect(isKernelReplayableNonce(replayableRecovery)).toBe(true)
    expect(isKernelReplayableNonce(0n)).toBe(false)
  })
})

describe("replayable rotation admission", () => {
  test("accepts root rotation, owner changes, recovery changes and cancellation on the root's key", () => {
    expect(accepts(rootRotation)).toBe(true)
    // A root install that isn't an owner set at weight 1 and threshold 1,
    // under a salt, is refused: a set of several is taken.
    const [uninstall] = rootRotation
    if (uninstall === undefined) throw new Error("Expected the uninstall.")
    const onInstall = (data: Hex) => ({
      data: encodeFunctionData({
        abi: kernelValidatorLifecycleAbi,
        args: [data],
        functionName: "onInstall"
      }),
      to: sliceWalletKernelAddresses.weightedValidator,
      value: 0n
    })
    expect(
      accepts([
        uninstall,
        onInstall(
          encodeSliceWalletRootInstallData({
            owners: [
              { publicKey: `0x04${"22".repeat(96)}` },
              { publicKey: `0x04${"33".repeat(96)}` }
            ],
            salt: `0x${"5a".repeat(32)}`
          })
        )
      ])
    ).toBe(true)
    for (const data of [
      `0x${"11".repeat(96)}`,
      encodeAbiParameters(
        [{ type: "address[]" }, { type: "uint24[]" }, { type: "uint24" }],
        [[`0x${"33".repeat(20)}`], [1], 1]
      ),
      // Two owners out of order, or at another weight.
      encodeAbiParameters(
        [
          { type: "address[]" },
          { type: "uint24[]" },
          { type: "uint24" },
          { type: "bytes32" }
        ],
        [
          [`0x${"33".repeat(20)}`, `0x${"22".repeat(20)}`],
          [1, 1],
          1,
          `0x${"5a".repeat(32)}`
        ]
      ),
      encodeAbiParameters(
        [
          { type: "address[]" },
          { type: "uint24[]" },
          { type: "uint24" },
          { type: "bytes32" }
        ],
        [[`0x${"22".repeat(20)}`], [2], 1, `0x${"5a".repeat(32)}`]
      )
    ] as const)
      expect(accepts([uninstall, onInstall(data)])).toBe(false)
    expect(accepts([addOwner()])).toBe(true)
    expect(accepts([removeOwner()])).toBe(true)
    expect(accepts([addOwner(), removeOwner(`0x${"44".repeat(20)}`)])).toBe(
      true
    )
    // An owner at another weight, the account itself or none.
    expect(accepts([addOwner(owner, 2)])).toBe(false)
    expect(accepts([addOwner(sender)])).toBe(false)
    expect(accepts([removeOwner(sender)])).toBe(false)
    expect(
      accepts([addOwner("0x0000000000000000000000000000000000000000")])
    ).toBe(false)
    // Weights and the threshold aren't changed by Slice ID.
    expect(
      accepts([
        ownerCall(
          encodeFunctionData({
            abi: weightedValidatorAbi,
            args: [2],
            functionName: "setThreshold"
          })
        )
      ])
    ).toBe(false)
    expect(
      accepts([
        ownerCall(
          encodeFunctionData({
            abi: weightedValidatorAbi,
            args: [owner, 2],
            functionName: "setWeight"
          })
        )
      ])
    ).toBe(false)
    expect(accepts([{ ...addOwner(), value: 1n }])).toBe(false)
    expect(accepts([install(recovery)])).toBe(true)
    expect(
      accepts(encodeKernelPermissionUninstallCalls(sender, recovery))
    ).toBe(true)
    expect(accepts([cancel])).toBe(true)
    // A permission's nonce key 0 runs no account change.
    expect(accepts([addOwner()], replayableRecovery)).toBe(false)
  })

  test("accepts a copy's moving on of the chain-bound rotation key and the target's markers", () => {
    const targetHash = `0x${"7e".repeat(32)}` as const
    const markers = buildSliceWalletAccountTargetMarkerCalls({
      account: sender,
      targetHash,
      version: 3
    })
    const burn = (key: bigint) => ({
      data: encodeFunctionData({
        abi: entryPoint09Abi,
        args: [key],
        functionName: "incrementNonce"
      }),
      to: entryPoint09Address,
      value: 0n
    })
    const copy = [
      burn(sliceWalletChainRotationNonceKey),
      addOwner(),
      ...markers
    ]
    expect(accepts(copy)).toBe(true)
    expect(accepts([...markers])).toBe(true)
    // Any other key of the root's, the replayable one included, stays.
    expect(accepts([burn(0n), ...markers])).toBe(false)
    expect(accepts([burn(rootKey), ...markers])).toBe(false)
    expect(accepts([burn(sliceWalletChainRotationNonceKey + 1n)])).toBe(false)
    // At EntryPoint alone, with no value, and only its `incrementNonce`.
    const moveOn = burn(sliceWalletChainRotationNonceKey)
    expect(accepts([{ ...moveOn, to: sender }, ...markers])).toBe(false)
    expect(accepts([{ ...moveOn, value: 1n }, ...markers])).toBe(false)
    expect(
      accepts([
        {
          ...moveOn,
          data: encodeFunctionData({
            abi: entryPoint09Abi,
            args: [sender, sliceWalletChainRotationNonceKey],
            functionName: "getNonce"
          })
        },
        ...markers
      ])
    ).toBe(false)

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
    expect(accepts([setNonce(sliceWalletAccountTargetVersionKey, 900n)])).toBe(
      true
    )
    for (const refused of [
      // Key 0, where app grants are approved, stays chain-bound.
      setNonce(0n, 1n),
      // Each key at a sequence it has no use for.
      setNonce(sliceWalletAccountTargetVersionKey, 0n),
      setNonce(targetKey, 2n),
      // Any other key.
      setNonce(1n, 1n),
      setNonce(1n << 184n, 1n),
      setNonce(sliceWalletAccountTargetVersionKey | 1n, 1n),
      setNonce(4n << 184n, 1n),
      // Another account's key, or with value.
      setNonce(targetKey, 1n, sliceWalletKernelAddresses.timelockPolicy),
      { ...setNonce(targetKey, 1n), value: 1n }
    ]) {
      expect(accepts([refused])).toBe(false)
      expect(accepts([...copy, refused])).toBe(false)
    }
  })

  test("a recovery's execution is the root's rotation alone, at sequence 1 of its request's key", () => {
    expect(accepts(rootRotation, recoveryRequest + 1n)).toBe(true)
    // Nothing but the rotation runs on a request's key, and only there:
    // sequence 0 is its proposal's, and a request has no later one.
    expect(accepts(rootRotation, recoveryRequest)).toBe(false)
    expect(accepts(rootRotation, recoveryRequest + 2n)).toBe(false)
    expect(accepts([...rootRotation, cancel], recoveryRequest + 1n)).toBe(false)
    expect(accepts([install(recovery)], recoveryRequest + 1n)).toBe(false)
    expect(accepts([cancel], recoveryRequest + 1n)).toBe(false)
    expect(
      accepts(
        [{ ...(rootRotation[0] as Call), value: 1n }],
        recoveryRequest + 1n
      )
    ).toBe(false)
    // A permission's nonce key 0 runs nothing.
    expect(accepts(rootRotation, replayableRecovery)).toBe(false)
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
        [propose({ callData: encodeKernelCalls([addOwner()]) })],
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
