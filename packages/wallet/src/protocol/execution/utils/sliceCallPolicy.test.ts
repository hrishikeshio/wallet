import { describe, expect, it } from "bun:test"
import { hookAbi, productsModuleAbi, sliceCoreAbi } from "@slicekit/abi"
import {
  getFundsModuleAddress,
  getProductsModuleAddress,
  getSliceCoreAddress,
  sliceHookAddressList
} from "@slicekit/abi/deployments"
import { timelockPolicyAbi, weightedValidatorAbi } from "@slicekit/abi/wallet"
import {
  type Address,
  concat,
  encodeAbiParameters,
  encodeFunctionData,
  erc20Abi,
  type Hex,
  pad,
  parseAbi,
  zeroAddress,
  zeroHash
} from "viem"
import { entryPoint09Abi, entryPoint09Address } from "viem/account-abstraction"
import { base } from "viem/chains"
import {
  buildSliceWalletAccountTargetMarkerCalls,
  getSliceWalletAccountTargetKey,
  sliceWalletAccountTargetVersionKey
} from "../../accountTargetMarkers"
import { sliceWalletKernelAddresses } from "../../constants"
import {
  kernelAccountAbi,
  kernelValidationManagementAbi,
  kernelValidatorLifecycleAbi
} from "../../kernel/abi"
import { getKernelPermissionNonceKey } from "../../kernel/nonce"
import {
  encodeKernelInstallPackagesCall,
  encodeKernelPermissionUninstallCalls,
  getKernelPermissionInstalls,
  kernelPermissionExecuteSelector
} from "../../kernel/permission"
import {
  createNativeTransferCallRule,
  getWalletPermissionId,
  toWalletPermissionHook,
  toWalletPermissionPolicies
} from "../../policy"
import { testOwnerKey } from "../../test/testOwnerKey"
import type {
  SliceCallsBatchClassified,
  SliceSmartAccountCall
} from "../../types/commerce"
import { encodeSliceWalletRootInstallData } from "../../weightedRoot"
import { createSliceStoreManagementPolicyDescriptor } from "../commerce/policies"
import {
  classifySliceSmartAccountCall,
  classifySliceSmartAccountCallsBatch,
  isAcceptedSliceCallsOutcome,
  isAcceptedSliceRotationCall
} from "./sliceCallPolicy"
import { sliceKernelTimelockPolicyAddress } from "./sliceKernelAddresses"
import { maxAcceptedSliceCallsPerBatch } from "./sliceUserOperationLimits"

const sender = "0x0000000000000000000000000000000000000001" satisfies Address
const token = "0x0000000000000000000000000000000000000002" satisfies Address
const otherAccount =
  "0x0000000000000000000000000000000000000003" satisfies Address
const unknownTarget =
  "0x0000000000000000000000000000000000000004" satisfies Address
const mixedCaseUnknownTarget =
  "0x00000000000000000000000000000000000000aB" satisfies Address
const productsModule = getProductsModuleAddress(base.id)
const fundsModule = getFundsModuleAddress(base.id)
const sliceCore = getSliceCoreAddress(base.id)
const generatedHook = sliceHookAddressList[0] as Address
const recoveryProposalId = `0x${"22".repeat(32)}` as Hex
const unprivilegedContext = {
  allowAccountAdministration: false,
  chainId: base.id,
  sender
} as const satisfies {
  allowAccountAdministration: boolean
  chainId: number
  sender: Address
}
const rootContext = {
  allowAccountAdministration: true,
  chainId: base.id,
  sender
} as const satisfies {
  allowAccountAdministration: boolean
  chainId: number
  sender: Address
}

const classify = ({
  data,
  target,
  value = 0n,
  root = false
}: {
  data: Hex
  target: Address
  value?: bigint
  root?: boolean
}) =>
  classifySliceSmartAccountCall(
    { data, target, value },
    root ? rootContext : unprivilegedContext
  )

const encodeSetProductType = () =>
  encodeFunctionData({
    abi: productsModuleAbi,
    args: [1n, 2, "type"],
    functionName: "setProductType"
  })

const encodeProductsMulticall = (data: readonly Hex[]) =>
  encodeFunctionData({
    abi: productsModuleAbi,
    args: [[...data]],
    functionName: "multicall"
  })

const encodeKernelAdministration = (
  functionName: "installModule" | "setNonce" | "uninstallModule",
  signerInternalData: Hex = concat([
    "0x12345678",
    kernelPermissionExecuteSelector
  ])
) => {
  if (functionName === "setNonce") {
    return encodeFunctionData({
      abi: kernelValidationManagementAbi,
      args: [0n, 1n],
      functionName
    })
  }
  if (functionName === "installModule") {
    return encodeFunctionData({
      abi: kernelValidationManagementAbi,
      args: [
        [
          {
            internalData: "0x12345678",
            module: sliceWalletKernelAddresses.timelockPolicy,
            moduleData: "0x",
            moduleType: 5n
          },
          {
            internalData: signerInternalData,
            module: sliceWalletKernelAddresses.weightedSigner,
            moduleData: "0x",
            moduleType: 6n
          }
        ]
      ],
      functionName
    })
  }
  return encodeFunctionData({
    abi: kernelValidationManagementAbi,
    args: [6n, sliceWalletKernelAddresses.weightedSigner, "0x"],
    functionName
  })
}

const upgradeAbi = [
  {
    inputs: [
      { name: "newImplementation", type: "address" },
      { name: "data", type: "bytes" }
    ],
    name: "upgradeToAndCall",
    outputs: [],
    stateMutability: "payable",
    type: "function"
  }
] as const

describe("classifySliceSmartAccountCall", () => {
  it("accepts known Slice targets and rejects malformed calldata", () => {
    expect(classify({ data: "0x", target: fundsModule })).toBe("slice")
    expect(classify({ data: "0x", target: productsModule })).toBe("invalid")
    expect(classify({ data: "0x", target: unknownTarget })).toBe("unknown")
  })

  it("enforces the ProductsModule multicall depth limit", () => {
    const directCall = encodeSetProductType()
    const oneLevel = encodeProductsMulticall([directCall])
    const twoLevels = encodeProductsMulticall([oneLevel])

    expect(classify({ data: oneLevel, target: productsModule })).toBe("slice")
    expect(classify({ data: twoLevels, target: productsModule })).toBe(
      "invalid"
    )
  })

  it("accepts SliceCore.slice and rejects other SliceCore calldata", () => {
    const sliceData = encodeFunctionData({
      abi: sliceCoreAbi,
      args: [
        {
          controller: sender,
          currencies: [],
          minimumShares: 1n,
          payees: [
            {
              account: sender,
              shares: 1,
              transfersAllowedWhileLocked: false
            }
          ],
          releaseTimelock: 0n,
          sliceCoreFlags: 0,
          slicerFlags: 0,
          transferTimelock: 0
        }
      ],
      functionName: "slice"
    })

    expect(classify({ data: sliceData, target: sliceCore })).toBe("slice")
    expect(classify({ data: "0x", target: sliceCore })).toBe("invalid")
  })

  it("accepts only zero-value configure calls on generated hooks", () => {
    const data = encodeFunctionData({
      abi: hookAbi,
      args: [{ id: 2, scope: 2, slicerId: 1n, variantId: 0 }, "0x"],
      functionName: "configure"
    })

    expect(classify({ data, target: generatedHook })).toBe("slice")
    expect(classify({ data, target: generatedHook, value: 1n })).toBe("unknown")
    expect(classify({ data: "0x", target: generatedHook })).toBe("unknown")
  })

  it("accepts approvals only for the exact auxiliary spenders", () => {
    const acceptedSpenders = [
      productsModule,
      fundsModule
    ] as const satisfies readonly Address[]

    for (const spender of acceptedSpenders) {
      const data = encodeFunctionData({
        abi: erc20Abi,
        args: [spender, 1n],
        functionName: "approve"
      })
      expect(classify({ data, target: token })).toBe("auxiliary")
      expect(classify({ data, target: token, value: 1n })).toBe("unknown")
    }

    expect(
      classify({
        data: encodeFunctionData({
          abi: erc20Abi,
          args: [unknownTarget, 1n],
          functionName: "approve"
        }),
        target: token
      })
    ).toBe("unknown")

    expect(
      classifySliceSmartAccountCall(
        {
          data: encodeFunctionData({
            abi: erc20Abi,
            args: [unknownTarget, 1n],
            functionName: "approve"
          }),
          target: token,
          value: 0n
        },
        {
          ...unprivilegedContext,
          acceptedTokenApprovalSpenders: [unknownTarget]
        }
      )
    ).toBe("auxiliary")
  })

  it("classifies every supported Kernel administration function only for root authority", () => {
    for (const functionName of [
      "installModule",
      "setNonce",
      "uninstallModule"
    ] as const) {
      const data = encodeKernelAdministration(functionName)
      expect(classify({ data, root: true, target: sender })).toBe("account")
      expect(classify({ data, target: sender })).toBe("unknown")
      expect(classify({ data, root: true, target: otherAccount })).toBe(
        "unknown"
      )
      expect(classify({ data, root: true, target: sender, value: 1n })).toBe(
        "unknown"
      )
    }
  })

  it("rejects privileged self, upgrade, root lifecycle, and module calls from ordinary authority", () => {
    const rootInstall = encodeFunctionData({
      abi: kernelValidatorLifecycleAbi,
      args: [`0x${"11".repeat(96)}`],
      functionName: "onInstall"
    })
    const rootUninstall = encodeFunctionData({
      abi: kernelValidatorLifecycleAbi,
      args: ["0x"],
      functionName: "onUninstall"
    })
    const upgrade = encodeFunctionData({
      abi: upgradeAbi,
      args: [otherAccount, "0x"],
      functionName: "upgradeToAndCall"
    })
    const arbitraryValidatorInstall = encodeFunctionData({
      abi: kernelValidationManagementAbi,
      args: [
        [
          {
            internalData: "0x",
            module: otherAccount,
            moduleData: "0x",
            moduleType: 1n
          }
        ]
      ],
      functionName: "installModule"
    })

    for (const call of [
      { data: "0x12345678" as Hex, target: sender },
      { data: upgrade, target: sender },
      {
        data: rootInstall,
        target: sliceWalletKernelAddresses.weightedValidator as Address
      },
      {
        data: rootUninstall,
        target: sliceWalletKernelAddresses.weightedValidator as Address
      },
      { data: arbitraryValidatorInstall, target: sender }
    ] satisfies readonly { data: Hex; target: Address }[]) {
      expect(classify(call)).toBe("unknown")
    }
  })

  it("admits an owner's addition at weight 1 and its removal as the root's administration", () => {
    const owner = `0x${"44".repeat(20)}` as const
    const ownerCall = (data: Hex, root = true, value = 0n) =>
      classify({
        data,
        root,
        target: sliceWalletKernelAddresses.weightedValidator,
        value
      })
    const addOwner = (added: Address, weight: number) =>
      encodeFunctionData({
        abi: weightedValidatorAbi,
        args: [added, weight],
        functionName: "addOwner"
      })
    const removeOwner = encodeFunctionData({
      abi: weightedValidatorAbi,
      args: [owner],
      functionName: "removeOwner"
    })
    expect(ownerCall(addOwner(owner, 1))).toBe("account")
    expect(ownerCall(removeOwner)).toBe("account")
    // Only the root's, without value, at weight 1, for another key.
    expect(ownerCall(addOwner(owner, 1), false)).toBe("unknown")
    expect(ownerCall(removeOwner, true, 1n)).toBe("unknown")
    expect(ownerCall(addOwner(owner, 2))).toBe("unknown")
    expect(ownerCall(addOwner(sender, 1))).toBe("unknown")
    expect(ownerCall(addOwner(zeroAddress, 1))).toBe("unknown")
    // Weights and the threshold stay where an install put them.
    for (const data of [
      encodeFunctionData({
        abi: weightedValidatorAbi,
        args: [owner, 2],
        functionName: "setWeight"
      }),
      encodeFunctionData({
        abi: weightedValidatorAbi,
        args: [2],
        functionName: "setThreshold"
      })
    ])
      expect(ownerCall(data)).toBe("unknown")
  })

  it("admits only the existing root lifecycle targets and restrictions", () => {
    // A root install is one or more owners (a passkey and its leanSPHINCS
    // key, one composite key each), under any salt.
    const rootData = encodeSliceWalletRootInstallData({
      owners: [
        { publicKey: testOwnerKey(`0x04${"22".repeat(64)}`, "first") },
        { publicKey: testOwnerKey(`0x04${"23".repeat(64)}`, "second") }
      ],
      salt: `0x${"5a".repeat(32)}`
    })
    for (const [functionName, data] of [
      ["onUninstall", "0x"],
      ["onInstall", rootData]
    ] as const) {
      const lifecycle = encodeFunctionData({
        abi: kernelValidatorLifecycleAbi,
        args: [data],
        functionName
      })
      expect(
        classify({
          data: lifecycle,
          root: true,
          target: sliceWalletKernelAddresses.weightedValidator
        })
      ).toBe("account")
      expect(
        classify({ data: lifecycle, root: true, target: otherAccount })
      ).toBe("unknown")
      expect(
        classify({
          data: lifecycle,
          root: true,
          target: sliceWalletKernelAddresses.weightedValidator,
          value: 1n
        })
      ).toBe("unknown")
    }

    for (const [functionName, data] of [
      ["onUninstall", "0x01"],
      ["onInstall", `0x${"11".repeat(95)}`],
      // Unsalted or padded root data is no root install.
      [
        "onInstall",
        encodeAbiParameters(
          [{ type: "address[]" }, { type: "uint24[]" }, { type: "uint24" }],
          [[`0x${"33".repeat(20)}`], [1], 1]
        )
      ],
      ["onInstall", concat([rootData, "0x00"])]
    ] as const) {
      expect(
        classify({
          data: encodeFunctionData({
            abi: kernelValidatorLifecycleAbi,
            args: [data],
            functionName
          }),
          root: true,
          target: sliceWalletKernelAddresses.weightedValidator
        })
      ).toBe("unknown")
    }

    expect(
      classify({
        data: encodeFunctionData({
          abi: upgradeAbi,
          args: [otherAccount, "0x"],
          functionName: "upgradeToAndCall"
        }),
        root: true,
        target: sender
      })
    ).toBe("unknown")
  })

  it("classifies Kernel administration without requiring Slice commerce contracts", () => {
    expect(
      classifySliceSmartAccountCall(
        {
          data: encodeKernelAdministration("installModule"),
          target: sender,
          value: 0n
        },
        { allowAccountAdministration: true, chainId: 10, sender }
      )
    ).toBe("account")
    expect(
      classifySliceSmartAccountCall(
        { data: "0x", target: unknownTarget, value: 0n },
        { allowAccountAdministration: false, chainId: 10, sender }
      )
    ).toBe("invalid")
  })

  it("restricts signer installs to the Kernel execute selector alone", () => {
    expect(
      classify({
        data: encodeKernelAdministration(
          "installModule",
          concat(["0x12345678", kernelPermissionExecuteSelector])
        ),
        root: true,
        target: sender
      })
    ).toBe("account")
    for (const internalData of [
      // The pre-c960b42 hook slot would grant selector 0x00000000 five times.
      concat(["0x12345678", zeroAddress, kernelPermissionExecuteSelector]),
      concat(["0x12345678", kernelPermissionExecuteSelector, "0x00000000"]),
      concat(["0x12345678", "0x00000000", kernelPermissionExecuteSelector]),
      concat(["0x12345678", "0x12345678"]),
      "0x12345678"
    ] as const) {
      expect(
        classify({
          data: encodeKernelAdministration("installModule", internalData),
          root: true,
          target: sender
        })
      ).toBe("unknown")
    }
  })

  it("admits the root's install and removal of an app grant, DenySignaturePolicy included", () => {
    const policy = {
      account: sender,
      calls: [
        createNativeTransferCallRule({
          recipient: unknownTarget
        })
      ],
      chainId: base.id,
      feeLimit: { allowance: 10n ** 15n, periodSec: 604_800 },
      grantKind: "generic",
      rateLimit: { count: 1, intervalSec: 60 },
      spendingLimits: [],
      validAfter: 1_999_996_400,
      validUntil: 2_000_000_000,
      version: 1
    } as const
    const permission = {
      id: getWalletPermissionId(policy, otherAccount),
      policies: toWalletPermissionPolicies(policy),
      signer: {
        address: sliceWalletKernelAddresses.webAuthnSigner,
        data: "0x"
      }
    } as const
    expect(permission.policies.at(-1)?.address).toBe(
      sliceWalletKernelAddresses.denySignaturePolicy
    )
    for (const data of [
      encodeKernelInstallPackagesCall(getKernelPermissionInstalls(permission)),
      ...encodeKernelPermissionUninstallCalls(sender, permission).map(
        (call) => call.data
      )
    ]) {
      expect(classify({ data, root: true, target: sender })).toBe("account")
      expect(classify({ data, target: sender })).toBe("unknown")
    }
  })

  it("admits the root's install and removal of a store-management key, its hook included, and only on that key", () => {
    const policy = createSliceStoreManagementPolicyDescriptor({
      account: sender,
      chainId: base.id,
      expiresAt: 2_000_000_000,
      startsAt: 1_999_996_400
    })
    const permission = {
      id: getWalletPermissionId(policy, otherAccount),
      policies: toWalletPermissionPolicies(policy),
      signer: {
        address: sliceWalletKernelAddresses.webAuthnSigner,
        data: "0x"
      },
      hook: toWalletPermissionHook(policy)
    } as const
    const installs = getKernelPermissionInstalls(permission)
    expect(installs.at(-1)?.module).toBe(
      sliceWalletKernelAddresses.slicerRegistryHook
    )
    for (const data of [
      encodeKernelInstallPackagesCall(installs),
      ...encodeKernelPermissionUninstallCalls(sender, permission).map(
        (call) => call.data
      )
    ]) {
      expect(classify({ data, root: true, target: sender })).toBe("account")
      expect(classify({ data, target: sender })).toBe("unknown")
    }
    // The hook on another permission than the signer's, or another hook.
    const hook = installs.at(-1)
    if (hook === undefined) throw new Error("Expected the hook install.")
    for (const replaced of [
      {
        ...hook,
        internalData: concat(["0x0102", "0xffffffff", pad("0x", { size: 16 })])
      },
      { ...hook, module: unknownTarget as Address }
    ])
      expect(
        classify({
          data: encodeKernelInstallPackagesCall([
            ...installs.slice(0, -1),
            replaced
          ]),
          root: true,
          target: sender
        })
      ).toBe("unknown")
  })

  const setNonce = (key: bigint, sequence: bigint) =>
    encodeFunctionData({
      abi: kernelValidationManagementAbi,
      args: [key, sequence],
      functionName: "setNonce"
    })
  const targetHash = `0x${"7e".repeat(32)}` as const
  const targetKey = getSliceWalletAccountTargetKey(targetHash)
  it("admits the account target's two markers, as the SDK builds them", () => {
    for (const call of buildSliceWalletAccountTargetMarkerCalls({
      account: sender,
      targetHash,
      version: 7
    })) {
      expect(classify({ data: call.data, root: true, target: sender })).toBe(
        "account"
      )
      // Only as the account's own administration, on itself, without value.
      expect(classify({ data: call.data, target: sender })).toBe("unknown")
      expect(
        classify({ data: call.data, root: true, target: otherAccount })
      ).toBe("unknown")
      expect(
        classify({ data: call.data, root: true, target: sender, value: 1n })
      ).toBe("unknown")
    }
  })

  it("admits setNonce on exactly three kinds of key, each at the sequences it has a use for", () => {
    const accepted = (key: bigint, sequence: bigint) =>
      classify({ data: setNonce(key, sequence), root: true, target: sender })
    // Key 0, app grants: any sequence above 0.
    expect(accepted(0n, 1n)).toBe("account")
    expect(accepted(0n, 900n)).toBe("account")
    expect(accepted(0n, 0n)).toBe("unknown")
    // The target's version: any sequence above 0, so a chain skips ahead.
    expect(accepted(sliceWalletAccountTargetVersionKey, 1n)).toBe("account")
    expect(accepted(sliceWalletAccountTargetVersionKey, 2n ** 64n - 1n)).toBe(
      "account"
    )
    expect(accepted(sliceWalletAccountTargetVersionKey, 0n)).toBe("unknown")
    // A target's own key: exactly 1.
    expect(accepted(targetKey, 1n)).toBe("account")
    for (const sequence of [0n, 2n, 2n ** 64n - 1n])
      expect(accepted(targetKey, sequence)).toBe("unknown")
    // No other key, at any sequence.
    for (const key of [
      1n,
      0xffffn,
      // A version key with anything after its first byte.
      sliceWalletAccountTargetVersionKey | 1n,
      // A first byte Slice gives no meaning.
      1n << 184n,
      // Any other first byte.
      4n << 184n,
      0x40n << 184n,
      0xffn << 184n,
      2n ** 192n - 1n
    ])
      for (const sequence of [1n, 2n])
        expect(accepted(key, sequence)).toBe("unknown")
  })

  it("refuses a call to the account itself that is none of the functions a branch names", () => {
    const version = buildSliceWalletAccountTargetMarkerCalls({
      account: sender,
      targetHash,
      version: 7
    })[0].data
    for (const data of [
      // Kernel's nonce floor, which would end every unused approval at once.
      encodeFunctionData({
        abi: parseAbi(["function setValidNonceFrom(uint64 nonce)"]),
        args: [1n]
      }),
      // The account's own `execute`, empty or wrapping a call each policy
      // admits when it stands alone.
      encodeFunctionData({
        abi: kernelAccountAbi,
        args: [zeroHash, "0x"],
        functionName: "execute"
      }),
      encodeFunctionData({
        abi: kernelAccountAbi,
        args: [zeroHash, concat([sender, zeroHash, version])],
        functionName: "execute"
      }),
      // A single module's install, a root change and a selector grant.
      encodeFunctionData({
        abi: kernelAccountAbi,
        args: [6n, sliceWalletKernelAddresses.webAuthnSigner, "0x"],
        functionName: "installModule"
      }),
      encodeFunctionData({
        abi: parseAbi(["function setRoot(bytes21 root)"]),
        args: [`0x01${"00".repeat(20)}`]
      }),
      encodeFunctionData({
        abi: parseAbi([
          "function grantAccess(bytes21 validationId, bytes data)"
        ]),
        args: [`0x02${"00".repeat(20)}`, "0x"]
      }),
      // No function at all.
      "0x" as Hex,
      "0x12345678" as Hex
    ]) {
      expect(
        isAcceptedSliceRotationCall(
          { data, target: sender, value: 0n },
          { chainId: base.id, sender }
        )
      ).toBe(false)
      expect(classify({ data, root: true, target: sender })).toBe("unknown")
    }
    // The same policies take the marker when it is the call itself.
    expect(
      isAcceptedSliceRotationCall(
        { data: version, target: sender, value: 0n },
        { chainId: base.id, sender }
      )
    ).toBe(true)
    expect(classify({ data: version, root: true, target: sender })).toBe(
      "account"
    )
  })

  it("admits the burn of a recovery request's key at the EntryPoint, and of no other key", () => {
    const burn = (key: bigint) =>
      encodeFunctionData({
        abi: entryPoint09Abi,
        args: [key],
        functionName: "incrementNonce"
      })
    const requestKey = getKernelPermissionNonceKey({
      customKey: 7n,
      permissionId: "0x12345678",
      replayable: true
    })
    const data = burn(requestKey)
    expect(classify({ data, root: true, target: entryPoint09Address })).toBe(
      "account"
    )
    expect(classify({ data, target: entryPoint09Address })).toBe("unknown")
    expect(classify({ data, root: true, target: sender })).toBe("unknown")
    expect(
      classify({ data, root: true, target: entryPoint09Address, value: 1n })
    ).toBe("unknown")
    for (const key of [
      // The keys operations and changes run on are never burned.
      0n,
      getKernelPermissionNonceKey({ permissionId: "0x12345678" }),
      getKernelPermissionNonceKey({
        permissionId: "0x12345678",
        replayable: true
      }),
      getKernelPermissionNonceKey({
        customKey: 7n,
        permissionId: "0x12345678"
      }),
      requestKey | (1n << 16n)
    ])
      expect(
        classify({ data: burn(key), root: true, target: entryPoint09Address })
      ).toBe("unknown")
  })

  it("binds recovery cancellation to the timelock and sender account", () => {
    const encodeCancelProposal = (account: Address) =>
      encodeFunctionData({
        abi: timelockPolicyAbi,
        args: [recoveryProposalId, account, "0x", 0n],
        functionName: "cancelProposal"
      })
    const senderCancellation = encodeCancelProposal(sender)

    expect(
      classify({
        data: senderCancellation,
        root: true,
        target: sliceKernelTimelockPolicyAddress
      })
    ).toBe("account")
    expect(
      classify({
        data: senderCancellation,
        target: sliceKernelTimelockPolicyAddress
      })
    ).toBe("unknown")
    expect(
      classify({ data: senderCancellation, root: true, target: otherAccount })
    ).toBe("unknown")
    expect(
      classify({
        data: encodeCancelProposal(otherAccount),
        root: true,
        target: sliceKernelTimelockPolicyAddress
      })
    ).toBe("unknown")
    expect(
      classify({
        data: senderCancellation,
        root: true,
        target: sliceKernelTimelockPolicyAddress,
        value: 1n
      })
    ).toBe("unknown")
  })
})

describe("classifySliceSmartAccountCallsBatch", () => {
  it("rejects empty, oversized, and invalid batches", () => {
    expect(
      classifySliceSmartAccountCallsBatch([], unprivilegedContext)
    ).toEqual({ status: "rejected", reason: "empty" })

    const oversizedBatch = Array.from(
      { length: maxAcceptedSliceCallsPerBatch + 1 },
      (): SliceSmartAccountCall => ({
        data: "0x",
        target: fundsModule,
        value: 0n
      })
    )
    expect(
      classifySliceSmartAccountCallsBatch(oversizedBatch, unprivilegedContext)
    ).toEqual({ status: "rejected", reason: "too_many_calls" })

    expect(
      classifySliceSmartAccountCallsBatch(
        [{ data: "0x", target: productsModule, value: 0n }],
        unprivilegedContext
      )
    ).toEqual({ status: "rejected", reason: "invalid_call" })
  })

  it("aggregates administration and Slice intent while normalizing and deduping unknown targets", () => {
    const batch = classifySliceSmartAccountCallsBatch(
      [
        {
          data: encodeKernelAdministration("installModule"),
          target: sender,
          value: 0n
        },
        { data: "0x", target: fundsModule, value: 0n },
        { data: "0x", target: mixedCaseUnknownTarget, value: 0n },
        {
          data: "0x",
          target: mixedCaseUnknownTarget.toLowerCase() as Address,
          value: 0n
        },
        { data: "0x", target: unknownTarget, value: 0n }
      ],
      rootContext
    )

    expect(batch).toEqual({
      status: "classified",
      includesAccountAdministration: true,
      includesSliceIntent: true,
      unknownTargets: [
        mixedCaseUnknownTarget.toLowerCase() as Address,
        unknownTarget
      ]
    })
  })
})

describe("isAcceptedSliceCallsOutcome", () => {
  const approvalOnlyBatch = {
    status: "classified",
    includesAccountAdministration: false,
    includesSliceIntent: false,
    unknownTargets: []
  } as const satisfies SliceCallsBatchClassified
  const unknownOnlyBatch = {
    status: "classified",
    includesAccountAdministration: false,
    includesSliceIntent: false,
    unknownTargets: [unknownTarget]
  } as const satisfies SliceCallsBatchClassified
  const twoUnknownTargetsBatch = {
    status: "classified",
    includesAccountAdministration: false,
    includesSliceIntent: false,
    unknownTargets: [unknownTarget, mixedCaseUnknownTarget]
  } as const satisfies SliceCallsBatchClassified

  it("rejects approval-only and non-slicer outcomes while accepting an indexed unknown target", () => {
    expect(
      isAcceptedSliceCallsOutcome({
        batch: approvalOnlyBatch,
        unknownTargetsAreSlicers: []
      })
    ).toBe(false)
    expect(
      isAcceptedSliceCallsOutcome({
        batch: unknownOnlyBatch,
        unknownTargetsAreSlicers: [false]
      })
    ).toBe(false)
    expect(
      isAcceptedSliceCallsOutcome({
        batch: unknownOnlyBatch,
        unknownTargetsAreSlicers: [true]
      })
    ).toBe(true)
  })

  it("accepts a Slice-intent batch without unknown targets", () => {
    expect(
      isAcceptedSliceCallsOutcome({
        batch: {
          status: "classified",
          includesAccountAdministration: false,
          includesSliceIntent: true,
          unknownTargets: []
        },
        unknownTargetsAreSlicers: []
      })
    ).toBe(true)
  })

  it("rejects short, empty, and over-length resolver arrays", () => {
    for (const unknownTargetsAreSlicers of [[], [true], [true, true, true]]) {
      expect(
        isAcceptedSliceCallsOutcome({
          batch: twoUnknownTargetsBatch,
          unknownTargetsAreSlicers
        })
      ).toBe(false)
    }
  })

  it("requires resolver elements to be strictly true", () => {
    expect(
      isAcceptedSliceCallsOutcome({
        batch: unknownOnlyBatch,
        unknownTargetsAreSlicers: [1 as never]
      })
    ).toBe(false)
  })
})
