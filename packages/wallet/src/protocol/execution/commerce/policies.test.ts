import { describe, expect, test } from "bun:test"
import {
  fundsModuleAbi,
  hookAbi,
  productsModuleAbi,
  sliceCoreAbi,
  slicerAbi
} from "@slicekit/abi"
import {
  getFundsModuleAddress,
  getProductsModuleAddress,
  getSliceCoreAddress,
  sliceHookDeployments
} from "@slicekit/abi/deployments"
import {
  type Address,
  encodeFunctionData,
  erc20Abi,
  getAbiItem,
  pad,
  toFunctionSelector,
  toHex,
  zeroAddress
} from "viem"
import { configureHookSelector } from "../../hookCalls"
import {
  assertWalletCallsMatchPolicy,
  createPositiveAmountRule,
  walletPolicyWildcardTarget
} from "../../policy"
import {
  assertSliceCheckoutPolicyDescriptor,
  assertSliceStoreManagementPolicyDescriptor,
  createSliceCheckoutPolicyDescriptor,
  createSliceStoreManagementPolicyDescriptor,
  getSliceCheckoutPolicyTokenAddresses,
  maximumSliceCheckoutTokenAddresses
} from "./policies"

const account: Address = "0x1111111111111111111111111111111111111111"
const slicerAddress: Address = "0x2222222222222222222222222222222222222222"
const collaboratorAddress: Address =
  "0x4444444444444444444444444444444444444444" satisfies Address
const sliceProductsModuleAddress = getProductsModuleAddress(8453)
const sliceFundsModuleAddress = getFundsModuleAddress(8453)
const sliceCoreAddress = getSliceCoreAddress(8453)

const policy = createSliceStoreManagementPolicyDescriptor({
  account,
  chainId: 8453,
  expiresAt: 2_000_000_000,
  startsAt: 1_900_000_000
})

describe("Slice store-management wallet policy", () => {
  test("accepts an allowlisted zero-value call for any slicer id", () => {
    expect(() =>
      assertWalletCallsMatchPolicy(
        [
          {
            data: encodeFunctionData({
              abi: productsModuleAbi,
              functionName: "removeProduct",
              args: [999_999n, 1n]
            }),
            to: sliceProductsModuleAddress,
            value: 0n
          }
        ],
        policy
      )
    ).not.toThrow()
  })

  test("rejects ProductsModule delegatecall multicall", () => {
    const setProductType = encodeFunctionData({
      abi: productsModuleAbi,
      functionName: "setProductType",
      args: [2913n, 1, "2"]
    })

    expect(() =>
      assertWalletCallsMatchPolicy(
        [
          {
            data: encodeFunctionData({
              abi: productsModuleAbi,
              functionName: "multicall",
              args: [[setProductType]]
            }),
            to: sliceProductsModuleAddress,
            value: 0n
          }
        ],
        policy
      )
    ).toThrow("not present")
  })

  test("accepts adding currencies on any slicer", () => {
    expect(() =>
      assertWalletCallsMatchPolicy(
        [
          {
            data: encodeFunctionData({
              abi: slicerAbi,
              functionName: "_addCurrencies",
              args: [[zeroAddress]]
            }),
            to: collaboratorAddress,
            value: 0n
          }
        ],
        policy
      )
    ).not.toThrow()
  })

  test("accepts store configuration for any slicer id", () => {
    expect(() =>
      assertWalletCallsMatchPolicy(
        [
          {
            data: encodeFunctionData({
              abi: productsModuleAbi,
              functionName: "setStoreConfig",
              args: [
                999_999n,
                {
                  isClosed: true,
                  referralFeeStore: 0,
                  slicerActions: [],
                  slicerPricingStrategies: []
                }
              ]
            }),
            to: sliceProductsModuleAddress,
            value: 0n
          }
        ],
        policy
      )
    ).not.toThrow()
  })

  test("rejects every role mutation", () => {
    const mask = `0x${"02".padStart(64, "0")}` as `0x${string}`
    const roleMutations = [
      encodeFunctionData({
        abi: slicerAbi,
        functionName: "grantRoles",
        args: [mask, collaboratorAddress]
      }),
      encodeFunctionData({
        abi: slicerAbi,
        functionName: "revokeRoles",
        args: [mask, collaboratorAddress]
      }),
      encodeFunctionData({
        abi: slicerAbi,
        functionName: "setRoles",
        args: [mask, collaboratorAddress]
      }),
      encodeFunctionData({
        abi: slicerAbi,
        functionName: "renounceRoles",
        args: [mask]
      })
    ].map((data) => ({
      data,
      to: collaboratorAddress as Address,
      value: 0n
    }))

    for (const roleMutation of roleMutations) {
      expect(() =>
        assertWalletCallsMatchPolicy([roleMutation], policy)
      ).toThrow("not present in the delegated policy")
    }
  })

  test("allows zero-value calls that withdraw only to the wallet account", () => {
    const release = (recipient: `0x${string}`, withdraw: boolean) => ({
      data: encodeFunctionData({
        abi: slicerAbi,
        functionName: "release",
        args: [recipient, zeroAddress, withdraw]
      }),
      to: collaboratorAddress as Address,
      value: 0n
    })
    const batchWithdraw = (recipient: `0x${string}`) => ({
      data: encodeFunctionData({
        abi: fundsModuleAbi,
        functionName: "batchWithdraw",
        args: [recipient, [zeroAddress]]
      }),
      to: sliceFundsModuleAddress,
      value: 0n
    })

    expect(() =>
      assertWalletCallsMatchPolicy(
        [release(account, true), batchWithdraw(account)],
        policy
      )
    ).not.toThrow()
    expect(() =>
      assertWalletCallsMatchPolicy([release(collaboratorAddress, true)], policy)
    ).toThrow("outside the delegated policy")
    expect(() =>
      assertWalletCallsMatchPolicy([release(account, false)], policy)
    ).toThrow("outside the delegated policy")
    expect(() =>
      assertWalletCallsMatchPolicy([batchWithdraw(collaboratorAddress)], policy)
    ).toThrow("outside the delegated policy")
  })

  test("allows SliceCore store creation without attached ETH", () => {
    expect(() =>
      assertWalletCallsMatchPolicy(
        [
          {
            data: encodeFunctionData({
              abi: sliceCoreAbi,
              functionName: "slice",
              args: [
                {
                  controller: account,
                  currencies: [],
                  minimumShares: 1n,
                  payees: [
                    {
                      account,
                      shares: 1,
                      transfersAllowedWhileLocked: false
                    }
                  ],
                  releaseTimelock: 0n,
                  sliceCoreFlags: 0,
                  slicerFlags: 0,
                  transferTimelock: 0
                }
              ]
            }),
            to: sliceCoreAddress,
            value: 0n
          }
        ],
        policy
      )
    ).not.toThrow()
  })

  test("accepts the same selector for a different slicer", () => {
    expect(() =>
      assertWalletCallsMatchPolicy(
        [
          {
            data: encodeFunctionData({
              abi: productsModuleAbi,
              functionName: "removeProduct",
              args: [2914n, 1n]
            }),
            to: sliceProductsModuleAddress,
            value: 0n
          }
        ],
        policy
      )
    ).not.toThrow()
  })

  test("rejects value and descriptor substitutions", () => {
    const call = {
      data: encodeFunctionData({
        abi: productsModuleAbi,
        functionName: "removeProduct",
        args: [2913n, 1n]
      }),
      to: sliceProductsModuleAddress,
      value: 1n
    }
    expect(() => assertWalletCallsMatchPolicy([call], policy)).toThrow()
    expect(() =>
      assertSliceStoreManagementPolicyDescriptor({
        ...policy,
        calls: policy.calls.map((rule) =>
          rule.target === walletPolicyWildcardTarget
            ? { ...rule, valueLimit: 1n }
            : rule
        )
      })
    ).toThrow()
  })

  test("accepts management descriptors with narrowed slicer targets", () => {
    const narrowedPolicy = {
      ...policy,
      calls: policy.calls.map((rule) =>
        rule.target === walletPolicyWildcardTarget
          ? { ...rule, target: slicerAddress }
          : rule
      )
    }

    expect(() =>
      assertSliceStoreManagementPolicyDescriptor(narrowedPolicy)
    ).not.toThrow()
  })

  test("limits selected operations to exactly one approved store", () => {
    const narrowed = createSliceStoreManagementPolicyDescriptor({
      account,
      chainId: 8453,
      expiresAt: policy.validUntil,
      startsAt: policy.validAfter,
      operations: ["removeProduct", "_addCurrencies"],
      store: { address: slicerAddress, slicerId: 2913n }
    })
    expect(narrowed.calls).toHaveLength(2)
    expect(() =>
      assertSliceStoreManagementPolicyDescriptor(narrowed)
    ).not.toThrow()
    const remove = (slicerId: bigint) => ({
      data: encodeFunctionData({
        abi: productsModuleAbi,
        functionName: "removeProduct",
        args: [slicerId, 1n]
      }),
      to: sliceProductsModuleAddress,
      value: 0n
    })
    const currencies = (to: Address) => ({
      data: encodeFunctionData({
        abi: slicerAbi,
        functionName: "_addCurrencies",
        args: [[zeroAddress]]
      }),
      to,
      value: 0n
    })
    expect(() =>
      assertWalletCallsMatchPolicy(
        [remove(2913n), currencies(slicerAddress)],
        narrowed
      )
    ).not.toThrow()
    expect(() =>
      assertWalletCallsMatchPolicy([remove(2914n)], narrowed)
    ).toThrow()
    expect(() =>
      assertWalletCallsMatchPolicy([currencies(collaboratorAddress)], narrowed)
    ).toThrow()
    expect(() =>
      assertWalletCallsMatchPolicy(
        [
          {
            data: encodeFunctionData({
              abi: productsModuleAbi,
              functionName: "setProductType",
              args: [2913n, 1, "Changed"]
            }),
            to: sliceProductsModuleAddress
          }
        ],
        narrowed
      )
    ).toThrow()
  })

  test("limits hook configuration to one store's products", () => {
    expect(configureHookSelector).toBe(
      toFunctionSelector(getAbiItem({ abi: hookAbi, name: "configure" }))
    )
    const narrowed = createSliceStoreManagementPolicyDescriptor({
      account,
      chainId: 8453,
      expiresAt: policy.validUntil,
      startsAt: policy.validAfter,
      operations: ["configureProduct"],
      store: { address: slicerAddress, slicerId: 2913n }
    })
    expect(() =>
      assertSliceStoreManagementPolicyDescriptor(narrowed)
    ).not.toThrow()
    const hook = sliceHookDeployments.pricing.NFTDiscount[0].address
    const configure = (slicerId: bigint, scope: number) => [
      {
        data: encodeFunctionData({
          abi: hookAbi,
          functionName: "configure",
          args: [{ id: 3, scope, slicerId, variantId: 0 }, "0x"]
        }),
        to: hook,
        value: 0n
      }
    ]
    expect(() =>
      assertWalletCallsMatchPolicy(configure(2913n, 2), narrowed)
    ).not.toThrow()
    expect(() =>
      assertWalletCallsMatchPolicy(configure(2914n, 2), narrowed)
    ).toThrow()
    // The hooks of product types and of the store
    for (const scope of [0, 1]) {
      expect(() =>
        assertWalletCallsMatchPolicy(configure(2913n, scope), narrowed)
      ).toThrow()
      expect(() =>
        assertWalletCallsMatchPolicy(configure(2913n, scope), policy)
      ).toThrow()
    }
  })

  test("sets the hooks of one store's product types only when selected", () => {
    const setHooks = (slicerId: bigint) => [
      {
        data: encodeFunctionData({
          abi: productsModuleAbi,
          functionName: "setProductTypeHooks",
          args: [slicerId, [], []]
        }),
        to: sliceProductsModuleAddress,
        value: 0n
      }
    ]
    const create = (
      operations: NonNullable<
        Parameters<
          typeof createSliceStoreManagementPolicyDescriptor
        >[0]["operations"]
      >
    ) =>
      createSliceStoreManagementPolicyDescriptor({
        account,
        chainId: 8453,
        expiresAt: policy.validUntil,
        startsAt: policy.validAfter,
        operations,
        store: { address: slicerAddress, slicerId: 2913n }
      })
    const selected = create(["setProductTypeHooks"])
    expect(() =>
      assertWalletCallsMatchPolicy(setHooks(2913n), selected)
    ).not.toThrow()
    expect(() =>
      assertWalletCallsMatchPolicy(setHooks(2914n), selected)
    ).toThrow()
    expect(() =>
      assertWalletCallsMatchPolicy(
        setHooks(2913n),
        create(["setProductType", "setStoreConfig", "editProduct"])
      )
    ).toThrow()
  })

  test("does not drop mandatory withdrawal recipient constraints", () => {
    const narrowed = createSliceStoreManagementPolicyDescriptor({
      account,
      chainId: 8453,
      expiresAt: policy.validUntil,
      startsAt: policy.validAfter,
      operations: ["release"],
      store: { address: slicerAddress, slicerId: 2913n }
    })
    expect(narrowed.calls[0]?.parameterRules).toHaveLength(2)
    for (const parameterRules of [
      [],
      [
        {
          condition: "equal" as const,
          offset: 0,
          params: [pad(collaboratorAddress, { size: 32 })]
        }
      ]
    ]) {
      expect(() =>
        assertSliceStoreManagementPolicyDescriptor({
          ...narrowed,
          calls: narrowed.calls.map((call) => ({ ...call, parameterRules }))
        })
      ).toThrow("unsupported authority")
    }
  })

  test("validates attenuation against the actual signed parent snapshot", () => {
    const parent = {
      ...createSliceStoreManagementPolicyDescriptor({
        account,
        chainId: 8453,
        expiresAt: policy.validUntil,
        startsAt: policy.validAfter,
        operations: ["removeProduct"],
        store: { address: slicerAddress, slicerId: 2913n }
      }),
      rateLimit: { count: 5, intervalSec: 60 }
    }
    const child = {
      ...parent,
      validAfter: parent.validAfter + 1,
      validUntil: parent.validUntil - 1,
      rateLimit: { count: 2, intervalSec: 60 },
      calls: parent.calls.map((call) => ({
        ...call,
        parameterRules: [
          ...call.parameterRules,
          {
            condition: "equal" as const,
            offset: 32,
            params: [pad(toHex(1), { size: 32 })]
          }
        ]
      }))
    }
    expect(() =>
      assertSliceStoreManagementPolicyDescriptor(child, parent)
    ).not.toThrow()
    for (const widened of [
      { ...parent, calls: policy.calls },
      { ...parent, account: collaboratorAddress },
      { ...parent, validUntil: parent.validUntil + 1 },
      { ...parent, rateLimit: undefined },
      { ...parent, rateLimit: { count: 6, intervalSec: 60 } },
      {
        ...parent,
        calls: parent.calls.map((call) => ({ ...call, parameterRules: [] }))
      }
    ]) {
      expect(() =>
        assertSliceStoreManagementPolicyDescriptor(widened, parent)
      ).toThrow("unsupported authority")
    }
  })

  test("does not pretend global operations are restricted to an existing store", () => {
    for (const operations of [[], ["slice"], ["batchWithdraw"]] as const) {
      expect(() =>
        createSliceStoreManagementPolicyDescriptor({
          account,
          chainId: 8453,
          expiresAt: policy.validUntil,
          startsAt: policy.validAfter,
          operations,
          store: { address: slicerAddress, slicerId: 2913n }
        })
      ).toThrow()
    }
  })

  test("does not widen a signed exact-target override through a wildcard", () => {
    const broad = createSliceStoreManagementPolicyDescriptor({
      account,
      chainId: 8453,
      expiresAt: policy.validUntil,
      startsAt: policy.validAfter,
      operations: ["release"]
    })
    const wildcard = broad.calls[0]
    if (wildcard === undefined) throw new Error("Missing release rule")
    const parent = {
      ...broad,
      calls: [
        wildcard,
        {
          ...wildcard,
          target: slicerAddress,
          parameterRules: [
            ...wildcard.parameterRules,
            {
              condition: "equal" as const,
              offset: 32,
              params: [pad(zeroAddress, { size: 32 })]
            }
          ]
        }
      ]
    }
    expect(() =>
      assertSliceStoreManagementPolicyDescriptor(parent, parent)
    ).not.toThrow()
    expect(() =>
      assertSliceStoreManagementPolicyDescriptor(broad, parent)
    ).toThrow("unsupported authority")
    expect(() =>
      assertSliceStoreManagementPolicyDescriptor(
        {
          ...broad,
          calls: [{ ...wildcard, target: slicerAddress }]
        },
        parent
      )
    ).toThrow("unsupported authority")
  })
})

describe("Slice checkout wallet policy", () => {
  const usdc: Address = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
  const checkout = (tokenAddresses?: readonly Address[]) =>
    createSliceCheckoutPolicyDescriptor({
      account,
      chainId: 8453,
      expiresAt: 2_000_000_000,
      startsAt: 1_900_000_000,
      ...(tokenAddresses === undefined ? {} : { tokenAddresses })
    })
  const approveTargets = (tokenAddresses?: readonly Address[]) =>
    checkout(tokenAddresses)
      .calls.filter((call) => call.target !== sliceProductsModuleAddress)
      .map((call) => call.target)

  test("approves any token when no list is given, only listed tokens otherwise", () => {
    expect(approveTargets()).toEqual([walletPolicyWildcardTarget])
    expect(approveTargets([usdc, usdc])).toEqual([usdc])
    expect(approveTargets([])).toEqual([])
  })

  test("refuses a token list past the bound or naming the wildcard target", () => {
    const tokens = Array.from(
      { length: maximumSliceCheckoutTokenAddresses + 1 },
      (_, index) => `0x${(index + 1).toString(16).padStart(40, "0")}` as Address
    )
    expect(approveTargets(tokens.slice(0, -1))).toHaveLength(
      maximumSliceCheckoutTokenAddresses
    )
    expect(() => checkout(tokens)).toThrow("at most 16 token contracts")
    expect(() => checkout([usdc, walletPolicyWildcardTarget])).toThrow(
      "nonzero address"
    )
    // A policy holding more approvals than the bound is never canonical.
    const listed = checkout(tokens.slice(0, -1))
    expect(() =>
      assertSliceCheckoutPolicyDescriptor({
        ...listed,
        calls: [
          ...listed.calls,
          ...listed.calls
            .slice(-1)
            .map((call) => ({ ...call, target: tokens[tokens.length - 1] }))
        ]
      })
    ).toThrow("unsupported authority")
  })

  test("reads the listed tokens back from a policy", () => {
    expect(getSliceCheckoutPolicyTokenAddresses(checkout())).toBeUndefined()
    expect(getSliceCheckoutPolicyTokenAddresses(checkout([usdc]))).toEqual([
      usdc
    ])
    expect(getSliceCheckoutPolicyTokenAddresses(checkout([]))).toEqual([])
  })

  test("approves any amount, and keeps keys that approve positive amounts only", () => {
    const approvals = (descriptor: ReturnType<typeof checkout>) =>
      descriptor.calls.filter(
        (call) => call.target !== sliceProductsModuleAddress
      )
    const approve = (amount: bigint) => ({
      data: encodeFunctionData({
        abi: erc20Abi,
        functionName: "approve",
        args: [sliceProductsModuleAddress, amount]
      }),
      to: usdc,
      value: 0n
    })
    const current = checkout([usdc])
    // A zero approval caps a token a free order pays nothing in.
    expect(() =>
      assertWalletCallsMatchPolicy([approve(0n)], current)
    ).not.toThrow()
    // A key made before approves positive amounts only: it stays valid.
    const positiveOnly = {
      ...current,
      calls: current.calls.map((call) =>
        approvals(current).includes(call)
          ? {
              ...call,
              parameterRules: [
                ...call.parameterRules,
                createPositiveAmountRule(32)
              ]
            }
          : call
      )
    }
    expect(() =>
      assertSliceCheckoutPolicyDescriptor(positiveOnly)
    ).not.toThrow()
    expect(() =>
      assertWalletCallsMatchPolicy([approve(0n)], positiveOnly)
    ).toThrow()
    expect(() =>
      assertWalletCallsMatchPolicy([approve(1n)], positiveOnly)
    ).not.toThrow()
    // Any other amount rule is no checkout key.
    expect(() =>
      assertSliceCheckoutPolicyDescriptor({
        ...current,
        calls: current.calls.map((call) =>
          approvals(current).includes(call)
            ? {
                ...call,
                parameterRules: [
                  ...call.parameterRules,
                  {
                    condition: "less_than_or_equal" as const,
                    offset: 32,
                    params: [pad(toHex(5n), { size: 32 })]
                  }
                ]
              }
            : call
        )
      })
    ).toThrow("unsupported authority")
  })

  test("accepts each canonical variant and rejects a mixed one", () => {
    for (const tokens of [undefined, [usdc], []] as const)
      expect(() =>
        assertSliceCheckoutPolicyDescriptor(checkout(tokens))
      ).not.toThrow()
    const mixed = checkout([usdc])
    expect(() =>
      assertSliceCheckoutPolicyDescriptor({
        ...mixed,
        calls: [...mixed.calls, ...checkout().calls.slice(-1)]
      })
    ).toThrow("unsupported authority")
  })
})
