import { describe, expect, it } from "bun:test"
import {
  type Address,
  encodeAbiParameters,
  encodeFunctionData,
  encodePacked,
  erc20Abi,
  keccak256,
  maxUint128,
  maxUint256,
  pad,
  parseAbi,
  toFunctionSelector,
  zeroAddress
} from "viem"
import {
  sliceWalletKernelAddresses,
  sliceWalletPermit2Address
} from "./constants"
import {
  assertWalletCallsMatchPolicy,
  createErc20TransferCallRule,
  createNativeTransferCallRule,
  createPermit2AllowanceCallRules,
  deserializeWalletPolicyDescriptor,
  encodeWalletPolicyDescriptor,
  exceedsSliceWalletNetworkFeeLimit,
  getSliceWalletGrantFeeLimit,
  getWalletPermissionId,
  getWalletPermissionValidAfter,
  getWalletPolicyHash,
  normalizeWalletPolicyDescriptor,
  parseSerializedWalletPolicyDescriptor,
  serializeWalletPolicyDescriptor,
  toWalletPermissionHook,
  toWalletPermissionPolicies,
  walletPolicyWildcardTarget
} from "./policy"
import type { WalletPolicyDescriptor, WalletPolicyJsonValue } from "./types"

const account = "0x1000000000000000000000000000000000000001" as Address
const recipient = "0x2000000000000000000000000000000000000002" as Address
const otherRecipient = "0x3000000000000000000000000000000000000003" as Address
// Base's USDC, one of the tokens Slice ID approves for now.
const token = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913" as Address
const unlistedToken = "0x4000000000000000000000000000000000000004" as Address
const spender = "0x5000000000000000000000000000000000000005" as Address
const signer = "0x6000000000000000000000000000000000000006" as Address
const sponsor = "0x7000000000000000000000000000000000000007" as Address

const descriptor = (
  calls: WalletPolicyDescriptor["calls"]
): WalletPolicyDescriptor => ({
  account,
  calls,
  chainId: 8453,
  feeLimit: { allowance: 10n ** 15n, periodSec: 604_800 },
  grantKind: "generic",
  rateLimit: { count: 1, intervalSec: 60 },
  spendingLimits: [],
  validAfter: 100,
  validUntil: 200,
  version: 1
})

/** A key Slice co-signs carries no spending or fee limits. */
const unlimited = (
  kind: "checkout" | "management",
  calls: WalletPolicyDescriptor["calls"]
): WalletPolicyDescriptor => {
  const {
    feeLimit: _fee,
    spendingLimits: _spending,
    ...rest
  } = descriptor(calls)
  return { ...rest, grantKind: kind }
}

const transfer = createErc20TransferCallRule({ recipient, token })
// Approving Permit2 on the token, and the spender's Permit2 allowance, which
// ends with the grant (descriptor's validUntil).
const allowance = createPermit2AllowanceCallRules({
  spender,
  token,
  validUntil: 200
})
const permit2Abi = parseAbi([
  "function approve(address token, address spender, uint160 amount, uint48 expiration)"
])
const native = createNativeTransferCallRule({ recipient })

describe("normalized wallet policies", () => {
  it("rejects a call rule ScopedCallPolicy would store outside the account's associated storage", () => {
    const parameterRule = transfer.parameterRules[0]
    if (parameterRule === undefined) throw new Error("Missing transfer rule.")
    const boundaryCall = {
      ...transfer,
      parameterRules: Array.from({ length: 20 }, (_, offset) => ({
        ...parameterRule,
        offset: offset * 32
      }))
    }
    const policy = unlimited("checkout", [boundaryCall])
    expect(toWalletPermissionPolicies(policy)).toHaveLength(3)
    expect(() =>
      toWalletPermissionPolicies({
        ...policy,
        calls: [
          {
            ...boundaryCall,
            parameterRules: [...boundaryCall.parameterRules, parameterRule]
          }
        ]
      })
    ).toThrow("associated-storage limit")
  })

  it("allows for block timestamp lag when activating a permission", () => {
    expect(getWalletPermissionValidAfter(1_000_000)).toBe(700)
    expect(getWalletPermissionValidAfter(100_000)).toBe(0)
  })

  it("encodes deterministically and maps to Kernel v4 policies", () => {
    const first = descriptor([transfer, ...allowance])
    const second = descriptor([...allowance, transfer])

    expect(encodeWalletPolicyDescriptor(first)).toBe(
      encodeWalletPolicyDescriptor(second)
    )
    expect(getWalletPermissionId(first, signer)).toBe(
      getWalletPermissionId(second, signer)
    )
    expect(
      getWalletPermissionId(first, "0x7000000000000000000000000000000000000007")
    ).not.toBe(getWalletPermissionId(first, signer))
    // Each chain lists its own USDC; ETH names the same token everywhere.
    const nativeOnly = descriptor([native])
    expect(
      getWalletPermissionId({ ...nativeOnly, chainId: 10 }, signer)
    ).not.toBe(getWalletPermissionId(nativeOnly, signer))
    // A permission may name any token: Slice ID's consent decides which it
    // approves.
    expect(getWalletPermissionId({ ...first, chainId: 10 }, signer)).not.toBe(
      getWalletPermissionId(first, signer)
    )

    const policies = toWalletPermissionPolicies(first)
    expect(policies.map((policy) => policy.kind)).toEqual([
      "call",
      "timestamp",
      "rate-limit",
      "gas",
      "deny-signature"
    ])
    // The rate limit is optional: without one, RateLimitPolicy isn't
    // installed.
    const { rateLimit: _, ...withoutRate } = first
    expect(
      toWalletPermissionPolicies(withoutRate).map((policy) => policy.kind)
    ).toEqual(["call", "timestamp", "gas", "deny-signature"])
  })

  it("gives RateLimitPolicy a budget for the grant's whole life: its interval, its total and the grant's start", () => {
    // What an app's `{ count, intervalSec }` becomes on chain. The policy
    // lowers the count and moves the start on by one interval at each
    // operation, and resets neither: `count` operations in total, the k-th
    // valid after start + (k - 1) * interval. Never `count` a period.
    const policy = toWalletPermissionPolicies({
      ...descriptor([native]),
      rateLimit: { count: 5, intervalSec: 600 },
      validAfter: 1_000,
      validUntil: 4_600
    }).find(({ kind }) => kind === "rate-limit")
    expect(policy?.data).toBe(
      encodePacked(["uint48", "uint48", "uint48"], [600, 5, 1_000])
    )
  })

  it("names what a call reaches, never how much it moves", () => {
    const policy = descriptor([native, transfer, ...allowance])
    // No per-call maximum: amounts are the hook's, per period, across a
    // whole batch.
    expect(native.valueLimit).toBe(maxUint256)
    expect(transfer.parameterRules).toEqual([
      { condition: "equal", offset: 0, params: [pad(recipient, { size: 32 })] }
    ])
    const allowedCalls = [
      { to: recipient, value: 10n ** 30n },
      {
        data: encodeFunctionData({
          abi: erc20Abi,
          functionName: "transfer",
          args: [recipient, maxUint256]
        }),
        to: token
      },
      {
        data: encodeFunctionData({
          abi: erc20Abi,
          functionName: "approve",
          args: [sliceWalletPermit2Address, maxUint256]
        }),
        to: token
      },
      {
        data: encodeFunctionData({
          abi: permit2Abi,
          functionName: "approve",
          args: [token, spender, 2n ** 160n - 1n, 200]
        }),
        to: sliceWalletPermit2Address
      }
    ] as const
    for (const call of allowedCalls) {
      expect(() => assertWalletCallsMatchPolicy([call], policy)).not.toThrow()
    }
    expect(() =>
      assertWalletCallsMatchPolicy(allowedCalls, policy)
    ).not.toThrow()

    expect(() =>
      assertWalletCallsMatchPolicy(
        [
          {
            data: encodeFunctionData({
              abi: erc20Abi,
              functionName: "transfer",
              args: [otherRecipient, 1n]
            }),
            to: token
          }
        ],
        policy
      )
    ).toThrow("parameter")
    expect(() =>
      assertWalletCallsMatchPolicy(
        [
          {
            data: encodeFunctionData({
              abi: erc20Abi,
              functionName: "approve",
              args: [otherRecipient, 1n]
            }),
            to: token
          }
        ],
        policy
      )
    ).toThrow("parameter")
    // Another spender, or an allowance that outlasts the grant.
    for (const args of [
      [token, otherRecipient, 1n, 200],
      [token, spender, 1n, 201]
    ] as const)
      expect(() =>
        assertWalletCallsMatchPolicy(
          [
            {
              data: encodeFunctionData({
                abi: permit2Abi,
                functionName: "approve",
                args
              }),
              to: sliceWalletPermit2Address
            }
          ],
          policy
        )
      ).toThrow("parameter")
    expect(() =>
      assertWalletCallsMatchPolicy(
        [
          {
            data: encodeFunctionData({
              abi: erc20Abi,
              functionName: "transferFrom",
              args: [account, recipient, 1n]
            }),
            to: token
          }
        ],
        policy
      )
    ).toThrow("not present")
  })

  it("lets a spender take a token only through a Permit2 allowance that ends with the grant", () => {
    // A plain approval of the spender.
    expect(() =>
      encodeWalletPolicyDescriptor(
        descriptor([
          {
            ...transfer,
            selector: toFunctionSelector("approve(address,uint256)"),
            parameterRules: [
              {
                condition: "equal",
                offset: 0,
                params: [pad(spender, { size: 32 })]
              }
            ]
          }
        ])
      )
    ).toThrow("non-canonical")
    const [permit2Approval, permit2Allowance] = allowance
    if (permit2Approval === undefined || permit2Allowance === undefined)
      throw new Error("Missing Permit2 rules.")
    // Approving Permit2 for less than the largest amount, which every Permit2
    // spender relies on: a rule that allows it, and a call that tries.
    expect(() =>
      encodeWalletPolicyDescriptor(
        descriptor([
          {
            ...permit2Approval,
            parameterRules: permit2Approval.parameterRules.slice(0, 1)
          },
          permit2Allowance
        ])
      )
    ).toThrow("non-canonical")
    for (const amount of [0n, 5n])
      expect(() =>
        assertWalletCallsMatchPolicy(
          [
            {
              data: encodeFunctionData({
                abi: erc20Abi,
                functionName: "approve",
                args: [sliceWalletPermit2Address, amount]
              }),
              to: token
            }
          ],
          descriptor(allowance)
        )
      ).toThrow("parameter")
    // One that may outlast the grant, or names no expiry at all.
    for (const parameterRules of [
      permit2Allowance.parameterRules.map((rule) =>
        rule.offset === 96
          ? { ...rule, params: [pad("0xc9", { size: 32 })] }
          : rule
      ),
      permit2Allowance.parameterRules.filter((rule) => rule.offset !== 96)
    ])
      expect(() =>
        encodeWalletPolicyDescriptor(
          descriptor([{ ...permit2Allowance, parameterRules }])
        )
      ).toThrow("end with the grant")
  })

  it("refuses per-call maximums and pulls in an app's rules", () => {
    const withMaximum = {
      ...transfer,
      parameterRules: [
        ...transfer.parameterRules,
        {
          condition: "less_than_or_equal" as const,
          offset: 32,
          params: [pad("0x64", { size: 32 })]
        }
      ]
    }
    expect(() =>
      encodeWalletPolicyDescriptor(descriptor([withMaximum]))
    ).toThrow("non-canonical")
    expect(() =>
      encodeWalletPolicyDescriptor(
        descriptor([{ ...native, valueLimit: 10n ** 16n }])
      )
    ).toThrow("non-canonical")
    expect(() =>
      encodeWalletPolicyDescriptor(
        descriptor([
          {
            parameterRules: [
              {
                condition: "equal",
                offset: 0,
                params: [pad(account, { size: 32 })]
              }
            ],
            selector: toFunctionSelector(
              "transferFrom(address,address,uint256)"
            ),
            target: token,
            valueLimit: 0n
          }
        ])
      )
    ).toThrow("non-canonical")
  })

  it("names any token, each limited at most once", () => {
    expect(
      normalizeWalletPolicyDescriptor(
        descriptor([
          createErc20TransferCallRule({ recipient, token: unlistedToken })
        ])
      ).calls[0]?.target
    ).toBe(unlistedToken)
    const limit = { allowance: 20_000_000n, periodSec: 86_400, token }
    const invalid: WalletPolicyDescriptor["spendingLimits"][] = [
      // A token no rule names.
      [{ ...limit, token: zeroAddress }],
      [limit, limit],
      [{ ...limit, periodSec: 3_600 }],
      [{ ...limit, periodSec: 30 * 86_400 }],
      [{ ...limit, allowance: 0n }]
    ]
    for (const spendingLimits of invalid) {
      expect(() =>
        encodeWalletPolicyDescriptor({
          ...descriptor([transfer]),
          spendingLimits
        })
      ).toThrow("Spending limits name each limited token")
    }
    const { feeLimit: _, ...withoutFee } = descriptor([transfer])
    expect(() => encodeWalletPolicyDescriptor(withoutFee)).toThrow(
      "requires its spending and fee limits"
    )
    expect(() =>
      encodeWalletPolicyDescriptor({
        ...descriptor([transfer]),
        feeLimit: { allowance: maxUint128 + 1n, periodSec: 604_800 }
      })
    ).toThrow("fee allowance")
    expect(() =>
      encodeWalletPolicyDescriptor({
        ...descriptor([transfer]),
        feeLimit: { sponsor: zeroAddress }
      })
    ).toThrow("paymaster address")
    expect(() =>
      encodeWalletPolicyDescriptor({
        ...unlimited("checkout", [transfer]),
        spendingLimits: []
      })
    ).toThrow("Only app permissions carry spending and fee limits")
  })

  it("covers every limit in the permission id", () => {
    const base: WalletPolicyDescriptor = {
      ...descriptor([native, transfer]),
      spendingLimits: [
        { allowance: 20_000_000n, periodSec: 86_400, token },
        { allowance: 10n ** 16n, periodSec: 604_800, token: zeroAddress }
      ]
    }
    const id = getWalletPermissionId(base, signer)
    const [usdc, eth] = base.spendingLimits ?? []
    if (usdc === undefined || eth === undefined) throw new Error("No limits.")
    const variants: WalletPolicyDescriptor[] = [
      { ...base, spendingLimits: [{ ...usdc, allowance: 20_000_001n }, eth] },
      { ...base, spendingLimits: [{ ...usdc, periodSec: 604_800 }, eth] },
      // The same limits, ETH left unlimited.
      { ...base, spendingLimits: [usdc] },
      { ...base, feeLimit: { allowance: 10n ** 15n + 1n, periodSec: 604_800 } },
      { ...base, feeLimit: { sponsor } }
    ]
    const ids = variants.map((variant) =>
      getWalletPermissionId(variant, signer)
    )
    expect(new Set([id, ...ids]).size).toBe(variants.length + 1)
    // Order doesn't matter: limits are sorted by token.
    expect(
      getWalletPermissionId({ ...base, spendingLimits: [eth, usdc] }, signer)
    ).toBe(id)
  })

  it("keeps a checkout or store-management key's encoding, and so its id", () => {
    // The encoding these keys were installed under, before app limits.
    const policy = unlimited("checkout", [native])
    const previous = encodeAbiParameters(
      [
        { name: "version", type: "uint8" },
        { name: "chainId", type: "uint256" },
        { name: "account", type: "address" },
        { name: "grantKind", type: "uint8" },
        { name: "validAfter", type: "uint48" },
        { name: "validUntil", type: "uint48" },
        {
          components: [
            { name: "callType", type: "bytes1" },
            { name: "target", type: "address" },
            { name: "selector", type: "bytes4" },
            { name: "valueLimit", type: "uint256" },
            {
              components: [
                { name: "condition", type: "uint8" },
                { name: "offset", type: "uint64" },
                { name: "params", type: "bytes32[]" }
              ],
              name: "rules",
              type: "tuple[]"
            }
          ],
          name: "calls",
          type: "tuple[]"
        },
        { name: "rateInterval", type: "uint48" },
        { name: "rateCount", type: "uint48" }
      ],
      [
        1,
        8453n,
        account.toLowerCase() as Address,
        0,
        100,
        200,
        [
          {
            callType: "0x00",
            rules: [],
            selector: "0x00000000",
            target: recipient,
            valueLimit: maxUint256
          }
        ],
        60,
        1
      ]
    )
    expect(encodeWalletPolicyDescriptor(policy)).toBe(previous)
    expect(getWalletPolicyHash(policy)).toBe(keccak256(previous))
    expect(
      toWalletPermissionPolicies(policy).map((entry) => entry.kind)
    ).toEqual(["call", "timestamp", "rate-limit"])
    expect(toWalletPermissionHook(policy)).toBeUndefined()
  })

  it("installs GasPolicy as the grant's fees say", () => {
    const gas = (policy: WalletPolicyDescriptor) =>
      toWalletPermissionPolicies(policy).find(({ kind }) => kind === "gas")
    const parameters = [
      { type: "uint128" },
      { type: "bool" },
      { type: "address" },
      { type: "uint48" }
    ] as const
    expect(gas(descriptor([native]))).toEqual({
      address: sliceWalletKernelAddresses.gasPolicy,
      // The account pays what no paymaster does, up to its allowance a week.
      data: encodeAbiParameters(parameters, [
        10n ** 15n,
        false,
        zeroAddress,
        604_800
      ]),
      kind: "gas"
    })
    expect(gas({ ...descriptor([native]), feeLimit: { sponsor } })).toEqual({
      address: sliceWalletKernelAddresses.gasPolicy,
      // The sponsor's paymaster on every operation, with no budget to run
      // out.
      data: encodeAbiParameters(parameters, [
        maxUint128,
        true,
        sponsor.toLowerCase() as Address,
        0
      ]),
      kind: "gas"
    })
    // The account's setting decides who else pays. Unset: up to 0.001 ETH
    // a week on a rollup and 0.005 ETH on Ethereum, after the app's
    // paymaster.
    for (const chainId of [8453, 10, 42161]) {
      expect(
        getSliceWalletGrantFeeLimit({ chainId, networkFees: null })
      ).toEqual({ allowance: 1_000_000_000_000_000n, periodSec: 604_800 })
    }
    expect(
      getSliceWalletGrantFeeLimit({ chainId: 1, networkFees: null, sponsor })
    ).toEqual({
      allowance: 5_000_000_000_000_000n,
      periodSec: 604_800,
      sponsor
    })
    // Its own allowance and period, on every chain.
    const daily = { allowance: "2000000000000000", periodSec: 86_400 }
    for (const chainId of [1, 8453])
      expect(
        getSliceWalletGrantFeeLimit({ chainId, networkFees: daily, sponsor })
      ).toEqual({
        allowance: 2_000_000_000_000_000n,
        periodSec: 86_400,
        sponsor
      })
    // Past Slice's limit, a week's worth compared with the smallest
    // chain's: only the account itself may set it.
    expect(exceedsSliceWalletNetworkFeeLimit(null)).toBe(false)
    for (const [allowance, periodSec, exceeds] of [
      ["0", 86_400, false],
      ["1000000000000000", 604_800, false],
      ["1000000000000001", 604_800, true],
      // A day's counts seven times over.
      ["142857142857142", 86_400, false],
      ["142857142857143", 86_400, true]
    ] as const)
      expect(exceedsSliceWalletNetworkFeeLimit({ allowance, periodSec })).toBe(
        exceeds
      )
    // Zero: the app's paymaster alone, or no one.
    const none = { allowance: "0", periodSec: 604_800 }
    expect(
      getSliceWalletGrantFeeLimit({ chainId: 1, networkFees: none, sponsor })
    ).toEqual({ sponsor })
    expect(
      getSliceWalletGrantFeeLimit({ chainId: 1, networkFees: none })
    ).toBeNull()
  })

  it("installs SpendingLimitHook with the limited tokens only", () => {
    const policy: WalletPolicyDescriptor = {
      ...descriptor([native, transfer, ...allowance]),
      spendingLimits: [
        { allowance: 20_000_000n, periodSec: 86_400, token },
        { allowance: 10n ** 16n, periodSec: 604_800, token: zeroAddress }
      ]
    }
    expect(toWalletPermissionHook(policy)).toEqual({
      address: sliceWalletKernelAddresses.spendingLimitHook,
      data: encodeAbiParameters(
        [
          {
            components: [
              { name: "token", type: "address" },
              { name: "allowance", type: "uint256" },
              { name: "period", type: "uint48" }
            ],
            type: "tuple[]"
          }
        ],
        [
          [
            { allowance: 10n ** 16n, period: 604_800, token: zeroAddress },
            { allowance: 20_000_000n, period: 86_400, token }
          ]
        ]
      )
    })
    // USDC alone limited: ETH is left out of the hook, which skips it.
    expect(
      toWalletPermissionHook({
        ...policy,
        spendingLimits: [{ allowance: 1n, periodSec: 86_400, token }]
      })
    ).toEqual({
      address: sliceWalletKernelAddresses.spendingLimitHook,
      data: encodeAbiParameters(
        [
          {
            components: [
              { name: "token", type: "address" },
              { name: "allowance", type: "uint256" },
              { name: "period", type: "uint48" }
            ],
            type: "tuple[]"
          }
        ],
        [[{ allowance: 1n, period: 86_400, token }]]
      )
    })
    // Every token unlimited: no hook, which would refuse an empty list.
    expect(toWalletPermissionHook(descriptor([native, transfer]))).toBe(
      undefined
    )
    expect(toWalletPermissionHook(unlimited("management", [transfer]))).toEqual(
      {
        address: sliceWalletKernelAddresses.slicerRegistryHook,
        data: "0x"
      }
    )
  })

  it("round-trips limits through their JSON form", () => {
    const policy: WalletPolicyDescriptor = {
      ...descriptor([native, transfer]),
      feeLimit: { sponsor },
      spendingLimits: [{ allowance: 20_000_000n, periodSec: 86_400, token }]
    }
    const serialized = serializeWalletPolicyDescriptor(policy)
    expect(serialized.feeLimit).toEqual({
      sponsor: sponsor.toLowerCase() as Address
    })
    expect(serialized.spendingLimits).toEqual([
      { allowance: "20000000", periodSec: 86_400, token }
    ])
    const json = JSON.parse(JSON.stringify(serialized)) as WalletPolicyJsonValue
    expect(
      getWalletPolicyHash(parseSerializedWalletPolicyDescriptor(json))
    ).toBe(getWalletPolicyHash(policy))
    expect(
      getWalletPolicyHash(
        deserializeWalletPolicyDescriptor({
          ...serialized,
          feeLimit: { allowance: "1000", periodSec: 604_800 }
        })
      )
    ).toBe(
      getWalletPolicyHash({
        ...policy,
        feeLimit: { allowance: 1_000n, periodSec: 604_800 }
      })
    )
  })

  it("rejects duplicate rules and invalid validity windows", () => {
    expect(() =>
      encodeWalletPolicyDescriptor(descriptor([transfer, transfer]))
    ).toThrow("duplicate")
    expect(() =>
      encodeWalletPolicyDescriptor({
        ...descriptor([transfer]),
        validAfter: 200,
        validUntil: 200
      })
    ).toThrow("validity")
  })

  it("rejects wildcard targets in generic permissions", () => {
    expect(() =>
      encodeWalletPolicyDescriptor(
        descriptor([
          createErc20TransferCallRule({
            recipient,
            token: zeroAddress
          })
        ])
      )
    ).toThrow("wildcard target")
  })

  it("prefers exact-target rules over management wildcard rules", () => {
    const transferSelector = toFunctionSelector("transfer(address,uint256)")
    const policy: WalletPolicyDescriptor = {
      ...unlimited("management", [
        transfer,
        {
          parameterRules: [],
          selector: transferSelector,
          target: walletPolicyWildcardTarget,
          valueLimit: 0n
        }
      ]),
      rateLimit: undefined
    }
    const call = (target: Address, to: Address) => ({
      data: encodeFunctionData({
        abi: erc20Abi,
        functionName: "transfer",
        args: [to, 1n]
      }),
      to: target
    })

    expect(() =>
      assertWalletCallsMatchPolicy(
        [call(otherRecipient, otherRecipient)],
        policy
      )
    ).not.toThrow()
    expect(() =>
      assertWalletCallsMatchPolicy([call(token, otherRecipient)], policy)
    ).toThrow("parameter")
  })

  it("rejects unsafe wildcard native and value-bearing rules", () => {
    expect(() =>
      encodeWalletPolicyDescriptor(
        descriptor([
          {
            parameterRules: [],
            selector: "0x00000000",
            target: zeroAddress,
            valueLimit: 0n
          }
        ])
      )
    ).toThrow("native transfers")
    expect(() =>
      encodeWalletPolicyDescriptor(
        descriptor([
          {
            parameterRules: [],
            selector: toFunctionSelector("transfer(address,uint256)"),
            target: zeroAddress,
            valueLimit: 1n
          }
        ])
      )
    ).toThrow("zero value")
  })
})
