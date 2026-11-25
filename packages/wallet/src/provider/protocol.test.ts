import { describe, expect, test } from "bun:test"
import {
  type Address,
  encodeFunctionData,
  type Hex,
  isAddressEqual,
  numberToHex,
  pad
} from "viem"
import {
  assertWalletCallsMatchPolicy,
  sliceWalletGrantLatestEndSec,
  sliceWalletPermit2Address
} from "../protocol/index"
import type { SliceWalletProviderValue } from "../types"
import { SliceWalletProviderRpcError } from "./errors"
import {
  getSliceWalletGrantLimits,
  parseSliceWalletGrantPermissions,
  parseSliceWalletSendCalls,
  parseSliceWalletTransaction
} from "./protocol"

const account = "0x0000000000000000000000000000000000000001" as Address
const recipient = "0x0000000000000000000000000000000000000002" as Address
// Base's USDC, one of the tokens Slice ID approves for now.
const token = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913" as Address
const unlistedToken = "0x0000000000000000000000000000000000000003" as Address
const chainId = 8453
const now = 1_800_000_000

const asProviderValue = (value: SliceWalletProviderValue) => value

describe("portable wallet provider protocol", () => {
  test("accepts standard EOA transaction hints without forwarding them", () => {
    expect(
      parseSliceWalletTransaction([
        {
          chainId: "0x2105",
          data: "0x1234",
          from: account,
          gas: "0x5208",
          gasPrice: "0x3b9aca00",
          maxFeePerGas: "0x77359400",
          maxPriorityFeePerGas: "0x3b9aca00",
          nonce: "0x7",
          to: recipient,
          type: "0x2",
          value: "0x1"
        }
      ])
    ).toEqual({
      call: { data: "0x1234", to: recipient, value: 1n },
      chainId,
      from: account
    })
  })

  test("preserves the transaction chain binding while dropping EOA-only hints", () => {
    expect(
      parseSliceWalletTransaction([
        { chainId: "0xa", from: account, to: recipient }
      ]).chainId
    ).toBe(10)
    expect(() =>
      parseSliceWalletTransaction([
        {
          chainId: "0x20000000000000",
          from: account,
          to: recipient
        }
      ])
    ).toThrow("chainId is too large")
  })

  test("maps supported generic templates to exact on-chain rules", () => {
    const parsed = parseSliceWalletGrantPermissions({
      account,
      chainId,
      now,
      params: asProviderValue([
        {
          expiry: now + 3600,
          permissions: [
            {
              data: {
                recipient,
                template: "native-transfer"
              },
              required: false,
              type: "slice-call"
            },
            {
              data: {
                recipient,
                template: "erc20-transfer",
                token
              },
              type: "slice-call"
            },
            {
              data: {
                spender: recipient,
                template: "permit2-allowance",
                token
              },
              type: "slice-call"
            }
          ],
          rateLimit: { count: 10, intervalSec: 3600 },
          spendingLimits: [
            { amount: "unlimited", token: "native" },
            { amount: "0x1312d00", period: "day", token }
          ]
        }
      ])
    })

    expect(parsed.policy.grantKind).toBe("generic")
    expect(parsed.policy.rateLimit).toEqual({ count: 10, intervalSec: 3600 })
    expect(parsed.rateLimit).toEqual({ count: 10, intervalSec: 3600 })
    // The allowance installs two rules: approving Permit2 on the token, and
    // the spender's Permit2 allowance, whose expiry can't pass the grant's.
    expect(parsed.policy.calls).toHaveLength(4)
    expect(
      parsed.policy.calls.find(({ target }) =>
        isAddressEqual(target, sliceWalletPermit2Address)
      )?.parameterRules
    ).toEqual([
      { condition: "equal", offset: 0, params: [pad(token, { size: 32 })] },
      {
        condition: "equal",
        offset: 32,
        params: [pad(recipient, { size: 32 })]
      },
      {
        condition: "less_than_or_equal",
        offset: 96,
        params: [numberToHex(now + 3600, { size: 32 })]
      }
    ])
    expect(parsed.permissions[0]).not.toHaveProperty("required")
    // One limit per token: ETH unlimited (out of the hook), USDC 20 a day.
    expect(parsed.policy.spendingLimits).toEqual([
      { allowance: 20_000_000n, periodSec: 86_400, token }
    ])
    expect(parsed.spendingLimits).toEqual([
      { amount: "unlimited", token: "native" },
      { amount: "0x1312d00", period: "day", token }
    ])
    // No paymaster named and the setting unset: the account pays, up to
    // Base's 0.001 ETH a week.
    expect(parsed.policy.feeLimit).toEqual({
      allowance: 1_000_000_000_000_000n,
      periodSec: 604_800
    })
    expect(parsed.feeLimit).toEqual({
      amount: "0x38d7ea4c68000",
      period: "week"
    })
    const transfer = {
      inputs: [
        { name: "to", type: "address" },
        { name: "amount", type: "uint256" }
      ],
      name: "transfer",
      outputs: [{ name: "", type: "bool" }],
      stateMutability: "nonpayable",
      type: "function"
    } as const
    const allowedCalls = [
      { data: "0x" as Hex, to: recipient, value: 10n ** 24n },
      {
        data: encodeFunctionData({
          abi: [transfer],
          args: [recipient, 10n ** 30n],
          functionName: "transfer"
        }),
        to: token,
        value: 0n
      }
    ]
    // The rules name recipients; amounts are the hook's, per period.
    for (const call of allowedCalls) {
      expect(() =>
        assertWalletCallsMatchPolicy([call], parsed.policy)
      ).not.toThrow()
    }
    expect(() =>
      assertWalletCallsMatchPolicy(allowedCalls, parsed.policy)
    ).not.toThrow()
  })

  test("takes a week, the app's paymaster, and no rate limit; the account's setting decides who else pays", () => {
    const parse = (
      input: { [key: string]: SliceWalletProviderValue },
      networkFees: { allowance: string; periodSec: number } | null = null
    ) =>
      parseSliceWalletGrantPermissions({
        account,
        chainId,
        networkFees,
        now,
        params: [
          {
            expiry: now + 3600,
            permissions: [
              {
                data: { recipient, template: "native-transfer" },
                type: "slice-call"
              }
            ],
            ...input
          }
        ]
      })
    const weekly = parse({
      feeLimit: { sponsor: account },
      spendingLimits: [
        { amount: "0xde0b6b3a7640000", period: "week", token: "native" }
      ]
    })
    expect(weekly.policy.spendingLimits).toEqual([
      {
        allowance: 10n ** 18n,
        periodSec: 604_800,
        token: "0x0000000000000000000000000000000000000000"
      }
    ])
    // The app's paymaster pays first; the account what it doesn't.
    expect(weekly.policy.feeLimit).toEqual({
      allowance: 10n ** 15n,
      periodSec: 604_800,
      sponsor: account.toLowerCase() as Address
    })
    expect(weekly.feeLimit).toEqual({
      amount: "0x38d7ea4c68000",
      period: "week",
      sponsor: account
    })
    expect(weekly.policy.rateLimit).toBeUndefined()
    expect(weekly).not.toHaveProperty("rateLimit")

    // The account's own allowance and period.
    expect(
      parse(
        { spendingLimits: [{ amount: "unlimited", token: "native" }] },
        { allowance: "2000000000000000", periodSec: 86_400 }
      ).feeLimit
    ).toEqual({ amount: "0x71afd498d0000", period: "day" })
    // With an allowance of zero the app's paymaster pays everything, and an
    // app without one can't be granted.
    const none = { allowance: "0", periodSec: 604_800 }
    const sponsored = parse(
      {
        feeLimit: { sponsor: account },
        spendingLimits: [{ amount: "unlimited", token: "native" }]
      },
      none
    )
    expect(sponsored.policy.feeLimit).toEqual({
      sponsor: account.toLowerCase() as Address
    })
    expect(sponsored.feeLimit).toEqual({ sponsor: account })
    // Read back as a stored grant, it stays the app's paymaster alone.
    expect(
      parseSliceWalletGrantPermissions({
        account,
        chainId,
        granted: true,
        now,
        params: [
          {
            expiry: now + 3600,
            permissions: sponsored.permissions,
            ...getSliceWalletGrantLimits(
              sponsored.permissions,
              sponsored.policy
            )
          }
        ]
      }).policy
    ).toEqual(sponsored.policy)
    expect(() =>
      parse(
        { spendingLimits: [{ amount: "unlimited", token: "native" }] },
        none
      )
    ).toThrow("settings don't let apps spend its ETH")

    for (const [input, message] of [
      [{ spendingLimits: [] }, "needs a spending limit"],
      [
        {
          spendingLimits: [
            { amount: "unlimited", token: "native" },
            { amount: "unlimited", token: "native" }
          ]
        },
        "once"
      ],
      [
        {
          spendingLimits: [{ amount: "0x1", period: "month", token: "native" }]
        },
        "a day or a week"
      ],
      [
        { spendingLimits: [{ amount: "0x0", period: "day", token: "native" }] },
        "greater than zero"
      ],
      [
        {
          spendingLimits: [
            { amount: "unlimited", period: "day", token: "native" }
          ]
        },
        "unknown field"
      ],
      [
        {
          // An app names its paymaster, never an amount.
          feeLimit: { amount: "0x38d7ea4c68000", period: "week" },
          spendingLimits: [{ amount: "unlimited", token: "native" }]
        },
        "unknown field"
      ],
      [
        {
          feeLimit: { sponsor: account, amount: "0x1" },
          spendingLimits: [{ amount: "unlimited", token: "native" }]
        },
        "unknown field"
      ]
    ] as const) {
      expect(() => parse(input)).toThrow(message)
    }
    // A limit for a token no permission names is left out with the
    // permission that named it.
    expect(
      parse({
        spendingLimits: [
          { amount: "unlimited", token: "native" },
          { amount: "0x1", period: "day", token }
        ]
      }).spendingLimits
    ).toEqual([{ amount: "unlimited", token: "native" }])
  })

  test("reads a stored grant's limits back as the app asked for them", () => {
    const request = {
      expiry: now + 3600,
      feeLimit: { sponsor: account },
      permissions: [
        {
          data: { recipient, template: "native-transfer" },
          type: "slice-call"
        },
        {
          data: { recipient, template: "erc20-transfer", token },
          type: "slice-call"
        },
        {
          data: { spender: recipient, template: "permit2-allowance", token },
          type: "slice-call"
        }
      ],
      rateLimit: { count: 3, intervalSec: 600 },
      spendingLimits: [
        { amount: "unlimited", token: "native" },
        { amount: "0x1312d00", period: "week", token }
      ]
    } as const
    const parsed = parseSliceWalletGrantPermissions({
      account,
      chainId,
      now,
      params: [request]
    })
    // One limit per token, in the order the permissions name them.
    expect(
      getSliceWalletGrantLimits(parsed.permissions, parsed.policy)
    ).toEqual({
      feeLimit: { amount: "0x38d7ea4c68000", period: "week", sponsor: account },
      rateLimit: { count: 3, intervalSec: 600 },
      spendingLimits: [
        { amount: "unlimited", token: "native" },
        { amount: "0x1312d00", period: "week", token }
      ]
    })
    // Parsing what it reads back gives the same description.
    const reparsed = parseSliceWalletGrantPermissions({
      account,
      chainId,
      granted: true,
      now,
      params: [
        {
          expiry: request.expiry,
          permissions: parsed.permissions,
          ...getSliceWalletGrantLimits(parsed.permissions, parsed.policy)
        }
      ]
    })
    expect(reparsed.policy).toEqual(parsed.policy)
    // The default fee limit reads back as the amount it is.
    const defaulted = parseSliceWalletGrantPermissions({
      account,
      chainId,
      now,
      params: [
        {
          expiry: request.expiry,
          permissions: [request.permissions[0]],
          spendingLimits: [{ amount: "unlimited", token: "native" }]
        }
      ]
    })
    expect(
      getSliceWalletGrantLimits(defaulted.permissions, defaulted.policy)
    ).toEqual({
      feeLimit: { amount: "0x38d7ea4c68000", period: "week" },
      spendingLimits: [{ amount: "unlimited", token: "native" }]
    })
  })

  test("refuses pulls from other wallets, and takes any token", () => {
    const parse = (data: { [key: string]: SliceWalletProviderValue }) =>
      parseSliceWalletGrantPermissions({
        account,
        chainId,
        now,
        params: [
          {
            expiry: now + 3600,
            permissions: [{ data, type: "slice-call" }],
            spendingLimits: [
              {
                amount: "unlimited",
                token: typeof data.token === "string" ? data.token : "native"
              }
            ]
          }
        ]
      })
    expect(() =>
      parse({ account, recipient, template: "erc20-transfer-from", token })
    ).toThrow("Unsupported wallet permission template")
    // Slice ID's consent decides which tokens it approves.
    expect(
      parse({ recipient, template: "erc20-transfer", token: unlistedToken })
        .policy.calls[0]?.target
    ).toBe(unlistedToken)
    // The old per-call maximum is no longer a field of the templates.
    expect(() =>
      parse({ maximumValue: "0x1", recipient, template: "native-transfer" })
    ).toThrow("unknown field")
  })

  test("rejects parent-provided signers and opaque required permissions", () => {
    const request = {
      account,
      chainId,
      now
    }
    expect(() =>
      parseSliceWalletGrantPermissions({
        ...request,
        params: asProviderValue([
          {
            expiry: now + 3600,
            permissions: [],
            signer: { data: account, type: "address" },
            spendingLimits: []
          }
        ])
      })
    ).toThrow("isolated frame")
    expect(() =>
      parseSliceWalletGrantPermissions({
        ...request,
        params: asProviderValue([
          {
            expiry: now + 3600,
            permissions: [
              {
                data: { target: token },
                required: true,
                type: "contract-call"
              }
            ],
            spendingLimits: []
          }
        ])
      })
    ).toThrow("Unsupported wallet permission type")
  })

  test("skips unsupported optional permissions", () => {
    const parsed = parseSliceWalletGrantPermissions({
      account,
      chainId,
      now,
      params: asProviderValue([
        {
          expiry: now + 3600,
          permissions: [
            {
              data: { target: token },
              required: false,
              type: "contract-call"
            },
            {
              data: {
                recipient,
                template: "native-transfer"
              },
              type: "slice-call"
            }
          ],
          spendingLimits: [{ amount: "unlimited", token: "native" }]
        }
      ])
    })

    expect(parsed.permissions).toHaveLength(1)
    expect(parsed.permissions[0]?.data).toMatchObject({
      template: "native-transfer"
    })
  })

  test("enforces canonical generic grant ceilings at the provider boundary", () => {
    const permission = {
      data: {
        recipient,
        template: "native-transfer"
      },
      type: "slice-call"
    } as const
    const parse = (
      permissions: SliceWalletProviderValue[],
      expiry = now + 3_600,
      rateLimit: SliceWalletProviderValue = { count: 1, intervalSec: 60 }
    ) =>
      parseSliceWalletGrantPermissions({
        account,
        chainId,
        now,
        params: [
          {
            expiry,
            permissions,
            rateLimit,
            spendingLimits: [{ amount: "unlimited", token: "native" }]
          }
        ]
      })

    // A grant may last past 30 days, up to the end of year 9999.
    expect(() => parse([permission], now + 365 * 24 * 60 * 60)).not.toThrow()
    expect(() =>
      parse([permission], sliceWalletGrantLatestEndSec)
    ).not.toThrow()
    expect(() => parse([permission], sliceWalletGrantLatestEndSec + 1)).toThrow(
      "no later than year 9999"
    )
    expect(() => parse(Array.from({ length: 17 }, () => permission))).toThrow(
      "between 1 and 16"
    )
    expect(() =>
      parse([permission], now + 3_600, { count: 101, intervalSec: 60 })
    ).toThrow("count 1 to 100")
    expect(() =>
      parse([permission], now + 3_600, { count: 1, intervalSec: 3_601 })
    ).toThrow("fit within the grant's lifetime")
    expect(() =>
      parse([
        {
          ...permission,
          data: { ...permission.data, unexpected: true }
        }
      ])
    ).toThrow("unknown field")
  })

  test("validates 5792 chain, sender, and required capabilities", () => {
    const baseRequest = {
      account,
      chainId,
      params: asProviderValue([
        {
          atomicRequired: true,
          calls: [{ to: recipient, value: "0x1" }],
          chainId: numberToHex(chainId),
          from: account,
          version: "2.0.0"
        }
      ]),
      paymasterAvailable: false
    }
    expect(parseSliceWalletSendCalls(baseRequest).calls).toEqual([
      { data: "0x", to: recipient, value: 1n }
    ])

    expect(
      parseSliceWalletSendCalls({
        ...baseRequest,
        params: asProviderValue([
          {
            atomicRequired: true,
            calls: [{ to: recipient }],
            chainId: "0xa",
            version: "2.0.0"
          }
        ]),
        supportedChainIds: [chainId, 10]
      }).chainId
    ).toBe(10)

    try {
      parseSliceWalletSendCalls({
        ...baseRequest,
        params: asProviderValue([
          {
            atomicRequired: true,
            calls: [{ to: recipient }],
            capabilities: { paymasterService: {} },
            chainId: numberToHex(chainId),
            version: "2.0.0"
          }
        ])
      })
      throw new Error("Expected required capability rejection.")
    } catch (error) {
      expect(error).toBeInstanceOf(SliceWalletProviderRpcError)
      expect((error as SliceWalletProviderRpcError).code).toBe(5700)
    }
  })

  test("requires a 5792 chain id and canonicalizes request-scoped paymaster context", () => {
    const parsed = parseSliceWalletSendCalls({
      account,
      chainId,
      params: asProviderValue([
        {
          atomicRequired: true,
          calls: [{ to: recipient }],
          capabilities: {
            paymasterService: {
              context: {
                policy: { version: 1, id: "checkout" },
                tags: ["portable", "buyer"]
              },
              url: "https://paymaster.example"
            }
          },
          chainId: numberToHex(chainId),
          version: "2.0.0"
        }
      ]),
      paymasterAvailable: false
    })

    expect(parsed.paymasterService).toMatchObject({
      context: {
        canonicalJson:
          '{"policy":{"id":"checkout","version":1},"tags":["portable","buyer"]}',
        value: {
          policy: { id: "checkout", version: 1 },
          tags: ["portable", "buyer"]
        }
      },
      url: "https://paymaster.example/"
    })
    expect(Object.isFrozen(parsed.paymasterService?.context?.value)).toBe(true)

    expect(() =>
      parseSliceWalletSendCalls({
        account,
        chainId,
        params: asProviderValue([
          {
            atomicRequired: true,
            calls: [{ to: recipient }],
            version: "2.0.0"
          }
        ]),
        paymasterAvailable: false
      })
    ).toThrow("missing a required field")

    expect(() =>
      parseSliceWalletSendCalls({
        account,
        chainId,
        params: asProviderValue([
          {
            atomicRequired: true,
            calls: [{ to: recipient }],
            chainId: numberToHex(chainId),
            version: "1.0.0"
          }
        ]),
        paymasterAvailable: false
      })
    ).toThrow("wallet_sendCalls 2.0.0")

    try {
      parseSliceWalletSendCalls({
        account,
        chainId,
        params: asProviderValue([
          {
            atomicRequired: true,
            calls: [{ to: recipient }],
            chainId: "0x89",
            version: "2.0.0"
          }
        ]),
        paymasterAvailable: false,
        supportedChainIds: [chainId, 10]
      })
      throw new Error("Expected unsupported chain rejection.")
    } catch (error) {
      expect(error).toBeInstanceOf(SliceWalletProviderRpcError)
      expect((error as SliceWalletProviderRpcError).code).toBe(5710)
    }
  })

  test("rejects request-scoped paymasters on individual calls", () => {
    expect(() =>
      parseSliceWalletSendCalls({
        account,
        chainId,
        params: asProviderValue([
          {
            atomicRequired: true,
            calls: [
              {
                capabilities: {
                  paymasterService: {
                    url: "https://paymaster.example"
                  }
                },
                to: recipient
              }
            ],
            chainId: numberToHex(chainId),
            version: "2.0.0"
          }
        ]),
        paymasterAvailable: false
      })
    ).toThrow("Unsupported required wallet capability: paymasterService")
  })

  test("enforces the final EIP-5792 call-id byte limit", () => {
    const request = (id: string) =>
      parseSliceWalletSendCalls({
        account,
        chainId,
        params: asProviderValue([
          {
            atomicRequired: true,
            calls: [{ to: recipient }],
            chainId: numberToHex(chainId),
            id,
            version: "2.0.0"
          }
        ]),
        paymasterAvailable: false
      })

    expect(request("a".repeat(4_096)).id).toHaveLength(4_096)
    expect(() => request("a".repeat(4_097))).toThrow(
      "Call id must contain between 1 and 4096"
    )
    expect(() => request("💳".repeat(1_025))).toThrow(
      "Call id must contain between 1 and 4096"
    )
  })

  test("reads an approval's spender and token, without an amount", () => {
    const parsed = parseSliceWalletGrantPermissions({
      account,
      chainId,
      now,
      params: asProviderValue([
        {
          expiry: now + 60,
          permissions: [
            {
              data: {
                spender: recipient,
                template: "permit2-allowance",
                token
              },
              type: "slice-call"
            }
          ],
          spendingLimits: [{ amount: "0x64", period: "week", token }]
        }
      ])
    })
    expect(parsed.permissions[0]?.data).toEqual({
      spender: recipient,
      template: "permit2-allowance",
      token
    })
    expect(parsed.policy.spendingLimits).toEqual([
      { allowance: 100n, periodSec: 604_800, token }
    ])
  })
})
