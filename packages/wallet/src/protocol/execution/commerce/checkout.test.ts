import { describe, expect, it } from "bun:test"
import { productsModuleAbi } from "@slicekit/abi"
import {
  getProductsModuleAddress,
  supportedSliceCheckoutChainIds
} from "@slicekit/abi/deployments"
import {
  type Address,
  encodeFunctionData,
  erc20Abi,
  maxUint256,
  zeroAddress
} from "viem"
import { base } from "viem/chains"
import { createPositiveAmountRule } from "../../policy"
import {
  assertSliceCheckoutCalls,
  buildSliceCheckoutAllowanceEnvelope,
  getSliceCheckoutSpendIntent
} from "./checkout"
import { createSliceCheckoutPolicyDescriptor } from "./policies"

const buyer = "0x0000000000000000000000000000000000000001" as Address
const tokenA = "0x0000000000000000000000000000000000000002" as Address
const tokenB = "0x0000000000000000000000000000000000000003" as Address
const recipient = "0x0000000000000000000000000000000000000004" as Address
const unusedToken = "0x0000000000000000000000000000000000000005" as Address
const productsModule = getProductsModuleAddress(base.id)
const checkoutCall = {
  data: encodeFunctionData({
    abi: productsModuleAbi,
    functionName: "pay",
    args: [
      buyer,
      [
        {
          amount: 8n,
          currency: tokenA,
          data: [],
          recipient,
          slicerId: 0n
        },
        {
          amount: 5n,
          currency: tokenB,
          data: [],
          recipient,
          slicerId: 0n
        }
      ],
      []
    ]
  }),
  to: productsModule,
  value: 0n
} as const

describe("checkout allowance envelope", () => {
  const policy = createSliceCheckoutPolicyDescriptor({
    account: buyer,
    chainId: base.id,
    expiresAt: 2_000_000_000,
    startsAt: 1_900_000_000,
    tokenAddresses: [tokenA, tokenB]
  })

  it("builds deterministic aggregate approvals", () => {
    const calls = buildSliceCheckoutAllowanceEnvelope({
      chainId: base.id,
      checkoutCall,
      tokenTotals: [
        { amount: 3n, currency: tokenA },
        { amount: 5n, currency: tokenB },
        { amount: 5n, currency: tokenA }
      ]
    })

    expect(calls).toHaveLength(3)
    expect(getSliceCheckoutSpendIntent(calls, base.id, buyer)).toMatchObject({
      buyer,
      functionName: "pay",
      approvals: [
        { amount: 8n, currency: tokenA },
        { amount: 5n, currency: tokenB }
      ]
    })
    expect(() => assertSliceCheckoutCalls(calls, policy)).not.toThrow()
  })

  for (const chainId of supportedSliceCheckoutChainIds) {
    it(`recognizes canonical buy and pay calls on chain ${chainId}`, () => {
      const productsModuleAddress = getProductsModuleAddress(chainId)
      const buy = {
        data: encodeFunctionData({
          abi: productsModuleAbi,
          functionName: "buy",
          args: [
            buyer,
            [
              {
                currency: zeroAddress,
                data: { actionData: [], pricingData: [] },
                products: [{ productId: 7, quantity: 2, variantId: 3 }],
                slicerId: 9n
              }
            ],
            [],
            zeroAddress,
            zeroAddress,
            []
          ]
        }),
        to: productsModuleAddress,
        value: 10n
      } as const
      const pay = {
        data: encodeFunctionData({
          abi: productsModuleAbi,
          functionName: "pay",
          args: [
            buyer,
            [
              {
                amount: 10n,
                currency: zeroAddress,
                data: [],
                recipient,
                slicerId: 9n
              }
            ],
            []
          ]
        }),
        to: productsModuleAddress,
        value: 10n
      } as const

      expect(getSliceCheckoutSpendIntent([buy], chainId, buyer)).toMatchObject({
        buyer,
        functionName: "buy",
        nativeValue: 10n
      })
      expect(getSliceCheckoutSpendIntent([pay], chainId, buyer)).toMatchObject({
        buyer,
        functionName: "pay",
        nativeValue: 10n
      })
      expect(
        getSliceCheckoutSpendIntent([{ ...buy, to: recipient }], chainId, buyer)
      ).toBeNull()
      expect(
        getSliceCheckoutSpendIntent(
          [{ ...buy, data: "0x1234" }],
          chainId,
          buyer
        )
      ).toBeNull()
    })
  }

  it("recognizes a free order in a token with or without a zero approval", () => {
    const calls = [
      {
        data: encodeFunctionData({
          abi: erc20Abi,
          functionName: "approve",
          args: [productsModule, 0n]
        }),
        to: tokenA,
        value: 0n
      },
      {
        data: encodeFunctionData({
          abi: productsModuleAbi,
          functionName: "buy",
          args: [
            buyer,
            [
              {
                currency: tokenA,
                data: { actionData: [], pricingData: [] },
                products: [{ productId: 7, quantity: 1, variantId: 0 }],
                slicerId: 9n
              }
            ],
            [],
            zeroAddress,
            zeroAddress,
            []
          ]
        }),
        to: productsModule,
        value: 0n
      }
    ]
    expect(getSliceCheckoutSpendIntent(calls, base.id, buyer)).toMatchObject({
      approvals: [{ amount: 0n, currency: tokenA }],
      buyer,
      functionName: "buy",
      nativeValue: 0n
    })
    // Slice's checkout leaves no allowance to cap: the line names the token
    // and approves nothing in it.
    expect(
      getSliceCheckoutSpendIntent(calls.slice(1), base.id, buyer)
    ).toMatchObject({ approvals: [], functionName: "buy", nativeValue: 0n })
    // A payment that sends the token still needs its approval.
    expect(
      getSliceCheckoutSpendIntent([checkoutCall], base.id, buyer)
    ).toBeNull()
    // A checkout key signs the cap a site adds where it found one left.
    expect(() => assertSliceCheckoutCalls(calls, policy)).not.toThrow()
    // A key made before approves positive amounts only: the passkey pays.
    const positiveOnly = {
      ...policy,
      calls: policy.calls.map((call) =>
        call.target === productsModule
          ? call
          : {
              ...call,
              parameterRules: [
                ...call.parameterRules,
                createPositiveAmountRule(32)
              ]
            }
      )
    }
    expect(() => assertSliceCheckoutCalls(calls, positiveOnly)).toThrow()
  })

  it("builds a zero approval for a token the order pays nothing in", () => {
    const calls = buildSliceCheckoutAllowanceEnvelope({
      chainId: base.id,
      checkoutCall,
      tokenTotals: [
        { amount: 0n, currency: tokenA },
        { amount: 5n, currency: tokenB }
      ]
    })
    expect(getSliceCheckoutSpendIntent(calls, base.id, buyer)).toMatchObject({
      approvals: [
        { amount: 0n, currency: tokenA },
        { amount: 5n, currency: tokenB }
      ]
    })
    expect(() =>
      buildSliceCheckoutAllowanceEnvelope({
        chainId: base.id,
        checkoutCall,
        tokenTotals: [{ amount: -1n, currency: tokenA }]
      })
    ).toThrow("can't be negative")
  })

  it("rejects missing, reordered, or duplicate approvals", () => {
    const calls = buildSliceCheckoutAllowanceEnvelope({
      chainId: base.id,
      checkoutCall,
      tokenTotals: [
        { amount: 8n, currency: tokenA },
        { amount: 5n, currency: tokenB }
      ]
    })
    expect(
      getSliceCheckoutSpendIntent([calls[1], checkoutCall], base.id)
    ).toBeNull()
    expect(
      getSliceCheckoutSpendIntent([calls[1], calls[0], checkoutCall], base.id)
    ).toBeNull()
    expect(
      getSliceCheckoutSpendIntent([calls[0], calls[0], checkoutCall], base.id)
    ).toBeNull()
  })

  it("rejects unused approvals and checked-sum overflow", () => {
    const calls = buildSliceCheckoutAllowanceEnvelope({
      chainId: base.id,
      checkoutCall,
      tokenTotals: [
        { amount: 8n, currency: tokenA },
        { amount: 5n, currency: tokenB },
        { amount: 1n, currency: unusedToken }
      ]
    })
    expect(getSliceCheckoutSpendIntent(calls, base.id, buyer)).toBeNull()

    expect(() =>
      buildSliceCheckoutAllowanceEnvelope({
        chainId: base.id,
        checkoutCall,
        tokenTotals: [
          { amount: maxUint256, currency: tokenA },
          { amount: 1n, currency: tokenA }
        ]
      })
    ).toThrow()
  })

  it("rejects buyer mismatch and empty pay", () => {
    expect(
      getSliceCheckoutSpendIntent(
        buildSliceCheckoutAllowanceEnvelope({
          chainId: base.id,
          checkoutCall,
          tokenTotals: [
            { amount: 8n, currency: tokenA },
            { amount: 5n, currency: tokenB }
          ]
        }),
        base.id,
        zeroAddress
      )
    ).toBeNull()

    const wrongBuyerCall = {
      ...checkoutCall,
      data: encodeFunctionData({
        abi: productsModuleAbi,
        functionName: "pay",
        args: [zeroAddress, [], []]
      })
    }
    expect(() => assertSliceCheckoutCalls([wrongBuyerCall], policy)).toThrow()

    const emptyPay = {
      ...checkoutCall,
      data: encodeFunctionData({
        abi: productsModuleAbi,
        functionName: "pay",
        args: [buyer, [], []]
      })
    }
    expect(getSliceCheckoutSpendIntent([emptyPay], base.id, buyer)).toBeNull()
  })

  it("reuses one checkout policy across different Slice merchants", () => {
    for (const slicerId of [9n, 10n]) {
      const merchantCall = {
        ...checkoutCall,
        data: encodeFunctionData({
          abi: productsModuleAbi,
          args: [
            buyer,
            [
              {
                amount: 1n,
                currency: zeroAddress,
                data: [],
                recipient,
                slicerId
              }
            ],
            []
          ],
          functionName: "pay"
        }),
        value: 1n
      } as const

      expect(() =>
        assertSliceCheckoutCalls([merchantCall], policy)
      ).not.toThrow()
    }
  })
})
