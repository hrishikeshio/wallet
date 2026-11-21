import { describe, expect, it } from "bun:test"
import { productsModuleAbi } from "@slicekit/abi"
import { getProductsModuleAddress } from "@slicekit/abi/deployments"
import {
  concat,
  decodeFunctionData,
  encodeFunctionData,
  isAddressEqual,
  pad,
  size,
  slice,
  toHex,
  zeroAddress
} from "viem"
import { sliceWalletKernelAddresses } from "../../constants"
import { kernelAccountAbi } from "../../kernel/abi"
import { encodeKernelInstallPackagesCall } from "../../kernel/permission"
import { getSliceWalletP256SignerId } from "../../p256Server"
import { encodeSliceWalletCheckoutPermissionInstallCall } from "../../permission"
import { createPositiveAmountRule, getWalletPermissionId } from "../../policy"
import type { SliceWalletFrameSession } from "../../types/frame"
import type { WalletPolicyDescriptor } from "../../types/policy"
import { hashSliceWalletCheckoutTerms } from "../checkoutLimits"
import {
  assertSliceCheckoutCalls,
  getSliceCheckoutSpendIntent
} from "./checkout"
import { createSliceCheckoutPolicyDescriptor } from "./policies"

const account = "0x0000000000000000000000000000000000000001"
const recipient = "0x0000000000000000000000000000000000000002"
const coSigner = "0x0000000000000000000000000000000000000003" as const
const publicKey = `0x04${"11".repeat(64)}` as const
const policy = createSliceCheckoutPolicyDescriptor({
  account,
  chainId: 8453,
  expiresAt: 2_000_000_000,
  startsAt: 1_900_000_000
})
const signerId = getSliceWalletP256SignerId(publicKey)
const session: SliceWalletFrameSession = {
  account,
  chainId: 8453,
  checkout: { allowanceUsdMicros: "100000000" },
  coSignerAddress: coSigner,
  expiresAt: policy.validUntil,
  grantKind: "checkout",
  permissionId: getWalletPermissionId(policy, signerId),
  policy,
  publicKey,
  signerId
}
const payment = {
  data: encodeFunctionData({
    abi: productsModuleAbi,
    functionName: "pay",
    args: [
      account,
      [
        {
          amount: 10n,
          currency: zeroAddress,
          data: [],
          recipient,
          slicerId: 0n
        }
      ],
      []
    ]
  }),
  to: getProductsModuleAddress(8453),
  value: 10n
}
const limits = { currency: "EUR", daily: 75, monthly: 250 } as const
const terms = { salt: `0x${"ab".repeat(32)}` as const, version: 4 }
const limitedSession: SliceWalletFrameSession & {
  checkout: NonNullable<SliceWalletFrameSession["checkout"]>
} = {
  ...session,
  checkout: {
    limits,
    termsVersion: 4,
    termsSalt: `0x${"ab".repeat(32)}` as const
  }
}
const install = encodeSliceWalletCheckoutPermissionInstallCall(limitedSession)

describe("checkout permission install recognition", () => {
  it("extracts the exact canonical permission together with the payment", () => {
    const intent = getSliceCheckoutSpendIntent(
      [payment, install],
      8453,
      account
    )
    expect(intent?.nativeValue).toBe(10n)
    expect(intent?.permissionInstall).toEqual({
      coSignerAddress: coSigner,
      termsHash: hashSliceWalletCheckoutTerms({ ...limits, ...terms }),
      permissionId: session.permissionId,
      policy,
      publicKey,
      signerId: session.signerId
    })
  })
  it("extracts an install that limits approvals to listed tokens", () => {
    const usdc = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" as const
    for (const tokenAddresses of [[usdc], []]) {
      const limitedPolicy = createSliceCheckoutPolicyDescriptor({
        account,
        chainId: 8453,
        expiresAt: policy.validUntil,
        startsAt: policy.validAfter,
        tokenAddresses
      })
      const tokenSession = {
        ...limitedSession,
        permissionId: getWalletPermissionId(limitedPolicy, signerId),
        policy: limitedPolicy
      }
      const intent = getSliceCheckoutSpendIntent(
        [payment, encodeSliceWalletCheckoutPermissionInstallCall(tokenSession)],
        8453,
        account
      )
      expect(intent?.permissionInstall?.permissionId).toBe(
        tokenSession.permissionId
      )
      expect(intent?.permissionInstall?.tokenAddresses).toEqual(tokenAddresses)
    }
  })
  it("extracts the install of a key made before zero approvals, as a replacement payment installs it again", () => {
    const withAmountRule = (
      rule: WalletPolicyDescriptor["calls"][number]["parameterRules"][number]
    ) => ({
      ...policy,
      calls: policy.calls.map((call) =>
        isAddressEqual(call.target, getProductsModuleAddress(8453))
          ? call
          : { ...call, parameterRules: [...call.parameterRules, rule] }
      )
    })
    const installOf = (keyPolicy: WalletPolicyDescriptor) =>
      encodeSliceWalletCheckoutPermissionInstallCall({
        ...limitedSession,
        permissionId: getWalletPermissionId(keyPolicy, signerId),
        policy: keyPolicy
      })
    const positiveOnly = withAmountRule(createPositiveAmountRule(32))
    const intent = getSliceCheckoutSpendIntent(
      [payment, installOf(positiveOnly)],
      8453,
      account
    )
    expect(intent?.permissionInstall).toMatchObject({
      permissionId: getWalletPermissionId(positiveOnly, signerId),
      policy: positiveOnly,
      signerId
    })
    // Any other amount rule is no checkout key's.
    expect(
      getSliceCheckoutSpendIntent(
        [
          payment,
          installOf(
            withAmountRule({
              condition: "less_than_or_equal",
              offset: 32,
              params: [pad(toHex(5n), { size: 32 })]
            })
          )
        ],
        8453,
        account
      )
    ).toBeNull()
  })
  it("refuses an install whose call policy is not a canonical checkout", () => {
    const mixedPolicy = createSliceCheckoutPolicyDescriptor({
      account,
      chainId: 8453,
      expiresAt: policy.validUntil,
      startsAt: policy.validAfter,
      tokenAddresses: [recipient]
    })
    // Any token and a listed one at once: neither canonical form.
    const broadened = {
      ...mixedPolicy,
      calls: [...mixedPolicy.calls, ...policy.calls.slice(-1)]
    }
    expect(
      getSliceCheckoutSpendIntent(
        [
          payment,
          encodeSliceWalletCheckoutPermissionInstallCall({
            ...limitedSession,
            permissionId: getWalletPermissionId(broadened, signerId),
            policy: broadened
          })
        ],
        8453,
        account
      )
    ).toBeNull()
  })
  it("refuses an install that does not commit to its dollar limits", () => {
    const unlimited = encodeSliceWalletCheckoutPermissionInstallCall(session)
    expect(
      getSliceCheckoutSpendIntent([payment, unlimited], 8453, account)
    ).toBeNull()
  })
  it("refuses an install whose co-signer is the zero address", () => {
    // The SDK never encodes one: a zero co-signer can never sign.
    expect(() =>
      encodeSliceWalletCheckoutPermissionInstallCall({
        ...limitedSession,
        coSignerAddress: zeroAddress
      })
    ).toThrow("needs Slice's co-signer")
    // The same install, its signer data naming the zero address.
    const decoded = decodeFunctionData({
      abi: kernelAccountAbi,
      data: install.data
    })
    if (
      decoded.functionName !== "installModule" ||
      typeof decoded.args[0] === "bigint"
    )
      throw new Error("Expected a Kernel installation package batch.")
    const zeroCoSigner = {
      ...install,
      data: encodeKernelInstallPackagesCall(
        decoded.args[0].map((install) =>
          isAddressEqual(
            install.module,
            sliceWalletKernelAddresses.cosignedSessionSigner
          )
            ? {
                ...install,
                moduleData: concat([
                  slice(install.moduleData, 0, size(install.moduleData) - 32),
                  pad(zeroAddress, { size: 32 })
                ])
              }
            : install
        )
      )
    }
    expect(zeroCoSigner.data).not.toBe(install.data)
    expect(
      getSliceCheckoutSpendIntent([payment, zeroCoSigner], 8453, account)
    ).toBeNull()
  })
  it("binds the currency, both limits and the terms' version in the exact root-signed install calldata", () => {
    const limitedInstall = install
    const intent = getSliceCheckoutSpendIntent(
      [payment, limitedInstall],
      8453,
      account
    )
    expect(intent?.permissionInstall?.termsHash).toBe(
      hashSliceWalletCheckoutTerms({ ...limits, ...terms })
    )
    expect(limitedInstall.data).not.toBe(
      encodeSliceWalletCheckoutPermissionInstallCall(session).data
    )
    expect(limitedInstall.data).not.toBe(
      encodeSliceWalletCheckoutPermissionInstallCall({
        ...limitedSession,
        checkout: {
          ...limitedSession.checkout,
          limits: { ...limits, daily: 100 }
        }
      }).data
    )
    expect(limitedInstall.data).not.toBe(
      encodeSliceWalletCheckoutPermissionInstallCall({
        ...limitedSession,
        checkout: {
          ...limitedSession.checkout,
          limits: { ...limits, currency: "USD" }
        }
      }).data
    )
    expect(limitedInstall.data).not.toBe(
      encodeSliceWalletCheckoutPermissionInstallCall({
        ...limitedSession,
        checkout: { ...limitedSession.checkout, termsVersion: 5 }
      }).data
    )
    expect(limitedInstall.data).not.toBe(
      encodeSliceWalletCheckoutPermissionInstallCall({
        ...limitedSession,
        checkout: {
          ...limitedSession.checkout,
          termsSalt: `0x${"cd".repeat(32)}`
        }
      }).data
    )
  })
  it("keeps account administration, a second install, and another buyer outside checkout", () => {
    expect(
      getSliceCheckoutSpendIntent(
        [payment, { ...install, to: recipient }],
        8453,
        account
      )
    ).toBeNull()
    expect(
      getSliceCheckoutSpendIntent([payment, install, install], 8453, account)
    ).toBeNull()
    expect(
      getSliceCheckoutSpendIntent([install, payment], 8453, account)
    ).toBeNull()
    expect(
      getSliceCheckoutSpendIntent(
        [payment, { ...install, value: 1n }],
        8453,
        account
      )
    ).toBeNull()
    expect(
      getSliceCheckoutSpendIntent(
        [
          payment,
          {
            to: account,
            data: encodeFunctionData({
              abi: kernelAccountAbi,
              functionName: "setNonce",
              args: [0n, 1n]
            }),
            value: 0n
          }
        ],
        8453,
        account
      )
    ).toBeNull()
  })
  it("does not grant existing delegated checkout keys authority to install permissions", () => {
    expect(() => assertSliceCheckoutCalls([payment, install], policy)).toThrow()
  })
})
