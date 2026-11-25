import { describe, expect, mock, test } from "bun:test"
import type { Address, Hex } from "viem"
import {
  createSliceWalletPermissionRequest,
  erc20TransferPermission,
  getPermissions,
  grantPermissions,
  nativeTransferPermission,
  permit2AllowancePermission,
  SliceWalletPermissionUnsupportedWalletError,
  sliceWalletPermissionActions
} from "./permissions"
import type {
  SliceWalletEip1193Provider,
  SliceWalletPermissionGrant,
  SliceWalletProviderValue
} from "./types"

const account = "0x1000000000000000000000000000000000000001" as Address
const recipient = "0x2000000000000000000000000000000000000002" as Address
// Base's USDC, one of the tokens Slice ID approves for now.
const token = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913" as Address
const now = 1_800_000_000

const permissionRequest = createSliceWalletPermissionRequest(
  {
    expiry: now + 3_600,
    feeLimit: { amount: 1_000_000_000_000_000n },
    rateLimit: { count: 2, intervalSec: 300 },
    rules: [
      nativeTransferPermission({ recipient }),
      erc20TransferPermission({
        recipient,
        token
      }),
      permit2AllowancePermission({
        spender: recipient,
        token
      })
    ],
    spendingLimits: [
      { amount: "unlimited", token: "native" },
      { amount: 20_000_000n, period: "day", token }
    ]
  },
  now
)

const grant: SliceWalletPermissionGrant = {
  account,
  chainId: 8453,
  createdAt: now,
  expiresAt: now + 3_600,
  feeLimit: { amount: "0x38d7ea4c68000" },
  permissionId: "0x12345678",
  permissions: permissionRequest.permissions,
  rateLimit: { count: 2, intervalSec: 300 },
  spendingLimits: permissionRequest.spendingLimits,
  version: "1"
}

const capabilities = {
  "0x2105": {
    slicePermissions: {
      supportedTemplates: [
        "native-transfer",
        "erc20-transfer",
        "permit2-allowance"
      ],
      version: "1"
    }
  }
} as const

const createProvider = (supportsPermissions = true) => {
  const request = mock(
    async ({
      method
    }: Parameters<
      Pick<SliceWalletEip1193Provider, "request">["request"]
    >[0]) => {
      let result: SliceWalletProviderValue | undefined
      if (method === "eth_accounts") result = [account]
      else if (method === "eth_chainId") result = "0x2105"
      else if (method === "wallet_getCapabilities") {
        result = supportsPermissions ? capabilities : { "0x2105": {} }
      } else if (method === "wallet_getSessionPermissions") result = [grant]
      else if (method === "wallet_grantPermissions") result = grant
      return result
    }
  )
  return {
    provider: { request } satisfies Pick<SliceWalletEip1193Provider, "request">,
    request
  }
}

describe("published Slice permission SDK", () => {
  test("builds canonical wire permissions from domain values", () => {
    expect(permissionRequest).toEqual({
      expiry: now + 3_600,
      feeLimit: { amount: "0x38d7ea4c68000" },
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
      rateLimit: { count: 2, intervalSec: 300 },
      spendingLimits: [
        { amount: "unlimited", token: "native" },
        { amount: "0x1312d00", period: "day", token }
      ]
    } as const)
    // Without a fee limit or rate limit the request carries neither; the
    // wallet applies its default fee limit.
    expect(
      createSliceWalletPermissionRequest(
        {
          expiry: now + 3_600,
          rules: [nativeTransferPermission({ recipient })],
          spendingLimits: [
            { amount: 10n ** 16n, period: "week", token: "native" }
          ]
        },
        now
      )
    ).toEqual({
      expiry: now + 3_600,
      permissions: [
        { data: { recipient, template: "native-transfer" }, type: "slice-call" }
      ],
      spendingLimits: [
        { amount: "0x2386f26fc10000", period: "week", token: "native" }
      ]
    })
    expect(
      createSliceWalletPermissionRequest(
        {
          expiry: now + 3_600,
          feeLimit: { sponsor: recipient },
          rules: [nativeTransferPermission({ recipient })],
          spendingLimits: [{ amount: "unlimited", token: "native" }]
        },
        now
      ).feeLimit
    ).toEqual({ sponsor: recipient })
    expect(() =>
      createSliceWalletPermissionRequest(
        {
          expiry: now + 3_600,
          rateLimit: { count: 101, intervalSec: 300 },
          rules: [nativeTransferPermission({ recipient })],
          spendingLimits: [{ amount: "unlimited", token: "native" }]
        },
        now
      )
    ).toThrow(
      // A total for the grant's whole life, not operations over a period.
      "Rate limit must use a count of 1 to 100 operations in total and an interval of 60 seconds up to the grant lifetime."
    )
    expect(() =>
      createSliceWalletPermissionRequest(
        {
          expiry: now + 3_600,
          feeLimit: { amount: 0n },
          rules: [nativeTransferPermission({ recipient })],
          spendingLimits: [{ amount: "unlimited", token: "native" }]
        },
        now
      )
    ).toThrow("Fee limit must be more than zero")
  })

  test("discovers support before using lifecycle methods", async () => {
    const { provider, request } = createProvider()
    await expect(
      grantPermissions(provider, permissionRequest)
    ).resolves.toEqual(grant)
    await expect(getPermissions(provider)).resolves.toEqual([grant])
    expect(request).toHaveBeenCalledWith({
      method: "wallet_grantPermissions",
      params: [permissionRequest]
    })

    const unsupported = createProvider(false).provider
    await expect(getPermissions(unsupported)).rejects.toBeInstanceOf(
      SliceWalletPermissionUnsupportedWalletError
    )
    const missingMethod = {
      request: mock(async ({ method }) => {
        if (method === "eth_accounts") return [account]
        if (method === "eth_chainId") return "0x2105"
        throw new Error("Method not found")
      })
    } satisfies Pick<SliceWalletEip1193Provider, "request">
    await expect(getPermissions(missingMethod)).rejects.toBeInstanceOf(
      SliceWalletPermissionUnsupportedWalletError
    )
  })

  test("exposes the same lifecycle through a Viem client extension", async () => {
    const { provider } = createProvider()
    const actions = sliceWalletPermissionActions(provider as never)
    await expect(actions.getPermissions()).resolves.toEqual([grant])
    await expect(actions.rotatePermission("0x12345678" as Hex)).rejects.toThrow(
      "Slice permission grant must be an object"
    )
  })
})
