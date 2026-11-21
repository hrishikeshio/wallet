import { describe, expect, test } from "bun:test"
import type { Address, Hex } from "viem"
import {
  createSliceCheckoutPolicyDescriptor,
  createSliceStoreManagementPolicyDescriptor
} from "../execution"
import { getSliceWalletP256SignerId } from "../p256Server"
import { getWalletPermissionId, getWalletPolicyHash } from "../policy"
import type { SliceWalletCheckoutGrant } from "../types/frame"
import type { WalletPolicyDescriptor } from "../types/policy"
import { formatSliceWalletExecutionGrantMessage } from "./messages"

// The signer frame signs these exact bytes and the API rebuilds them to verify
// the proof: any change to a signed line must fail here first. The permission
// lines hash policies built from @slicekit/abi's contract addresses, so they
// come from the policy rather than a copy of those addresses.
const account = "0x1000000000000000000000000000000000000001" as Address
const coSignerAddress = "0x2000000000000000000000000000000000000002" as Address
// The P-256 generator point: a valid uncompressed public key.
const publicKey =
  "0x046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5" as Hex
const nonce = `0x${"33".repeat(32)}` as Hex
const chainId = 8453
const startsAt = 1_780_000_000
const expiresAt = 1_782_592_000
const signerId = getSliceWalletP256SignerId(publicKey)

const createSession = ({
  checkout,
  grantKind,
  policy
}: {
  checkout?: SliceWalletCheckoutGrant
  grantKind: "checkout" | "management"
  policy: WalletPolicyDescriptor
}) => ({
  account,
  chainId,
  ...(checkout === undefined ? {} : { checkout }),
  coSignerAddress,
  expiresAt,
  grantKind,
  permissionId: getWalletPermissionId(policy, signerId),
  policy,
  publicKey,
  signerId
})

const permissionLines = (policy: WalletPolicyDescriptor) =>
  `Permission ID: ${getWalletPermissionId(policy, signerId)}
Policy Hash: ${getWalletPolicyHash(policy)}`

const checkoutPolicy = createSliceCheckoutPolicyDescriptor({
  account,
  chainId,
  expiresAt,
  startsAt
})

const storeManagementPolicy = createSliceStoreManagementPolicyDescriptor({
  account,
  chainId,
  expiresAt,
  startsAt
})

describe("execution grant message", () => {
  test("signs a checkout grant's limits", () => {
    expect(
      formatSliceWalletExecutionGrantMessage({
        appOrigin: "https://shop.example",
        expiresAt,
        nonce,
        scopes: ["wallet_execution"],
        session: createSession({
          checkout: {
            limits: { currency: "EUR", daily: 75, monthly: 250 },
            termsVersion: 3,
            termsSalt: `0x${"ab".repeat(32)}` as const
          },
          grantKind: "checkout",
          policy: checkoutPolicy
        })
      })
    ).toBe(`Slice Wallet Execution Grant

Authorize this origin to use the constrained wallet permission shown above.

Version: 1
Origin: https://shop.example
Account: 0x1000000000000000000000000000000000000001
Chain ID: 8453
Grant Kind: checkout
Signer Scheme: p256
Signer ID: 0xd3a9f047ad43d7e2e4e7e491f1fe2e657a2651b6
Public Key Hash: 0x0d08d3191a4c30523fbf7976d0e394810ed6857e564a12c873cb0e1123118bca
${permissionLines(checkoutPolicy)}
Policy Co-signer: 0x2000000000000000000000000000000000000002
Limits Currency: EUR
Daily Limit: 75
Monthly Limit: 250
Terms Version: 3
Terms Salt: 0xabababababababababababababababababababababababababababababababab
Scopes: wallet_execution
Expires At: 2026-06-27T20:26:40.000Z
Nonce: 0x3333333333333333333333333333333333333333333333333333333333333333`)
  })

  test("signs a key made under the account's held terms by their version and hash, with no amounts", () => {
    const termsHash = `0x${"cd".repeat(32)}` as const
    const session = createSession({
      checkout: { termsHash, termsVersion: 4 },
      grantKind: "checkout",
      policy: checkoutPolicy
    })
    expect(
      formatSliceWalletExecutionGrantMessage({
        appOrigin: "https://shop.example",
        expiresAt,
        nonce,
        scopes: ["wallet_execution"],
        session
      })
    ).toBe(`Slice Wallet Execution Grant

Authorize this origin to use the constrained wallet permission shown above.

Version: 1
Origin: https://shop.example
Account: 0x1000000000000000000000000000000000000001
Chain ID: 8453
Grant Kind: checkout
Signer Scheme: p256
Signer ID: 0xd3a9f047ad43d7e2e4e7e491f1fe2e657a2651b6
Public Key Hash: 0x0d08d3191a4c30523fbf7976d0e394810ed6857e564a12c873cb0e1123118bca
${permissionLines(checkoutPolicy)}
Policy Co-signer: 0x2000000000000000000000000000000000000002
Terms Version: 4
Terms Hash: 0xcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd
Scopes: wallet_execution
Expires At: 2026-06-27T20:26:40.000Z
Nonce: 0x3333333333333333333333333333333333333333333333333333333333333333`)
    // A commitment names its version.
    expect(() =>
      formatSliceWalletExecutionGrantMessage({
        appOrigin: "https://shop.example",
        expiresAt,
        nonce,
        scopes: ["wallet_execution"],
        session: { ...session, checkout: { termsHash } }
      })
    ).toThrow("metadata is incomplete")
  })

  test("signs a connection-scoped checkout grant without a daily limit", () => {
    expect(
      formatSliceWalletExecutionGrantMessage({
        appOrigin: "https://shop.example",
        connectionScope: "oauth:grant-1:purchases",
        expiresAt,
        nonce,
        scopes: ["wallet_execution"],
        session: createSession({
          checkout: {
            limits: { currency: "USD", monthly: 100 },
            termsVersion: 1,
            termsSalt: `0x${"ab".repeat(32)}` as const
          },
          grantKind: "checkout",
          policy: checkoutPolicy
        })
      })
    ).toBe(`Slice Wallet Execution Grant

Authorize this origin to use the constrained wallet permission shown above.

Version: 1
Origin: https://shop.example
Connection Scope: oauth:grant-1:purchases
Account: 0x1000000000000000000000000000000000000001
Chain ID: 8453
Grant Kind: checkout
Signer Scheme: p256
Signer ID: 0xd3a9f047ad43d7e2e4e7e491f1fe2e657a2651b6
Public Key Hash: 0x0d08d3191a4c30523fbf7976d0e394810ed6857e564a12c873cb0e1123118bca
${permissionLines(checkoutPolicy)}
Policy Co-signer: 0x2000000000000000000000000000000000000002
Limits Currency: USD
Daily Limit: none
Monthly Limit: 100
Terms Version: 1
Terms Salt: 0xabababababababababababababababababababababababababababababababab
Scopes: wallet_execution
Expires At: 2026-06-27T20:26:40.000Z
Nonce: 0x3333333333333333333333333333333333333333333333333333333333333333`)
  })

  test("signs a store-management grant with the co-signer that approves its operations", () => {
    const session = createSession({
      grantKind: "management",
      policy: storeManagementPolicy
    })
    expect(
      formatSliceWalletExecutionGrantMessage({
        appOrigin: "https://shop.example",
        expiresAt,
        nonce,
        scopes: ["store_management"],
        session
      })
    ).toBe(`Slice Wallet Execution Grant

Authorize this origin to use the constrained wallet permission shown above.

Version: 1
Origin: https://shop.example
Account: 0x1000000000000000000000000000000000000001
Chain ID: 8453
Grant Kind: management
Signer Scheme: p256
Signer ID: 0xd3a9f047ad43d7e2e4e7e491f1fe2e657a2651b6
Public Key Hash: 0x0d08d3191a4c30523fbf7976d0e394810ed6857e564a12c873cb0e1123118bca
${permissionLines(storeManagementPolicy)}
Policy Co-signer: 0x2000000000000000000000000000000000000002
Scopes: store_management
Expires At: 2026-06-27T20:26:40.000Z
Nonce: 0x3333333333333333333333333333333333333333333333333333333333333333`)
    // A store-management key is never signed for without Slice's co-signer.
    const { coSignerAddress: _coSignerAddress, ...withoutCoSigner } = session
    expect(() =>
      formatSliceWalletExecutionGrantMessage({
        appOrigin: "https://shop.example",
        expiresAt,
        nonce,
        scopes: ["store_management"],
        session: withoutCoSigner
      })
    ).toThrow("needs Slice's co-signer")
  })
})
