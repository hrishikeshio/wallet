import { describe, expect, test } from "bun:test"
import { type Address, type Hex, keccak256, stringToHex } from "viem"
import {
  createSliceCheckoutPolicyDescriptor,
  createSliceStoreManagementPolicyDescriptor
} from "../execution"
import { getSliceWalletP256SignerId } from "../p256Server"
import { getWalletPermissionId } from "../policy"
import type { SliceWalletCheckoutGrant } from "../types/frame"
import type { WalletPolicyDescriptor } from "../types/policy"
import { formatSliceWalletExecutionGrantMessage } from "./messages"

// The signer frame signs these exact bytes and the API rebuilds them to verify
// the proof: any change to a signed line must fail here first.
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
  expiresAt,
  grantKind,
  permissionId: getWalletPermissionId(policy, signerId),
  policy,
  publicKey,
  signerId
})

const checkoutPolicy = createSliceCheckoutPolicyDescriptor({
  account,
  chainId,
  expiresAt,
  startsAt
})

const expectGrantMessage = (message: string, text: string, hash: Hex) => {
  expect(message).toBe(text)
  expect(keccak256(stringToHex(message))).toBe(hash)
}

describe("execution grant message", () => {
  test("signs a checkout grant's limits", () => {
    expectGrantMessage(
      formatSliceWalletExecutionGrantMessage({
        appOrigin: "https://shop.example",
        expiresAt,
        nonce,
        scopes: ["wallet_execution"],
        session: createSession({
          checkout: {
            allowanceUsdMicros: "250000000",
            coSignerAddress,
            limits: {
              dailyUsdMicros: "75000000",
              monthlyUsdMicros: "250000000"
            }
          },
          grantKind: "checkout",
          policy: checkoutPolicy
        })
      }),
      `Slice Wallet Execution Grant

Authorize this origin to use the constrained wallet permission shown above.

Version: 1
Origin: https://shop.example
Account: 0x1000000000000000000000000000000000000001
Chain ID: 8453
Grant Kind: checkout
Signer Scheme: p256
Signer ID: 0xd3a9f047ad43d7e2e4e7e491f1fe2e657a2651b6
Public Key Hash: 0x0d08d3191a4c30523fbf7976d0e394810ed6857e564a12c873cb0e1123118bca
Permission ID: 0xbb253061
Policy Hash: 0xd430ba013ecdfc45e772b95c4536510a2616c4db6a4adc39a31601897382aa22
Policy Co-signer: 0x2000000000000000000000000000000000000002
Allowance USD Micros: 250000000
Daily USD Micros: 75000000
Monthly USD Micros: 250000000
Scopes: wallet_execution
Expires At: 2026-06-27T20:26:40.000Z
Nonce: 0x3333333333333333333333333333333333333333333333333333333333333333`,
      "0x47e73d7277a6825c3c84a394db2076382f8610c6b74d7c4357f2d09997b0b431"
    )
  })

  test("signs a connection-scoped checkout grant without a daily limit", () => {
    expectGrantMessage(
      formatSliceWalletExecutionGrantMessage({
        appOrigin: "https://shop.example",
        connectionScope: "oauth:grant-1:purchases",
        expiresAt,
        nonce,
        scopes: ["wallet_execution"],
        session: createSession({
          checkout: {
            allowanceUsdMicros: "100000000",
            coSignerAddress,
            limits: { monthlyUsdMicros: "100000000" }
          },
          grantKind: "checkout",
          policy: checkoutPolicy
        })
      }),
      `Slice Wallet Execution Grant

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
Permission ID: 0xbb253061
Policy Hash: 0xd430ba013ecdfc45e772b95c4536510a2616c4db6a4adc39a31601897382aa22
Policy Co-signer: 0x2000000000000000000000000000000000000002
Allowance USD Micros: 100000000
Daily USD Micros: none
Monthly USD Micros: 100000000
Scopes: wallet_execution
Expires At: 2026-06-27T20:26:40.000Z
Nonce: 0x3333333333333333333333333333333333333333333333333333333333333333`,
      "0xe94b815bfd5a5b50f8fb2d8af78b7164ff5f8216e0654ad4d29df8b179fd1a54"
    )
  })

  test("signs a store-management grant", () => {
    expectGrantMessage(
      formatSliceWalletExecutionGrantMessage({
        appOrigin: "https://shop.example",
        expiresAt,
        nonce,
        scopes: ["store_management"],
        session: createSession({
          grantKind: "management",
          policy: createSliceStoreManagementPolicyDescriptor({
            account,
            chainId,
            expiresAt,
            startsAt
          })
        })
      }),
      `Slice Wallet Execution Grant

Authorize this origin to use the constrained wallet permission shown above.

Version: 1
Origin: https://shop.example
Account: 0x1000000000000000000000000000000000000001
Chain ID: 8453
Grant Kind: management
Signer Scheme: p256
Signer ID: 0xd3a9f047ad43d7e2e4e7e491f1fe2e657a2651b6
Public Key Hash: 0x0d08d3191a4c30523fbf7976d0e394810ed6857e564a12c873cb0e1123118bca
Permission ID: 0xa58992b2
Policy Hash: 0x81405f3d559d167348b3d2c88f8f7b5c898f7ecb6e913dd6997e6e0a71237174
Scopes: store_management
Expires At: 2026-06-27T20:26:40.000Z
Nonce: 0x3333333333333333333333333333333333333333333333333333333333333333`,
      "0xefb6f0cde377ab0e8c1e6ff9911acc87d27ce9fd22a7b68cb564113828a92f54"
    )
  })
})
