import { describe, expect, test } from "bun:test"
import { maxUint256, zeroAddress } from "viem"
import {
  hashSliceWalletAppPermissionRegistration,
  hashSliceWalletAppPermissionRequest,
  normalizeSliceWalletAppOrigin,
  parseSliceWalletAppPermissionIdentity,
  parseSliceWalletAppPermissionRecord
} from "./appPermission"
import { getSliceWalletP256SignerId } from "./p256Server"
import {
  getWalletPermissionId,
  getWalletPolicyHash,
  serializeWalletPolicyDescriptor
} from "./policy"
import type {
  SliceWalletAppPermissionIdentity,
  SliceWalletAppPermissionJsonValue
} from "./types/appPermission"

const account = "0x1000000000000000000000000000000000000001" as const
const recipient = "0x2000000000000000000000000000000000000002" as const
const publicKey = `0x04${"11".repeat(64)}` as const
const signerAddress = getSliceWalletP256SignerId(publicKey)
const policyDescriptor = {
  account,
  calls: [
    {
      parameterRules: [],
      selector: "0x00000000" as const,
      target: recipient,
      valueLimit: maxUint256
    }
  ],
  chainId: 8453,
  feeLimit: { allowance: 10n ** 15n, periodSec: 604_800 },
  grantKind: "generic" as const,
  rateLimit: { count: 1, intervalSec: 3_600 },
  spendingLimits: [
    { allowance: 10n ** 16n, periodSec: 86_400, token: zeroAddress }
  ],
  validAfter: 1_800_000_000,
  validUntil: 1_800_003_600,
  version: 1 as const
}
const identity: SliceWalletAppPermissionIdentity = {
  accountAddress: account,
  accountIndex: 0,
  appOrigin: "https://xn--bcher-kva.example",
  chainId: 8453,
  permissionId: getWalletPermissionId(policyDescriptor, signerAddress),
  policy: {
    ...serializeWalletPolicyDescriptor(policyDescriptor),
    feeLimit: { allowance: "1000000000000000", periodSec: 604_800 },
    grantKind: "generic",
    spendingLimits: [
      { allowance: "10000000000000000", periodSec: 86_400, token: zeroAddress }
    ]
  },
  policyHash: getWalletPolicyHash(policyDescriptor),
  signerAddress,
  signerPublicKey: publicKey
}

describe("Slice wallet app-permission contract", () => {
  test("normalizes origins and recomputes every derived identity field", () => {
    expect(normalizeSliceWalletAppOrigin("https://bücher.example")).toBe(
      "https://xn--bcher-kva.example"
    )
    expect(
      parseSliceWalletAppPermissionIdentity(
        JSON.parse(
          JSON.stringify(identity)
        ) as SliceWalletAppPermissionJsonValue
      )
    ).toEqual(identity)

    expect(() =>
      parseSliceWalletAppPermissionIdentity({
        ...identity,
        permissionId: "0x00000000"
      } as SliceWalletAppPermissionJsonValue)
    ).toThrow("derived identity")
    expect(() =>
      parseSliceWalletAppPermissionIdentity({
        ...identity,
        displayOrigin: identity.appOrigin
      } as SliceWalletAppPermissionJsonValue)
    ).toThrow("unknown or missing")
    // The registry's record names every limit; one that drops them isn't a
    // permission's description.
    const { spendingLimits: _, ...withoutLimits } = identity.policy
    expect(() =>
      parseSliceWalletAppPermissionIdentity({
        ...identity,
        policy: withoutLimits
      } as SliceWalletAppPermissionJsonValue)
    ).toThrow()
    expect(
      parseSliceWalletAppPermissionRecord({
        ...identity,
        activatedAt: null,
        createdAt: new Date(policyDescriptor.validAfter * 1_000).toISOString(),
        enableNonce: "0",
        expiresAt: new Date(policyDescriptor.validUntil * 1_000).toISOString(),
        id: "12345678-1234-1234-1234-123456789abc",
        revocationUserOperationHash: null,
        revokedAt: null,
        spending: null,
        status: "authorized"
      })
    ).toMatchObject({ ...identity, status: "authorized" })
  })

  test("binds registration authorization to canonical requests", () => {
    const requestHash = hashSliceWalletAppPermissionRequest(identity)
    const registration = {
      ...identity,
      action: "register" as const,
      challenge: `0x${"22".repeat(32)}` as const,
      challengeExpiresAt: 1_800_000_120,
      requestHash
    }
    expect(hashSliceWalletAppPermissionRegistration(registration)).not.toBe(
      requestHash
    )
    expect(() =>
      hashSliceWalletAppPermissionRegistration({
        ...registration,
        requestHash: `0x${"00".repeat(32)}`
      })
    ).toThrow("request hash does not match")
  })
})
