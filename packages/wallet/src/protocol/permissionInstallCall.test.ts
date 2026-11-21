import { describe, expect, it } from "bun:test"
import { createPublicClient, custom, type Hex, zeroAddress } from "viem"
import { base } from "viem/chains"
import {
  createSliceCheckoutPolicyDescriptor,
  createSliceStoreManagementPolicyDescriptor
} from "./execution/commerce/policies"
import { getSliceWalletP256SignerId } from "./p256Server"
import {
  buildSliceWalletPermissionInstallCalls,
  encodeSliceWalletCheckoutPermissionInstallCall,
  encodeSliceWalletPermissionInstallCall,
  getSliceWalletSessionCoSigner,
  isSliceWalletPermissionInstallCall
} from "./permission"
import { getWalletPermissionId } from "./policy"
import type { SliceWalletFrameSession } from "./types/frame"
import type { WalletPolicyDescriptor } from "./types/policy"

const account = "0x2222222222222222222222222222222222222222" as const
const store = "0x3333333333333333333333333333333333333333" as const
const coSigner = "0x4444444444444444444444444444444444444444" as const

const toSession = (
  policy: WalletPolicyDescriptor,
  publicKey: Hex,
  checkout?: SliceWalletFrameSession["checkout"]
): SliceWalletFrameSession => {
  const signerId = getSliceWalletP256SignerId(publicKey)
  return {
    account,
    chainId: base.id,
    ...(checkout === undefined ? {} : { checkout }),
    coSignerAddress: coSigner,
    expiresAt: policy.validUntil,
    grantKind: checkout === undefined ? "management" : "checkout",
    permissionId: getWalletPermissionId(policy, signerId),
    policy,
    publicKey,
    signerId
  }
}

const management = toSession(
  createSliceStoreManagementPolicyDescriptor({
    account,
    chainId: base.id,
    expiresAt: 2_000_000_000,
    startsAt: 1_999_996_400,
    operations: ["editProductMetadata"],
    store: { address: store, slicerId: 7n }
  }),
  `0x04${"55".repeat(64)}`
)
const checkoutPolicy = createSliceCheckoutPolicyDescriptor({
  account,
  chainId: base.id,
  expiresAt: 2_000_000_000,
  startsAt: 1_999_996_400
})
const checkout = toSession(checkoutPolicy, `0x04${"66".repeat(64)}`, {
  allowanceUsdMicros: "100000000"
})
const limitedCheckout = toSession(checkoutPolicy, `0x04${"66".repeat(64)}`, {
  limits: { currency: "USD", monthly: 100 },
  termsVersion: 1,
  termsSalt: `0x${"ab".repeat(32)}` as const
})

const undeployedClient = createPublicClient({
  chain: base,
  transport: custom({
    async request({ method }) {
      if (method === "eth_getCode") return "0x"
      throw new Error(`Unexpected RPC request: ${method}`)
    }
  })
})

describe("canonical permission install call", () => {
  it.each([
    ["management", management],
    ["checkout", checkout],
    ["checkout with limits", limitedCheckout]
  ])(
    "matches the %s install that onboarding builds",
    async (_label, session) => {
      const { calls } = await buildSliceWalletPermissionInstallCalls({
        account,
        client: undeployedClient,
        session
      })
      expect(calls).toEqual([encodeSliceWalletPermissionInstallCall(session)])
      const [install] = calls
      if (install === undefined) throw new Error("Expected an install call.")
      expect(
        isSliceWalletPermissionInstallCall({ call: install, session })
      ).toBe(true)
    }
  )

  it("keeps the checkout encoder identical and checkout-only", () => {
    expect(encodeSliceWalletCheckoutPermissionInstallCall(checkout)).toEqual(
      encodeSliceWalletPermissionInstallCall(checkout)
    )
    expect(() =>
      encodeSliceWalletCheckoutPermissionInstallCall(management)
    ).toThrow("Expected a checkout permission.")
  })

  it("rejects another key, a changed limits commitment, value and target", () => {
    const install = encodeSliceWalletPermissionInstallCall(management)
    const otherKey = toSession(management.policy, `0x04${"77".repeat(64)}`)
    expect(
      isSliceWalletPermissionInstallCall({ call: install, session: otherKey })
    ).toBe(false)
    // The terms hash is outside the four-byte permission ID, so only the full calldata binds it.
    expect(limitedCheckout.permissionId).toBe(checkout.permissionId)
    expect(
      isSliceWalletPermissionInstallCall({
        call: encodeSliceWalletPermissionInstallCall(checkout),
        session: limitedCheckout
      })
    ).toBe(false)
    expect(
      isSliceWalletPermissionInstallCall({
        call: encodeSliceWalletPermissionInstallCall(limitedCheckout),
        session: {
          ...limitedCheckout,
          checkout: {
            limits: { currency: "USD", monthly: 100 },
            termsVersion: 2,
            termsSalt: `0x${"ab".repeat(32)}` as const
          }
        }
      })
    ).toBe(false)
    expect(
      isSliceWalletPermissionInstallCall({
        call: { ...install, value: 1n },
        session: management
      })
    ).toBe(false)
    expect(
      isSliceWalletPermissionInstallCall({
        call: { ...install, to: store },
        session: management
      })
    ).toBe(false)
    expect(
      isSliceWalletPermissionInstallCall({
        call: { ...install, data: install.data.slice(0, -2) as Hex },
        session: management
      })
    ).toBe(false)
  })
})

describe("a key's co-signer", () => {
  it("is Slice's for a checkout or store-management key, and none for an app's grant", () => {
    expect(getSliceWalletSessionCoSigner(management)).toBe(coSigner)
    expect(getSliceWalletSessionCoSigner(checkout)).toBe(coSigner)
    expect(getSliceWalletSessionCoSigner({ grantKind: "generic" })).toBeNull()
  })

  it("refuses a co-signed key without one, or with the zero address, and an app's grant with one", () => {
    const { coSignerAddress: _coSignerAddress, ...withoutCoSigner } = management
    for (const session of [
      withoutCoSigner,
      { ...management, coSignerAddress: zeroAddress },
      { ...checkout, coSignerAddress: undefined }
    ]) {
      expect(() => getSliceWalletSessionCoSigner(session)).toThrow(
        "A checkout or store-management key needs Slice's co-signer."
      )
      // Nor is such a key ever installed.
      expect(() => encodeSliceWalletPermissionInstallCall(session)).toThrow(
        "needs Slice's co-signer"
      )
    }
    expect(() =>
      getSliceWalletSessionCoSigner({
        coSignerAddress: coSigner,
        grantKind: "generic"
      })
    ).toThrow("An app's grant has no co-signer.")
  })
})
