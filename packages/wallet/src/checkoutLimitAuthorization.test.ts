import { describe, expect, it } from "bun:test"
import { P256, PublicKey, WebAuthnP256 } from "ox"
import {
  createPublicClient,
  custom,
  encodeFunctionResult,
  type Hex,
  hashTypedData
} from "viem"
import { base } from "viem/chains"
import { encodeSliceWalletWebAuthnAssertion } from "./p256"
import { verifySliceWalletPermissionAuthorization } from "./protocol/authorization"
import { createSliceCheckoutPolicyDescriptor } from "./protocol/execution/commerce/policies"
import { prepareSliceWalletExecutionGrant } from "./protocol/execution/grant"
import { getSliceWalletP256SignerId } from "./protocol/p256Server"
import { buildSliceWalletPermissionEnableTypedData } from "./protocol/permission"
import { sliceWalletWeightedValidatorAbi } from "./protocol/weightedRoot"

describe("checkout limit enable authorization", () => {
  it("binds both complete limit values while the permission id stays unchanged", async () => {
    const account = "0x1111111111111111111111111111111111111111" as const
    const privateKey = P256.randomPrivateKey()
    const rootPublicKey = PublicKey.toHex(P256.getPublicKey({ privateKey }))
    const rootCredential = {
      credentialIdHash: `0x${"22".repeat(32)}` as Hex,
      publicKey: rootPublicKey
    }
    const client = createPublicClient({
      chain: base,
      transport: custom({
        request: async ({ method }) => {
          if (method === "eth_getCode") return "0x6080604052"
          // WeightedValidator's root: the root passkey alone.
          if (method === "eth_call")
            return encodeFunctionResult({
              abi: sliceWalletWeightedValidatorAbi,
              functionName: "weightedStorage",
              result: [1, 1, getSliceWalletP256SignerId(rootPublicKey)]
            })
          throw new Error(`Unexpected method ${method}`)
        }
      })
    })
    const session = prepareSliceWalletExecutionGrant({
      account,
      appOrigin: "https://shop.example",
      chainId: base.id,
      checkout: {
        allowanceUsdMicros: "25000000",
        coSignerAddress: "0x3333333333333333333333333333333333333333",
        limits: { dailyUsdMicros: "25000000", monthlyUsdMicros: "100000000" }
      },
      expiresAt: 2_000_000_000,
      grantKind: "checkout",
      nonce: `0x${"44".repeat(32)}`,
      policy: createSliceCheckoutPolicyDescriptor({
        account,
        chainId: base.id,
        expiresAt: 2_000_000_000
      }),
      publicKey: PublicKey.toHex(
        P256.getPublicKey({ privateKey: P256.randomPrivateKey() })
      )
    }).session
    const typedData = await buildSliceWalletPermissionEnableTypedData({
      address: account,
      client,
      enableNonce: 0n,
      session
    })
    const origin = "https://id.slice.so"
    const { metadata, payload } = WebAuthnP256.getSignPayload({
      challenge: hashTypedData(typedData),
      origin,
      rpId: "id.slice.so",
      userVerification: "required"
    })
    const signature = P256.sign({ hash: true, payload, privateKey })
    const enableSignature = encodeSliceWalletWebAuthnAssertion({
      authenticatorData: metadata.authenticatorData,
      clientDataJSON: metadata.clientDataJSON,
      r: signature.r,
      responseTypeLocation: BigInt(
        metadata.typeIndex ??
          metadata.clientDataJSON.indexOf('"type":"webauthn.get"')
      ),
      s: signature.s,
      usePrecompiled: false
    })
    const verify = (candidate: typeof session) =>
      verifySliceWalletPermissionAuthorization({
        account,
        accountIndex: 0,
        chainId: base.id,
        client,
        enableNonce: "0",
        enableSignature,
        idOrigin: origin,
        rootCredential,
        session: candidate
      })
    expect(await verify(session)).toBe(true)
    const checkout = session.checkout
    if (checkout?.limits === undefined) throw new Error("Missing signed limits")
    for (const limits of [
      { ...checkout.limits, dailyUsdMicros: "25000001" },
      { ...checkout.limits, monthlyUsdMicros: "100000001" }
    ]) {
      const changed = { ...session, checkout: { ...checkout, limits } }
      expect(changed.permissionId).toBe(session.permissionId)
      expect(await verify(changed)).toBe(false)
    }
  })
})
