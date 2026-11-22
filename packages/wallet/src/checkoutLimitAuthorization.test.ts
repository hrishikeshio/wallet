import { describe, expect, it } from "bun:test"
import { weightedValidatorAbi } from "@slicekit/abi/wallet"
import { P256, PublicKey, WebAuthnP256 } from "ox"
import {
  createPublicClient,
  custom,
  decodeFunctionData,
  encodeFunctionResult,
  type Hex,
  hashTypedData,
  isAddressEqual,
  multicall3Abi,
  zeroAddress
} from "viem"
import { base } from "viem/chains"
import { verifySliceWalletPermissionAuthorization } from "./protocol/authorization"
import { sliceWalletKernelAddresses } from "./protocol/constants"
import { createSliceCheckoutPolicyDescriptor } from "./protocol/execution/commerce/policies"
import { prepareSliceWalletExecutionGrant } from "./protocol/execution/grant"
import { kernelRootAbi } from "./protocol/kernel/abi"
import { getKernelValidatorValidationId } from "./protocol/kernel/permissionState"
import { getSliceWalletP256SignerId } from "./protocol/p256Server"
import { buildSliceWalletPermissionEnableTypedData } from "./protocol/permission"
import {
  encodeSliceWalletPasskeyApproval,
  getSliceWalletRootApprovalHash,
  getSliceWalletRootInstallHash
} from "./protocol/weightedRoot"

describe("checkout limit enable authorization", () => {
  it("binds both complete limit values while the permission id stays unchanged", async () => {
    const account = "0x1111111111111111111111111111111111111111" as const
    const privateKey = P256.randomPrivateKey()
    const rootPublicKey = PublicKey.toHex(P256.getPublicKey({ privateKey }))
    const rootCredential = {
      credentialIdHash: `0x${"22".repeat(32)}` as Hex,
      publicKey: rootPublicKey
    }
    const installHash = getSliceWalletRootInstallHash({
      owners: [{ publicKey: rootPublicKey }],
      salt: `0x${"55".repeat(32)}`
    })
    // WeightedValidator's root, read in one Multicall3 call: the root passkey
    // an owner, under `installHash`.
    const answerRootView = (data: Hex) => {
      const view = decodeFunctionData({
        abi: weightedValidatorAbi,
        data
      })
      if (view.functionName === "owners")
        return encodeFunctionResult({
          abi: weightedValidatorAbi,
          functionName: "owners",
          result: [
            isAddressEqual(
              view.args[0],
              getSliceWalletP256SignerId(rootPublicKey)
            )
              ? 1
              : 0,
            account,
            false
          ]
        })
      if (view.functionName === "installHash")
        return encodeFunctionResult({
          abi: weightedValidatorAbi,
          functionName: "installHash",
          result: installHash
        })
      if (view.functionName === "weightedStorage")
        return encodeFunctionResult({
          abi: weightedValidatorAbi,
          functionName: "weightedStorage",
          // One owner at weight 1, threshold 1.
          result: [1, 1, zeroAddress, 1]
        })
      throw new Error(`Unexpected root view ${view.functionName}`)
    }
    const client = createPublicClient({
      chain: base,
      transport: custom({
        request: async ({ method, params }) => {
          if (method === "eth_getCode") return "0x6080604052"
          if (method === "eth_call") {
            const { data } = params[0] as { data: Hex }
            const decoded = decodeFunctionData({ abi: multicall3Abi, data })
            if (decoded.functionName !== "aggregate3")
              throw new Error("Unexpected Multicall3 call")
            return encodeFunctionResult({
              abi: multicall3Abi,
              functionName: "aggregate3",
              result: decoded.args[0].map(({ callData, target }) => ({
                // Kernel's root is WeightedValidator.
                returnData:
                  target === account
                    ? encodeFunctionResult({
                        abi: kernelRootAbi,
                        functionName: "root",
                        result: getKernelValidatorValidationId(
                          sliceWalletKernelAddresses.weightedValidator
                        )
                      })
                    : answerRootView(callData),
                success: true
              }))
            })
          }
          throw new Error(`Unexpected method ${method}`)
        }
      })
    })
    const session = prepareSliceWalletExecutionGrant({
      account,
      appOrigin: "https://shop.example",
      chainId: base.id,
      checkout: {
        limits: { currency: "EUR", daily: 25, monthly: 100 },
        termsVersion: 1,
        termsSalt: `0x${"ab".repeat(32)}` as const
      },
      coSignerAddress: "0x3333333333333333333333333333333333333333",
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
    // The root's approval of the enable digest, as a message's.
    const challenge = getSliceWalletRootApprovalHash({
      chainId: base.id,
      hash: hashTypedData(typedData),
      installHash,
      validator: sliceWalletKernelAddresses.weightedValidator
    })
    const { metadata, payload } = WebAuthnP256.getSignPayload({
      challenge,
      origin,
      rpId: "id.slice.so",
      userVerification: "required"
    })
    const signature = P256.sign({ hash: true, payload, privateKey })
    const enableSignature = encodeSliceWalletPasskeyApproval({
      authenticatorData: metadata.authenticatorData,
      challenge,
      clientDataJSON: metadata.clientDataJSON,
      publicKey: rootPublicKey,
      r: signature.r,
      s: signature.s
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
      { ...checkout.limits, daily: 26 },
      { ...checkout.limits, monthly: 101 },
      { ...checkout.limits, currency: "USD" as const }
    ]) {
      const changed = { ...session, checkout: { ...checkout, limits } }
      expect(changed.permissionId).toBe(session.permissionId)
      expect(await verify(changed)).toBe(false)
    }
    // The terms' version and salt are bound with the limits.
    expect(
      await verify({ ...session, checkout: { ...checkout, termsVersion: 2 } })
    ).toBe(false)
    expect(
      await verify({
        ...session,
        checkout: { ...checkout, termsSalt: `0x${"cd".repeat(32)}` }
      })
    ).toBe(false)
  })
})
