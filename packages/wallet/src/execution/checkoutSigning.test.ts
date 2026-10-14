import { describe, expect, it } from "bun:test"
import { productsModuleAbi } from "@slicekit/abi"
import { getProductsModuleAddress } from "@slicekit/abi/deployments"
import { type Address, encodeFunctionData, hexToBytes, zeroAddress } from "viem"
import { createSliceWalletCheckoutSigner } from "../checkoutSigning"
import { encodeKernelCalls } from "../kernel/execution"
import { generateSliceWalletP256KeyPair } from "../p256"
import {
  createSliceCheckoutPolicyDescriptor,
  prepareSliceWalletExecutionGrant,
  verifySliceWalletP256
} from "../protocol/index"

const account = "0x1111111111111111111111111111111111111111"
const now = 1_900_000_000
const key = await generateSliceWalletP256KeyPair()
const { session } = prepareSliceWalletExecutionGrant({
  account,
  chainId: 8453,
  appOrigin: "https://id.slice.so",
  connectionScope: "oauth:test:checkout",
  expiresAt: now + 600,
  grantKind: "checkout",
  nonce: `0x${"11".repeat(32)}`,
  publicKey: key.publicKeyHex,
  checkout: { allowanceUsdMicros: "10000000", coSignerAddress: account },
  policy: createSliceCheckoutPolicyDescriptor({
    account,
    chainId: 8453,
    startsAt: now - 1,
    expiresAt: now + 600
  })
})
const callData = (buyer: Address = account) =>
  encodeKernelCalls([
    {
      to: getProductsModuleAddress(8453),
      value: 1n,
      data: encodeFunctionData({
        abi: productsModuleAbi,
        functionName: "pay",
        args: [
          buyer,
          [
            {
              amount: 1n,
              currency: zeroAddress,
              data: [],
              recipient: account,
              slicerId: 0n
            }
          ],
          []
        ]
      })
    }
  ])
const signer = createSliceWalletCheckoutSigner({
  appOrigin: "https://id.slice.so",
  privateKey: key.privateKey,
  session,
  now: () => now
})
const params = {
  sender: account,
  callData: callData(),
  nonce: 0n,
  validUntil: now + 60,
  session: { account, chainId: 8453, grantKind: "checkout" as const }
} as const

describe("shared browser and hosted checkout signer", () => {
  it("signs a canonical buyer-bound purchase with the dedicated P-256 key", async () => {
    const signed = await signer.signCheckoutProposal(params)
    expect(
      await verifySliceWalletP256({
        message: hexToBytes(signed.proposalHash),
        publicKey: key.publicKeyHex,
        signature: signed.signature
      })
    ).toBe(true)
  })
  it("rejects another buyer, sender, expired window, future session and non-purchase calldata", async () => {
    await expect(
      signer.signCheckoutProposal({ ...params, sender: zeroAddress })
    ).rejects.toThrow("sender")
    await expect(
      signer.signCheckoutProposal({
        ...params,
        callData: callData(zeroAddress)
      })
    ).rejects.toThrow()
    await expect(
      signer.signCheckoutProposal({ ...params, validUntil: now })
    ).rejects.toThrow("validity")
    await expect(
      signer.signCheckoutProposal({
        ...params,
        callData: encodeKernelCalls([{ to: account, value: 1n, data: "0x" }])
      })
    ).rejects.toThrow()
    const future = createSliceWalletCheckoutSigner({
      appOrigin: "https://id.slice.so",
      privateKey: key.privateKey,
      session,
      now: () => now - 2
    })
    await expect(future.signCheckoutProposal(params)).rejects.toThrow(
      "not currently valid"
    )
  })
  it("opens the session strictly after validAfter, as EntryPoint v0.9 does", async () => {
    const at = (timestamp: number) =>
      createSliceWalletCheckoutSigner({
        appOrigin: "https://id.slice.so",
        privateKey: key.privateKey,
        session,
        now: () => timestamp
      })
    const { validAfter } = session.policy
    await expect(
      at(validAfter).signCheckoutProposal({
        ...params,
        validUntil: validAfter + 60
      })
    ).rejects.toThrow("not currently valid")
    await expect(
      at(validAfter).signCoSignRequest({
        challenge: `0x${"22".repeat(32)}`,
        challengeExpiresAt: validAfter + 60,
        challengeIssuedAt: validAfter,
        walletPermissionId: "permission",
        session: params.session,
        userOperation: {
          callData: params.callData,
          callGasLimit: 100_000n,
          maxFeePerGas: 1n,
          maxPriorityFeePerGas: 1n,
          nonce: 0n,
          preVerificationGas: 50_000n,
          sender: account,
          verificationGasLimit: 100_000n
        },
        validUntil: validAfter + 60,
        windowEndExclusive: validAfter + 86_400,
        windowId: "window",
        windowStart: validAfter
      })
    ).rejects.toThrow("not currently valid")
    await expect(
      at(validAfter + 1).signCheckoutProposal({
        ...params,
        validUntil: validAfter + 61
      })
    ).resolves.toMatchObject({ signature: expect.any(String) })
  })
})
