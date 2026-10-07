import { describe, expect, mock, test } from "bun:test"
import { productsModuleAbi } from "@slicekit/abi"
import { getProductsModuleAddress } from "@slicekit/abi/deployments"
import {
  bytesToHex,
  concat,
  createPublicClient,
  custom,
  decodeAbiParameters,
  encodeFunctionData,
  type Hex,
  hexToBytes,
  sha256,
  stringToBytes,
  toHex
} from "viem"
import { getUserOperationHash } from "viem/account-abstraction"
import { encodeKernelCalls } from "../kernel/execution"
import {
  encodeSliceWalletSyntheticWebAuthnSignature,
  generateSliceWalletP256KeyPair
} from "../p256"
import { createSliceWalletPermissionAccount } from "../permissionAccount"
import {
  createSliceStoreManagementPolicyDescriptor,
  getSliceWalletChainPolicy,
  getWalletPermissionId,
  sliceWalletEntryPoint,
  verifySliceWalletP256
} from "../protocol/index"
import type { SliceWalletFrameSession } from "../protocol/types/frame"
import { signSliceWalletScopedUserOperation } from "../scopedSigning"
import type { SliceWalletUnsignedUserOperation } from "../types"

const account = "0x1111111111111111111111111111111111111111"
const now = Math.floor(Date.now() / 1_000)
const key = await generateSliceWalletP256KeyPair()
const policy = createSliceStoreManagementPolicyDescriptor({
  account,
  chainId: 8453,
  expiresAt: now + 3_600,
  startsAt: now - 10,
  operations: ["removeProduct"],
  store: { address: account, slicerId: 2913n }
})
const session: SliceWalletFrameSession = {
  account,
  chainId: 8453,
  expiresAt: policy.validUntil,
  grantKind: "management",
  permissionId: getWalletPermissionId(policy, key.signerId),
  policy,
  publicKey: key.publicKeyHex,
  signerId: key.signerId
}
const callData = (slicerId = 2913n) =>
  encodeKernelCalls([
    {
      to: getProductsModuleAddress(8453),
      data: encodeFunctionData({
        abi: productsModuleAbi,
        functionName: "removeProduct",
        args: [slicerId, 1n]
      })
    }
  ])
const operation: SliceWalletUnsignedUserOperation = {
  sender: account,
  callData: callData(),
  nonce: 0n,
  callGasLimit: 100_000n,
  verificationGasLimit: 100_000n,
  preVerificationGas: 50_000n,
  maxFeePerGas: 1n,
  maxPriorityFeePerGas: 1n
}
const signHash = (challenge: Hex) =>
  encodeSliceWalletSyntheticWebAuthnSignature({
    chainId: 8453,
    challenge,
    key: key.privateKey,
    origin: "https://connector.example",
    rpId: "connector.example"
  })

describe("transport-neutral scoped signing", () => {
  test("signs the checked operation with a dedicated P-256 key", async () => {
    const signed = await signSliceWalletScopedUserOperation({
      session,
      userOperation: operation,
      now,
      signHash
    })
    const [authenticatorData, clientDataJSON, , r, s] = decodeAbiParameters(
      [
        { type: "bytes" },
        { type: "string" },
        { type: "uint256" },
        { type: "uint256" },
        { type: "uint256" },
        { type: "bool" }
      ],
      signed.signature
    )
    const json = JSON.parse(clientDataJSON) as {
      challenge: string
      origin: string
    }
    expect(json.origin).toBe("https://connector.example")
    expect(bytesToHex(Buffer.from(json.challenge, "base64url"))).toBe(
      signed.userOperationHash
    )
    expect(
      await verifySliceWalletP256({
        message: hexToBytes(
          concat([authenticatorData, sha256(stringToBytes(clientDataJSON))])
        ),
        publicKey: key.publicKeyHex,
        signature: concat([toHex(r, { size: 32 }), toHex(s, { size: 32 })])
      })
    ).toBe(true)
  })

  test("rejects policy, sender, expiry and safety violations before signing", async () => {
    const signer = mock(signHash)
    for (const input of [
      { session, userOperation: { ...operation, callData: callData(2914n) } },
      {
        session,
        userOperation: {
          ...operation,
          sender: "0x2222222222222222222222222222222222222222" as const
        }
      },
      { session: { ...session, expiresAt: now }, userOperation: operation },
      { session: { ...session, chainId: 1 }, userOperation: operation },
      { session, userOperation: { ...operation, maxFeePerGas: 1n << 128n } },
      {
        session: { ...session, grantKind: "checkout" as const },
        userOperation: operation
      }
    ]) {
      await expect(
        signSliceWalletScopedUserOperation({ ...input, now, signHash: signer })
      ).rejects.toThrow()
    }
    await expect(
      signSliceWalletScopedUserOperation({
        session,
        userOperation: operation,
        now: policy.validUntil,
        signHash: signer
      })
    ).rejects.toThrow("validity")
    expect(signer).not.toHaveBeenCalled()
  })

  test("opens the session strictly after validAfter, as EntryPoint v0.9 does", async () => {
    const signer = mock(signHash)
    await expect(
      signSliceWalletScopedUserOperation({
        session,
        userOperation: operation,
        now: policy.validAfter,
        signHash: signer
      })
    ).rejects.toThrow("validity")
    expect(signer).not.toHaveBeenCalled()
    await expect(
      signSliceWalletScopedUserOperation({
        session,
        userOperation: operation,
        now: policy.validAfter + 1,
        signHash: signer
      })
    ).resolves.toMatchObject({ userOperationHash: expect.any(String) })
    expect(signer).toHaveBeenCalledTimes(1)
  })

  test("constructs an executable management account without a browser frame", async () => {
    const scopedSigner = mock(signHash)
    const wallet = await createSliceWalletPermissionAccount({
      accountIndex: 0n,
      address: account,
      client: createPublicClient({
        chain: getSliceWalletChainPolicy(8453).chain,
        transport: custom({
          request: async ({ method }) => {
            if (method === "eth_getCode") return "0x"
            throw new Error(`Unexpected RPC: ${method}`)
          }
        })
      }),
      credential: {
        credentialIdHash: `0x${"88".repeat(32)}`,
        publicKey: key.publicKeyHex
      },
      // Lazily enabled: the undeployed account's install nonce is still 0.
      enableNonce: 0n,
      enableSignature: "0x1234",
      mode: "management",
      scopedSigner,
      session
    })
    const signature = await wallet.signUserOperation({
      ...operation,
      signature: "0x"
    })
    expect(signature.length).toBeGreaterThan(130)
    expect(scopedSigner).toHaveBeenCalledTimes(1)
    expect(scopedSigner).toHaveBeenCalledWith(
      getUserOperationHash({
        chainId: session.chainId,
        entryPointAddress: sliceWalletEntryPoint.address,
        entryPointVersion: sliceWalletEntryPoint.version,
        userOperation: { ...operation, signature: "0x" }
      })
    )
    await expect(
      wallet.signUserOperation({ ...operation, signature: "0x", chainId: 1 })
    ).rejects.toThrow("chain")
    await expect(
      wallet.signUserOperation({
        ...operation,
        callData: callData(2914n),
        signature: "0x"
      })
    ).rejects.toThrow()
    expect(scopedSigner).toHaveBeenCalledTimes(1)
  })
})
