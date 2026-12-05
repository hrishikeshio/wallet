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
  erc20Abi,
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
  createErc20TransferCallRule,
  createSliceStoreManagementPolicyDescriptor,
  getSliceWalletChainPolicy,
  getWalletPermissionId,
  sliceWalletEntryPoint,
  verifySliceWalletP256
} from "../protocol/index"
import { getKernelPermissionNonceKey } from "../protocol/kernel"
import { testOwnerKey } from "../protocol/test/testOwnerKey"
import type { SliceWalletFrameSession } from "../protocol/types/frame"
import type { WalletPolicyDescriptor } from "../protocol/types/policy"
import { signSliceWalletScopedUserOperation } from "../scopedSigning"
import type { SliceWalletUnsignedUserOperation } from "../types"

const account = "0x1111111111111111111111111111111111111111"
const recipient = "0x3333333333333333333333333333333333333333"
const token = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
const now = Math.floor(Date.now() / 1_000)
const key = await generateSliceWalletP256KeyPair()
// An app's generic grant: the only kind whose key signs alone.
const policy: WalletPolicyDescriptor = {
  account,
  calls: [createErc20TransferCallRule({ recipient, token })],
  chainId: 8453,
  feeLimit: { allowance: 10n ** 15n, periodSec: 604_800 },
  grantKind: "generic",
  rateLimit: { count: 10, intervalSec: 60 },
  spendingLimits: [],
  validAfter: now - 10,
  validUntil: now + 3_600,
  version: 1
}
const session: SliceWalletFrameSession = {
  account,
  chainId: 8453,
  expiresAt: policy.validUntil,
  grantKind: "generic",
  permissionId: getWalletPermissionId(policy, key.signerId),
  policy,
  publicKey: key.publicKeyHex,
  signerId: key.signerId
}
const callData = (amount = 1_000n, to: Hex = recipient) =>
  encodeKernelCalls([
    {
      to: token,
      data: encodeFunctionData({
        abi: erc20Abi,
        functionName: "transfer",
        args: [to, amount]
      })
    }
  ])
const otherRecipient = "0x4444444444444444444444444444444444444444"
/** The grant's nonce for the fee week `week`, this week by default. */
const nonceIn = (week = Math.floor(now / 604_800)) =>
  getKernelPermissionNonceKey({
    feeWindow: BigInt(week),
    permissionId: session.permissionId
  }) << 64n
const operation: SliceWalletUnsignedUserOperation = {
  sender: account,
  callData: callData(),
  nonce: nonceIn(),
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
      {
        session,
        userOperation: {
          ...operation,
          callData: callData(1_000n, otherRecipient)
        }
      },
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

  test("refuses a store-management or checkout key, whose operations Slice co-signs", async () => {
    const signer = mock(signHash)
    const managementPolicy = createSliceStoreManagementPolicyDescriptor({
      account,
      chainId: 8453,
      expiresAt: now + 3_600,
      startsAt: now - 10,
      operations: ["removeProduct"],
      store: { address: account, slicerId: 2913n }
    })
    const managementSession: SliceWalletFrameSession = {
      account,
      chainId: 8453,
      coSignerAddress: recipient,
      expiresAt: managementPolicy.validUntil,
      grantKind: "management",
      permissionId: getWalletPermissionId(managementPolicy, key.signerId),
      policy: managementPolicy,
      publicKey: key.publicKeyHex,
      signerId: key.signerId
    }
    // Calls its policy allows: the kind alone refuses it.
    const removeProduct = encodeKernelCalls([
      {
        to: getProductsModuleAddress(8453),
        data: encodeFunctionData({
          abi: productsModuleAbi,
          functionName: "removeProduct",
          args: [2913n, 1n]
        })
      }
    ])
    for (const refused of [
      managementSession,
      { ...managementSession, grantKind: "checkout" as const }
    ])
      await expect(
        signSliceWalletScopedUserOperation({
          session: refused,
          userOperation: { ...operation, callData: removeProduct },
          now,
          signHash: signer
        })
      ).rejects.toThrow("co-signed by Slice")
    expect(signer).not.toHaveBeenCalled()
  })

  test("leaves amounts to the hook: any amount to a named recipient is signed", async () => {
    const signer = mock(signHash)
    await expect(
      signSliceWalletScopedUserOperation({
        session,
        userOperation: { ...operation, callData: callData(10n ** 30n) },
        now,
        signHash: signer
      })
    ).resolves.toMatchObject({ userOperationHash: expect.any(String) })
    expect(signer).toHaveBeenCalledTimes(1)
  })

  test("signs a sponsored grant's operation only with its sponsor's paymaster", async () => {
    const sponsor = "0x5555555555555555555555555555555555555555" as const
    const sponsoredPolicy: WalletPolicyDescriptor = {
      ...policy,
      feeLimit: { sponsor }
    }
    const sponsored: SliceWalletFrameSession = {
      ...session,
      permissionId: getWalletPermissionId(sponsoredPolicy, key.signerId),
      policy: sponsoredPolicy
    }
    const paymasterFields = {
      paymasterData: "0x" as Hex,
      paymasterPostOpGasLimit: 10_000n,
      paymasterVerificationGasLimit: 50_000n
    }
    const signer = mock(signHash)
    // GasPolicy would refuse these at validation: they're never signed.
    const unsponsored: SliceWalletUnsignedUserOperation[] = [
      operation,
      { ...operation, ...paymasterFields, paymaster: otherRecipient }
    ]
    for (const userOperation of unsponsored) {
      await expect(
        signSliceWalletScopedUserOperation({
          session: sponsored,
          userOperation,
          now,
          signHash: signer
        })
      ).rejects.toThrow("paid by its sponsor's paymaster")
    }
    expect(signer).not.toHaveBeenCalled()
    await expect(
      signSliceWalletScopedUserOperation({
        session: sponsored,
        userOperation: {
          ...operation,
          ...paymasterFields,
          paymaster: "0x5555555555555555555555555555555555555555"
        },
        now,
        signHash: signer
      })
    ).resolves.toMatchObject({ userOperationHash: expect.any(String) })
    expect(signer).toHaveBeenCalledTimes(1)
    // An account-paid grant takes an operation with or without a paymaster.
    await expect(
      signSliceWalletScopedUserOperation({
        session,
        userOperation: { ...operation, ...paymasterFields, paymaster: sponsor },
        now,
        signHash: signer
      })
    ).resolves.toMatchObject({ userOperationHash: expect.any(String) })
  })

  test("signs an operation the account pays only for the current fee period", async () => {
    const signer = mock(signHash)
    const week = Math.floor(now / 604_800)
    for (const other of [week + 1, week - 1, 0]) {
      await expect(
        signSliceWalletScopedUserOperation({
          session,
          userOperation: { ...operation, nonce: nonceIn(other) },
          now,
          signHash: signer
        })
      ).rejects.toThrow("fee period other than the current one")
    }
    expect(signer).not.toHaveBeenCalled()
    // The same operation at the next period's first second is that period's.
    const next = (week + 1) * 604_800
    await expect(
      signSliceWalletScopedUserOperation({
        session: {
          ...session,
          expiresAt: next + 3_600,
          policy: { ...policy, validUntil: next + 3_600 }
        },
        userOperation: { ...operation, nonce: nonceIn(week + 1) },
        now: next,
        signHash: signer
      })
    ).resolves.toMatchObject({ userOperationHash: expect.any(String) })
    // A paymaster's operation costs the account nothing: any period is signed.
    await expect(
      signSliceWalletScopedUserOperation({
        session,
        userOperation: {
          ...operation,
          nonce: nonceIn(week + 1),
          paymaster: "0x5555555555555555555555555555555555555555",
          paymasterData: "0x",
          paymasterPostOpGasLimit: 10_000n,
          paymasterVerificationGasLimit: 50_000n
        },
        now,
        signHash: signer
      })
    ).resolves.toMatchObject({ userOperationHash: expect.any(String) })
    expect(signer).toHaveBeenCalledTimes(2)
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

  test("constructs an executable app account without a browser frame", async () => {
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
        // The root owner's key: a passkey's, then its leanSPHINCS key.
        publicKey: testOwnerKey(key.publicKeyHex)
      },
      // Lazily enabled: the undeployed account's install nonce is still 0.
      enableNonce: 0n,
      enableSignature: "0x1234",
      mode: "generic",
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
        callData: callData(1_000n, otherRecipient),
        signature: "0x"
      })
    ).rejects.toThrow()
    expect(scopedSigner).toHaveBeenCalledTimes(1)
  })
})
