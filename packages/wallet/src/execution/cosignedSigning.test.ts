import { describe, expect, it } from "bun:test"
import { productsModuleAbi } from "@slicekit/abi"
import { getProductsModuleAddress } from "@slicekit/abi/deployments"
import { type Address, encodeFunctionData, hexToBytes, zeroAddress } from "viem"
import { getUserOperationHash } from "viem/account-abstraction"
import { createSliceWalletCosignedSigner } from "../cosignedSigning"
import { encodeKernelCalls } from "../kernel/execution"
import { generateSliceWalletP256KeyPair } from "../p256"
import {
  createNativeTransferCallRule,
  createSliceCheckoutPolicyDescriptor,
  createSliceStoreManagementPolicyDescriptor,
  getWalletPermissionId,
  hashSliceWalletSessionProposal,
  prepareSliceWalletExecutionGrant,
  type SliceWalletFrameSession,
  type SliceWalletFrameSessionKey,
  sliceWalletEntryPoint,
  verifySliceWalletP256
} from "../protocol/index"
import type { SliceWalletUnsignedUserOperation } from "../types"

const account: Address = "0x1111111111111111111111111111111111111111"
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
  checkout: { allowanceUsdMicros: "10000000" },
  coSignerAddress: account,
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
const signer = createSliceWalletCosignedSigner({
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
    const signed = await signer.signSessionProposal(params)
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
      signer.signSessionProposal({ ...params, sender: zeroAddress })
    ).rejects.toThrow("sender")
    await expect(
      signer.signSessionProposal({
        ...params,
        callData: callData(zeroAddress)
      })
    ).rejects.toThrow()
    await expect(
      signer.signSessionProposal({ ...params, validUntil: now })
    ).rejects.toThrow("validity")
    await expect(
      signer.signSessionProposal({
        ...params,
        callData: encodeKernelCalls([{ to: account, value: 1n, data: "0x" }])
      })
    ).rejects.toThrow()
    const future = createSliceWalletCosignedSigner({
      appOrigin: "https://id.slice.so",
      privateKey: key.privateKey,
      session,
      now: () => now - 2
    })
    await expect(future.signSessionProposal(params)).rejects.toThrow(
      "not currently valid"
    )
  })
  it("opens the session strictly after validAfter, as EntryPoint v0.9 does", async () => {
    const at = (timestamp: number) =>
      createSliceWalletCosignedSigner({
        appOrigin: "https://id.slice.so",
        privateKey: key.privateKey,
        session,
        now: () => timestamp
      })
    const { validAfter } = session.policy
    await expect(
      at(validAfter).signSessionProposal({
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
      at(validAfter + 1).signSessionProposal({
        ...params,
        validUntil: validAfter + 61
      })
    ).resolves.toMatchObject({ signature: expect.any(String) })
  })
})

describe("shared browser and hosted store-management signer", () => {
  const store = "0x3333333333333333333333333333333333333333"
  const coSignerAddress = "0x2000000000000000000000000000000000000002"
  const { session: management } = prepareSliceWalletExecutionGrant({
    account,
    appOrigin: "https://id.slice.so",
    chainId: 8453,
    coSignerAddress,
    expiresAt: now + 600,
    grantKind: "management",
    nonce: `0x${"12".repeat(32)}`,
    policy: createSliceStoreManagementPolicyDescriptor({
      account,
      chainId: 8453,
      expiresAt: now + 600,
      operations: ["removeProduct"],
      startsAt: now - 1,
      store: { address: store, slicerId: 2913n }
    }),
    publicKey: key.publicKeyHex
  })
  const managementSigner = createSliceWalletCosignedSigner({
    appOrigin: "https://id.slice.so",
    privateKey: key.privateKey,
    session: management,
    now: () => now
  })
  const sessionKey: SliceWalletFrameSessionKey = {
    account,
    chainId: 8453,
    grantKind: "management"
  }
  const removeProduct = (slicerId = 2913n) =>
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
  const userOperation: SliceWalletUnsignedUserOperation = {
    callData: removeProduct(),
    callGasLimit: 100_000n,
    maxFeePerGas: 1n,
    maxPriorityFeePerGas: 1n,
    nonce: 7n,
    preVerificationGas: 50_000n,
    sender: account,
    verificationGasLimit: 100_000n
  }
  const operation = {
    session: sessionKey,
    userOperation,
    validUntil: now + 120
  }

  it("names Slice's co-signer on the session, which its grant message carries", () => {
    expect(management.coSignerAddress).toBe(coSignerAddress)
    expect(management.checkout).toBeUndefined()
  })

  it("signs the operation's proposal for Slice's co-signer, until the validity it names", async () => {
    const signed = await managementSigner.signManagementOperation(operation)
    expect(signed.proposalHash).toBe(
      hashSliceWalletSessionProposal({
        account,
        callData: userOperation.callData,
        chainId: 8453,
        nonce: 7n,
        permissionId: management.permissionId,
        validUntil: now + 120
      })
    )
    expect(signed.userOperationHash).toBe(
      getUserOperationHash({
        chainId: 8453,
        entryPointAddress: sliceWalletEntryPoint.address,
        entryPointVersion: sliceWalletEntryPoint.version,
        userOperation: { ...userOperation, signature: "0x" }
      })
    )
    expect(
      await verifySliceWalletP256({
        message: hexToBytes(signed.proposalHash),
        publicKey: key.publicKeyHex,
        signature: signed.signature
      })
    ).toBe(true)
  })

  it("refuses a checkout key, calls outside its policy, another sender, a validity past the session and unsafe gas", async () => {
    await expect(signer.signManagementOperation(operation)).rejects.toThrow(
      "Only store-management keys sign management operations."
    )
    await expect(
      managementSigner.signManagementOperation({
        ...operation,
        userOperation: { ...userOperation, callData: removeProduct(2914n) }
      })
    ).rejects.toThrow("delegated policy")
    await expect(
      managementSigner.signManagementOperation({
        ...operation,
        userOperation: { ...userOperation, sender: store }
      })
    ).rejects.toThrow(
      "User operation sender does not match the wallet session."
    )
    for (const validUntil of [now, management.expiresAt + 1])
      await expect(
        managementSigner.signManagementOperation({ ...operation, validUntil })
      ).rejects.toThrow("Proposal validity is outside the wallet session.")
    await expect(
      managementSigner.signManagementOperation({
        ...operation,
        userOperation: { ...userOperation, maxFeePerGas: 1n << 128n }
      })
    ).rejects.toThrow("exceeds the gas safety envelope")
    const ended = createSliceWalletCosignedSigner({
      appOrigin: "https://id.slice.so",
      privateKey: key.privateKey,
      session: management,
      now: () => management.expiresAt
    })
    await expect(ended.signManagementOperation(operation)).rejects.toThrow(
      "Wallet session is not currently valid."
    )
  })

  it("signs a store-management key's proposal held to its policy, and refuses an app's grant", async () => {
    const proposal = {
      callData: removeProduct(),
      nonce: 7n,
      sender: account,
      session: sessionKey,
      validUntil: management.expiresAt
    }
    const signed = await managementSigner.signSessionProposal(proposal)
    expect(signed.proposalHash).toBe(
      hashSliceWalletSessionProposal({
        account,
        callData: proposal.callData,
        chainId: 8453,
        nonce: 7n,
        permissionId: management.permissionId,
        validUntil: management.expiresAt
      })
    )
    expect(
      await verifySliceWalletP256({
        message: hexToBytes(signed.proposalHash),
        publicKey: key.publicKeyHex,
        signature: signed.signature
      })
    ).toBe(true)
    await expect(
      managementSigner.signSessionProposal({
        ...proposal,
        callData: removeProduct(2914n)
      })
    ).rejects.toThrow("delegated policy")
    // Only a checkout key asks Slice to co-sign a payment.
    await expect(
      managementSigner.signCoSignRequest({
        challenge: `0x${"22".repeat(32)}`,
        challengeExpiresAt: now + 60,
        challengeIssuedAt: now,
        walletPermissionId: "permission",
        session: sessionKey,
        userOperation,
        validUntil: now + 60,
        windowEndExclusive: now + 86_400,
        windowId: "window",
        windowStart: now
      })
    ).rejects.toThrow("Only checkout sessions may request co-signing.")

    // An app's generic grant signs alone: it proposes nothing to Slice.
    const genericPolicy = {
      account,
      calls: [
        createNativeTransferCallRule({ maximumValue: 1n, recipient: store })
      ],
      chainId: 8453,
      grantKind: "generic",
      rateLimit: { count: 1, intervalSec: 60 },
      validAfter: now - 1,
      validUntil: now + 600,
      version: 1
    } as const
    const generic: SliceWalletFrameSession = {
      account,
      chainId: 8453,
      expiresAt: genericPolicy.validUntil,
      grantKind: "generic",
      permissionId: getWalletPermissionId(genericPolicy, key.signerId),
      policy: genericPolicy,
      publicKey: key.publicKeyHex,
      signerId: key.signerId
    }
    const genericSigner = createSliceWalletCosignedSigner({
      appOrigin: "https://id.slice.so",
      privateKey: key.privateKey,
      session: generic,
      now: () => now
    })
    await expect(
      genericSigner.signSessionProposal({
        ...proposal,
        callData: encodeKernelCalls([{ to: store, value: 1n, data: "0x" }]),
        session: { ...sessionKey, grantKind: "generic" }
      })
    ).rejects.toThrow("Only checkout and store-management keys sign proposals.")
    await expect(
      genericSigner.signManagementOperation({
        ...operation,
        session: { ...sessionKey, grantKind: "generic" }
      })
    ).rejects.toThrow("Only store-management keys sign management operations.")
  })
})
