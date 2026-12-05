import { describe, expect, mock, setSystemTime, test } from "bun:test"
import { iEntryPointAbi } from "@slicekit/abi/wallet"
import {
  type Address,
  concat,
  createPublicClient,
  custom,
  decodeAbiParameters,
  decodeFunctionData,
  encodeAbiParameters,
  encodeFunctionResult,
  type Hex,
  hexToBytes,
  multicall3Abi,
  pad,
  size,
  slice,
  toHex,
  zeroAddress
} from "viem"
import {
  getUserOperationHash,
  type UserOperation
} from "viem/account-abstraction"
import { base } from "viem/chains"
import { createSliceWalletCosignedSigner } from "./cosignedSigning"
import { SliceWalletExecutionRequestError } from "./execution/commerce/execution"
import { SliceWalletExecutionKeyRemovedError } from "./execution/utils/slicePermissionErrors"
import { generateSliceWalletP256KeyPair } from "./p256"
import { createSliceWalletPermissionAccount } from "./permissionAccount"
import { cosignedSessionDummySignature } from "./permissionSigners"
import { decodeErc7579WalletCalls } from "./protocol/calls"
import { configureHookSelector } from "./protocol/hookCalls"
import {
  buildSliceWalletPermissionInstallCalls,
  buildSliceWalletPermissionRevocationCalls,
  createNativeTransferCallRule,
  createSliceCheckoutPolicyDescriptor,
  createSliceStoreManagementPolicyDescriptor,
  getSliceWalletP256SignerId,
  getWalletPermissionId,
  hashSliceWalletSessionProposal,
  type SliceWalletFrameSession,
  sliceWalletEntryPoint,
  sliceWalletKernelAddresses,
  verifySliceWalletP256
} from "./protocol/index"
import {
  decodeKernelNonce,
  getKernelPermissionNonceKey,
  kernelAccountAbi,
  kernelExecuteUserOpSelector
} from "./protocol/kernel"
import { testOwnerKey } from "./protocol/test/testOwnerKey"
import type {
  SliceWalletSignerFrameClient,
  SliceWalletUnsignedUserOperation
} from "./types"
import type {
  SliceWalletManagementCoSignerClient,
  SliceWalletManagementCoSignResult
} from "./types/permission"

const signer = "0x1111111111111111111111111111111111111111" as const
const account = "0x2222222222222222222222222222222222222222" as const
const session = {
  account,
  chainId: base.id,
  expiresAt: 2_000_000_000,
  grantKind: "generic",
  permissionId: "0x12345678",
  policy: {
    account,
    calls: [createNativeTransferCallRule({ recipient: signer })],
    chainId: base.id,
    feeLimit: { allowance: 10n ** 15n, periodSec: 604_800 },
    grantKind: "generic",
    rateLimit: { count: 1, intervalSec: 60 },
    spendingLimits: [],
    validAfter: 1_999_996_400,
    validUntil: 2_000_000_000,
    version: 1
  },
  publicKey: `0x04${"33".repeat(64)}`,
  signerId: "0x4444444444444444444444444444444444444444"
} satisfies SliceWalletFrameSession

const undeployedClient = createPublicClient({
  chain: base,
  transport: custom({
    async request({ method }) {
      if (method === "eth_getCode") return "0x"
      throw new Error(`Unexpected RPC request: ${method}`)
    }
  })
})

/**
 * A deployed account whose permission packages are all `installed` or none,
 * at `installNonce`; it counts the reads an operation makes.
 */
const createDeployedClient = ({
  installNonce,
  installed
}: {
  installNonce: bigint
  installed: boolean
}) => {
  const reads = { code: 0, entryPointNonce: 0, keyState: 0 }
  const client = createPublicClient({
    chain: base,
    transport: custom({
      async request({ method, params }) {
        if (method === "eth_getCode") {
          reads.code += 1
          return "0x01"
        }
        if (method !== "eth_call")
          throw new Error(`Unexpected RPC request: ${method}`)
        const [{ data, to }] = params as [{ data: Hex; to: Address }]
        if (
          to.toLowerCase() === base.contracts.multicall3.address.toLowerCase()
        ) {
          reads.keyState += 1
          const { args } = decodeFunctionData({ abi: multicall3Abi, data })
          return encodeFunctionResult({
            abi: multicall3Abi,
            functionName: "aggregate3",
            result: (args[0] as readonly { callData: Hex }[]).map(
              ({ callData }) => ({
                returnData:
                  decodeFunctionData({ abi: kernelAccountAbi, data: callData })
                    .functionName === "nonce"
                    ? encodeAbiParameters([{ type: "uint256" }], [installNonce])
                    : encodeAbiParameters([{ type: "bool" }], [installed]),
                success: true
              })
            )
          })
        }
        reads.entryPointNonce += 1
        const decoded = decodeFunctionData({
          abi: iEntryPointAbi,
          data
        })
        if (decoded.functionName !== "getNonce")
          throw new Error(`Unexpected EntryPoint call: ${decoded.functionName}`)
        const { args } = decoded
        return encodeAbiParameters(
          [{ type: "uint256" }],
          [(args[1] << 64n) | 4n]
        )
      }
    })
  })
  return { client, reads }
}

/** A frame that records what it is asked, and signs nothing. */
const createRecordingFrame = () => {
  const methods: string[] = []
  const frameClient = {
    destroy: () => undefined,
    request: async (request) => {
      methods.push(request.method)
      throw new Error(`Unexpected frame request: ${request.method}`)
    }
  } satisfies SliceWalletSignerFrameClient
  return { frameClient, methods }
}

const credential = {
  credentialIdHash: `0x${"88".repeat(32)}`,
  // The root owner's key: a passkey's, then its leanSPHINCS key.
  publicKey: testOwnerKey(`0x04${"99".repeat(64)}`)
} as const

const unsignedOperation = (nonce: bigint) =>
  ({
    callData: "0x1234",
    callGasLimit: 100_000n,
    maxFeePerGas: 2_000_000_000n,
    maxPriorityFeePerGas: 1_000_000_000n,
    nonce,
    preVerificationGas: 30_000n,
    sender: account,
    signature: "0x",
    verificationGasLimit: 200_000n
  }) satisfies UserOperation<"0.9">

const managementPublicKey = `0x04${"66".repeat(64)}` as Hex
const managementSignerId = getSliceWalletP256SignerId(managementPublicKey)
const managementPolicy = createSliceStoreManagementPolicyDescriptor({
  account,
  chainId: base.id,
  expiresAt: 2_000_000_000,
  startsAt: 1_999_996_400
})
const managementSession = {
  account,
  chainId: base.id,
  coSignerAddress: signer,
  expiresAt: managementPolicy.validUntil,
  grantKind: "management",
  permissionId: getWalletPermissionId(managementPolicy, managementSignerId),
  policy: managementPolicy,
  publicKey: managementPublicKey,
  signerId: managementSignerId
} satisfies SliceWalletFrameSession

/** A co-signer a removed or refused key must never reach. */
const refusingManagementCoSigner = {
  coSign: mock(async (): Promise<SliceWalletManagementCoSignResult> => {
    throw new Error("A removed key must not be co-signed.")
  })
} satisfies SliceWalletManagementCoSignerClient

const checkoutPublicKey = `0x04${"55".repeat(64)}` as Hex
const checkoutSignerId = getSliceWalletP256SignerId(checkoutPublicKey)
const checkoutPolicy = createSliceCheckoutPolicyDescriptor({
  account,
  chainId: base.id,
  expiresAt: 2_000_000_000,
  startsAt: 1_999_996_400
})
const checkoutSession = {
  account,
  chainId: base.id,
  checkout: {
    allowanceUsdMicros: "100000000"
  },
  coSignerAddress: signer,
  expiresAt: checkoutPolicy.validUntil,
  grantKind: "checkout",
  permissionId: getWalletPermissionId(checkoutPolicy, checkoutSignerId),
  policy: checkoutPolicy,
  publicKey: checkoutPublicKey,
  signerId: checkoutSignerId
} satisfies SliceWalletFrameSession

describe("Kernel v4 permission lifecycle", () => {
  test("installs policies before the signer in one package batch", async () => {
    const result = await buildSliceWalletPermissionInstallCalls({
      account,
      client: undeployedClient,
      session
    })
    expect(result.calls).toHaveLength(1)
    const decoded = decodeFunctionData({
      abi: kernelAccountAbi,
      data: result.calls[0]?.data ?? "0x"
    })
    expect(decoded.functionName).toBe("installModule")
    if (decoded.functionName !== "installModule") {
      throw new Error("Expected a Kernel module installation call.")
    }
    const installs = decoded.args[0]
    if (typeof installs === "bigint") {
      throw new Error("Expected a Kernel installation package batch.")
    }
    expect(installs.map((install) => install.moduleType)).toEqual([
      5n,
      5n,
      5n,
      5n,
      5n,
      6n
    ])
    expect(installs[3]?.module).toBe(sliceWalletKernelAddresses.gasPolicy)

    // A limited token adds SpendingLimitHook, installed after the signer.
    const limited = await buildSliceWalletPermissionInstallCalls({
      account,
      client: undeployedClient,
      session: {
        ...session,
        policy: {
          ...session.policy,
          spendingLimits: [
            { allowance: 10n ** 16n, periodSec: 86_400, token: zeroAddress }
          ]
        }
      }
    })
    const limitedCall = decodeFunctionData({
      abi: kernelAccountAbi,
      data: limited.calls[0]?.data ?? "0x"
    })
    if (
      limitedCall.functionName !== "installModule" ||
      typeof limitedCall.args[0] === "bigint"
    ) {
      throw new Error("Expected a Kernel installation package batch.")
    }
    expect(
      limitedCall.args[0].map((install) => [install.moduleType, install.module])
    ).toEqual([
      [5n, sliceWalletKernelAddresses.scopedCallPolicy],
      [5n, sliceWalletKernelAddresses.timestampPolicy],
      [5n, sliceWalletKernelAddresses.rateLimitPolicy],
      [5n, sliceWalletKernelAddresses.gasPolicy],
      [5n, sliceWalletKernelAddresses.denySignaturePolicy],
      [6n, sliceWalletKernelAddresses.webAuthnSigner],
      [11n, sliceWalletKernelAddresses.spendingLimitHook]
    ])
  })

  test("burns an unused enable authorization with the install nonce", async () => {
    const result = await buildSliceWalletPermissionRevocationCalls({
      account,
      client: undeployedClient,
      enableNonce: 0n,
      session
    })
    expect(result.calls).toHaveLength(1)
    const decoded = decodeFunctionData({
      abi: kernelAccountAbi,
      data: result.calls[0]?.data ?? "0x"
    })
    expect(decoded.functionName).toBe("setNonce")
    expect(decoded.args).toEqual([0n, 1n])
  })

  test.each([false, true])(
    "co-signs checkout operations without opening a user ceremony (empty paymaster estimates: %s)",
    async (emptyPaymasterEstimates) => {
      const proposalHash = `0x${"66".repeat(32)}` as Hex
      const userOperationHash = `0x${"67".repeat(32)}` as Hex
      const frameMethods: string[] = []
      const frameClient = {
        destroy: () => undefined,
        request: mock(async (request) => {
          frameMethods.push(request.method)
          if (request.method === "signCoSignRequest") {
            return {
              proofSignature: `0x${"88".repeat(64)}` as Hex,
              proposalHash,
              signature: `0x${"99".repeat(64)}` as Hex,
              userOperationHash
            }
          }
          throw new Error(`Unexpected frame request: ${request.method}`)
        })
      } satisfies SliceWalletSignerFrameClient
      const createChallenge = mock(async () => ({
        challenge: `0x${"aa".repeat(32)}` as Hex,
        challengeExpiresAt: 1_999_999_980,
        challengeIssuedAt: 1_999_999_900,
        validUntil: 1_999_999_970,
        windowEndExclusive: 2_000_000_000,
        windowId: "lifetime",
        windowStart: 0
      }))
      const coSign = mock(async () => ({
        coSignature: `0x${"bb".repeat(64)}` as Hex,
        currency: "USD" as const,
        proposalHash,
        remainingMicros: "90000000",
        userOperationHash,
        validUntil: 1_999_999_970
      }))
      // A payment installed the key: it signs as is, without an approval.
      const { client } = createDeployedClient({
        installNonce: 0n,
        installed: true
      })
      const accountClient = await createSliceWalletPermissionAccount({
        accountIndex: 0n,
        address: account,
        checkoutCoSigner: {
          coSign,
          createChallenge
        },
        client,
        credential,
        walletPermissionId: "permission-1",
        frameClient,
        mode: "checkout",
        maxAccountFeeWei: 660_000_000_000_000n,
        session: checkoutSession
      })
      const nonce = await accountClient.getNonce()
      expect(decodeKernelNonce(nonce)).toMatchObject({
        permissionId: checkoutSession.permissionId,
        validationMode: 0
      })
      const operation = {
        callData: "0x1234",
        callGasLimit: 100_000n,
        maxFeePerGas: 2_000_000_000n,
        maxPriorityFeePerGas: 1_000_000_000n,
        nonce,
        preVerificationGas: 30_000n,
        sender: account,
        signature: "0x",
        verificationGasLimit: 200_000n
      } satisfies UserOperation<"0.9">
      const preparedSignature = await accountClient.getStubSignature(operation)

      await expect(
        accountClient.signUserOperation({
          ...operation,
          maxFeePerGas: operation.maxFeePerGas + 1n
        })
      ).rejects.toThrow("The Faster checkout fee exceeds the reviewed maximum.")
      expect(createChallenge).not.toHaveBeenCalled()
      expect(frameMethods).toEqual([])
      const signed = await accountClient.signUserOperation({
        ...operation,
        chainId: base.id,
        ...(emptyPaymasterEstimates
          ? {
              paymasterData: "0x",
              paymasterVerificationGasLimit: 0n,
              paymasterPostOpGasLimit: 0n
            }
          : {}),
        signature: preparedSignature
      })

      // The stub is the static dummy: the frame signs only the payment.
      expect(frameMethods).toEqual(["signCoSignRequest"])
      expect(createChallenge).toHaveBeenCalledWith("permission-1")
      expect(coSign).toHaveBeenCalledWith(
        expect.objectContaining({
          walletPermissionId: "permission-1",
          proofSignature: `0x${"88".repeat(64)}`,
          userOperation: {
            callData: operation.callData,
            callGasLimit: operation.callGasLimit,
            maxFeePerGas: operation.maxFeePerGas,
            maxPriorityFeePerGas: operation.maxPriorityFeePerGas,
            nonce,
            preVerificationGas: operation.preVerificationGas,
            sender: account,
            verificationGasLimit: operation.verificationGasLimit
          }
        })
      )
      expect(signed).toMatch(/^0x[0-9a-f]+$/)
      await expect(
        accountClient.signUserOperation({
          ...operation,
          paymasterData: "0xabcd"
        })
      ).rejects.toThrow("Paymaster fields require a paymaster address.")
      expect(createChallenge).toHaveBeenCalledTimes(1)
      expect(coSign).toHaveBeenCalledTimes(1)
      // A paymaster pays, so the cap on the account's fee doesn't apply.
      await accountClient.signUserOperation({
        ...operation,
        maxFeePerGas: operation.maxFeePerGas + 1n,
        paymaster: account
      })
      expect(coSign).toHaveBeenCalledTimes(2)
    }
  )
  test("rejects a removed checkout key before its proposal or co-signature, and retires it once", async () => {
    // Uninstalled, and a payment installed it without an approval to re-enable it.
    const { client, reads } = createDeployedClient({
      installNonce: 1n,
      installed: false
    })
    const { frameClient, methods } = createRecordingFrame()
    const createChallenge = mock(async () => {
      throw new Error("A removed key must not ask the co-signer.")
    })
    const onExecutionKeyRemoved = mock(async () => undefined)
    const accountClient = await createSliceWalletPermissionAccount({
      accountIndex: 0n,
      address: account,
      checkoutCoSigner: {
        coSign: mock(async () => {
          throw new Error("A removed key must not be co-signed.")
        }),
        createChallenge
      },
      client,
      credential,
      walletPermissionId: "permission-1",
      frameClient,
      mode: "checkout",
      onExecutionKeyRemoved,
      session: checkoutSession
    })

    // One read serves the operation's nonce, stub and signature.
    const nonce = await accountClient.getNonce()
    expect(reads).toEqual({ code: 1, entryPointNonce: 1, keyState: 1 })
    const operation = unsignedOperation(nonce)
    const error = await accountClient.getStubSignature(operation).then(
      () => null,
      (caught: Error) => caught
    )
    expect(error).toBeInstanceOf(SliceWalletExecutionKeyRemovedError)
    expect(error).toMatchObject({
      account,
      chainId: base.id,
      code: "execution_key_removed",
      permissionId: checkoutSession.permissionId
    })
    expect(reads).toEqual({ code: 1, entryPointNonce: 1, keyState: 1 })

    // Every later operation rejects the same way, without reading again.
    await expect(
      accountClient.signUserOperation({ ...operation, chainId: base.id })
    ).rejects.toBeInstanceOf(SliceWalletExecutionKeyRemovedError)
    await expect(accountClient.getNonce()).rejects.toBeInstanceOf(
      SliceWalletExecutionKeyRemovedError
    )
    await expect(
      accountClient.getStubSignature(unsignedOperation(nonce + 1n))
    ).rejects.toBeInstanceOf(SliceWalletExecutionKeyRemovedError)
    expect(reads).toEqual({ code: 1, entryPointNonce: 1, keyState: 1 })

    expect(methods).toEqual([])
    expect(createChallenge).not.toHaveBeenCalled()
    expect(onExecutionKeyRemoved).toHaveBeenCalledTimes(1)
    expect(onExecutionKeyRemoved).toHaveBeenCalledWith({
      permissionId: checkoutSession.permissionId,
      state: { installNonce: 1n, status: "removed" }
    })
  })

  test("reads a removed key once per operation nonce without getNonce", async () => {
    const { client, reads } = createDeployedClient({
      installNonce: 0n,
      installed: false
    })
    const { frameClient, methods } = createRecordingFrame()
    const accountClient = await createSliceWalletPermissionAccount({
      accountIndex: 0n,
      address: account,
      checkoutCoSigner: {
        coSign: mock(async () => {
          throw new Error("A removed key must not be co-signed.")
        }),
        createChallenge: mock(async () => {
          throw new Error("A removed key must not ask the co-signer.")
        })
      },
      client,
      credential,
      walletPermissionId: "permission-1",
      frameClient,
      mode: "checkout",
      session: checkoutSession
    })
    const nonce =
      getKernelPermissionNonceKey({
        enable: true,
        permissionId: checkoutSession.permissionId
      }) << 64n
    await expect(
      accountClient.signUserOperation({
        ...unsignedOperation(nonce),
        chainId: base.id
      })
    ).rejects.toBeInstanceOf(SliceWalletExecutionKeyRemovedError)
    expect(reads).toEqual({ code: 1, entryPointNonce: 0, keyState: 1 })
    expect(methods).toEqual([])
  })

  test("rejects a management key whose approval another install burned", async () => {
    // Approved at install nonce 2; the account has moved on to 3.
    const { client, reads } = createDeployedClient({
      installNonce: 3n,
      installed: false
    })
    const { frameClient, methods } = createRecordingFrame()
    const onExecutionKeyRemoved = mock(() => undefined)
    const accountClient = await createSliceWalletPermissionAccount({
      accountIndex: 0n,
      address: account,
      client,
      credential,
      enableNonce: 2n,
      enableSignature: "0x1234",
      frameClient,
      managementCoSigner: refusingManagementCoSigner,
      mode: "management",
      onExecutionKeyRemoved,
      session: managementSession,
      walletPermissionId: "management-1"
    })
    const nonce = await accountClient.getNonce()
    await expect(
      accountClient.getStubSignature(unsignedOperation(nonce))
    ).rejects.toBeInstanceOf(SliceWalletExecutionKeyRemovedError)
    await expect(
      accountClient.signUserOperation({
        ...unsignedOperation(nonce),
        chainId: base.id
      })
    ).rejects.toBeInstanceOf(SliceWalletExecutionKeyRemovedError)
    expect(methods).toEqual([])
    expect(reads.keyState).toBe(1)
    expect(onExecutionKeyRemoved).toHaveBeenCalledTimes(1)
    expect(onExecutionKeyRemoved).toHaveBeenCalledWith({
      permissionId: managementSession.permissionId,
      state: { installNonce: 3n, status: "removed" }
    })
  })

  test("still rejects a removed key when retiring it fails", async () => {
    const { client } = createDeployedClient({
      installNonce: 1n,
      installed: false
    })
    const accountClient = await createSliceWalletPermissionAccount({
      accountIndex: 0n,
      address: account,
      client,
      credential,
      enableNonce: 0n,
      enableSignature: "0x1234",
      managementCoSigner: refusingManagementCoSigner,
      managementSigner: {
        signCoSignRequest: async () => {
          throw new Error("A removed key must not be signed for.")
        },
        signManagementOperation: async () => {
          throw new Error("A removed key must not be signed for.")
        }
      },
      mode: "management",
      onExecutionKeyRemoved: async () => {
        throw new Error("Storage is unavailable.")
      },
      session: managementSession,
      walletPermissionId: "management-1"
    })
    await expect(
      accountClient.getStubSignature(
        unsignedOperation(await accountClient.getNonce())
      )
    ).rejects.toBeInstanceOf(SliceWalletExecutionKeyRemovedError)
  })

  test("sends a store-management key's calls behind executeUserOp, which the signer frame's check reads", async () => {
    const { client } = createDeployedClient({
      installNonce: 2n,
      installed: true
    })
    const accountClient = await createSliceWalletPermissionAccount({
      accountIndex: 0n,
      address: account,
      client,
      credential,
      frameClient: {
        destroy: () => undefined,
        request: async () => ({
          proposalHash: `0x${"66".repeat(32)}` as Hex,
          signature: `0x${"77".repeat(64)}` as Hex
        })
      },
      managementCoSigner: refusingManagementCoSigner,
      mode: "management",
      session: managementSession,
      walletPermissionId: "management-1"
    })
    const calls = [
      {
        data: "0x12345678" as Hex,
        to: `0x${"ab".repeat(20)}` as Hex,
        value: 0n
      }
    ]
    const callData = await accountClient.encodeCalls(calls)
    // Kernel runs a hooked permission's execution only behind executeUserOp.
    expect(callData.slice(0, 10)).toBe(kernelExecuteUserOpSelector)
    // What the signer frame decodes before signing it (decodeScopedCalls).
    expect(decodeErc7579WalletCalls(callData)).toEqual(calls)
  })

  test("enables a key with its unspent approval at the account's install nonce", async () => {
    const { client, reads } = createDeployedClient({
      installNonce: 2n,
      installed: false
    })
    const frameMethods: string[] = []
    const proposalHash = `0x${"66".repeat(32)}` as Hex
    const userOperationHash = `0x${"67".repeat(32)}` as Hex
    const frameClient = {
      destroy: () => undefined,
      request: async (request) => {
        frameMethods.push(request.method)
        return {
          proposalHash,
          signature: `0x${"77".repeat(64)}` as Hex,
          userOperationHash
        }
      }
    } satisfies SliceWalletSignerFrameClient
    const coSign = mock(async ({ validUntil }: { validUntil: number }) => ({
      coSignature: `0x${"bb".repeat(65)}` as Hex,
      feeQuote: { currency: "EUR" as const, price: 1800 },
      proposalHash,
      userOperationHash,
      validUntil
    }))
    const onExecutionKeyRemoved = mock(() => undefined)
    const accountClient = await createSliceWalletPermissionAccount({
      accountIndex: 0n,
      address: account,
      client,
      credential,
      enableNonce: 2n,
      enableSignature: "0xabcd",
      frameClient,
      managementCoSigner: { coSign },
      mode: "management",
      onExecutionKeyRemoved,
      session: managementSession,
      walletPermissionId: "management-1"
    })
    const nonce = await accountClient.getNonce()
    // Enable mode: the nonce key's first byte.
    expect(decodeKernelNonce(nonce).validationMode).toBe(0x08)
    const decodeEnable = (signature: Hex) =>
      decodeAbiParameters(
        [
          { name: "nonce", type: "uint256" },
          {
            components: [
              { name: "moduleType", type: "uint256" },
              { name: "module", type: "address" },
              { name: "moduleData", type: "bytes" },
              { name: "internalData", type: "bytes" }
            ],
            name: "packages",
            type: "tuple[]"
          },
          { name: "enableSignature", type: "bytes" },
          { name: "userOpSignature", type: "bytes" }
        ],
        signature
      )
    const [stubNonce, stubPackages, stubApproval] = decodeEnable(
      await accountClient.getStubSignature(unsignedOperation(nonce))
    )
    expect(stubNonce).toBe(2n)
    expect(stubPackages.length).toBeGreaterThan(0)
    expect(stubApproval).toBe("0xabcd")
    const operation = { ...unsignedOperation(nonce), chainId: base.id }
    const [signedNonce, , signedApproval, userOperationSignature] =
      decodeEnable(await accountClient.signUserOperation(operation))
    expect(accountClient.takeFeeQuote?.({ ...operation })).toBeUndefined()
    expect(accountClient.takeFeeQuote?.(operation)).toEqual({
      currency: "EUR",
      price: 1800
    })
    expect(accountClient.takeFeeQuote?.(operation)).toBeUndefined()
    expect(signedNonce).toBe(2n)
    expect(signedApproval).toBe("0xabcd")
    // The key's proposal, then Slice's co-signature over the same operation.
    expect(userOperationSignature).toContain(
      `${"77".repeat(64)}${"bb".repeat(65)}`
    )
    expect(frameMethods).toEqual(["signManagementOperation"])
    expect(coSign).toHaveBeenCalledTimes(1)
    expect(reads).toEqual({ code: 1, entryPointNonce: 1, keyState: 1 })
    expect(onExecutionKeyRemoved).not.toHaveBeenCalled()
  })

  describe("a store-management key's operations, co-signed by Slice", () => {
    // Inside the management session's window (1_999_996_400 to 2_000_000_000).
    const now = 1_999_998_000
    const coSignature = `0x${"bb".repeat(65)}` as Hex
    /** The permission signature's parts: one empty signature per policy, then the signer's. */
    const decodePermissionSignature = (signature: Hex) =>
      decodeAbiParameters(
        [{ name: "signatures", type: "bytes[]" }],
        signature
      )[0]
    /** A hosted store-management key on a deployed account that holds it. */
    const createManagementAccount = async ({
      coSign,
      onExecutionKeyRemoved
    }: {
      coSign: (
        session: SliceWalletFrameSession
      ) => SliceWalletManagementCoSignerClient["coSign"]
      onExecutionKeyRemoved?: () => void
    }) => {
      const key = await generateSliceWalletP256KeyPair()
      const session = {
        ...managementSession,
        permissionId: getWalletPermissionId(managementPolicy, key.signerId),
        publicKey: key.publicKeyHex,
        signerId: key.signerId
      } satisfies SliceWalletFrameSession
      const signer = createSliceWalletCosignedSigner({
        appOrigin: "https://id.slice.so",
        privateKey: key.privateKey,
        session
      })
      const signManagementOperation = mock(signer.signManagementOperation)
      const managementCoSigner = { coSign: mock(coSign(session)) }
      const { client } = createDeployedClient({
        installNonce: 2n,
        installed: true
      })
      const accountClient = await createSliceWalletPermissionAccount({
        accountIndex: 0n,
        address: account,
        client,
        credential,
        managementCoSigner,
        managementSigner: { ...signer, signManagementOperation },
        mode: "management",
        ...(onExecutionKeyRemoved === undefined
          ? {}
          : { onExecutionKeyRemoved }),
        session,
        walletPermissionId: "management-1"
      })
      // A call its policy allows: one of ProductsModule's, any arguments.
      const allowed = managementPolicy.calls.find(
        (rule) =>
          rule.parameterRules.length === 0 &&
          rule.target !== zeroAddress &&
          rule.selector !== configureHookSelector
      )
      if (allowed === undefined) throw new Error("Expected a store call rule.")
      const callData = await accountClient.encodeCalls([
        {
          data: concat([allowed.selector, pad("0x01", { size: 32 })]),
          to: allowed.target,
          value: 0n
        }
      ])
      const operation = {
        ...unsignedOperation(await accountClient.getNonce()),
        callData
      }
      return {
        accountClient,
        coSign: managementCoSigner.coSign,
        key,
        operation,
        session,
        signManagementOperation
      }
    }
    /** What Slice's co-signer answers for an operation the key proposed. */
    const honestCoSigner =
      (session: SliceWalletFrameSession) =>
      async ({
        userOperation,
        validUntil
      }: {
        userOperation: SliceWalletUnsignedUserOperation
        validUntil: number
      }) => ({
        coSignature,
        proposalHash: hashSliceWalletSessionProposal({
          account,
          callData: userOperation.callData,
          chainId: base.id,
          nonce: userOperation.nonce,
          permissionId: session.permissionId,
          validUntil
        }),
        userOperationHash: getUserOperationHash({
          chainId: base.id,
          entryPointAddress: sliceWalletEntryPoint.address,
          entryPointVersion: sliceWalletEntryPoint.version,
          userOperation: { ...userOperation, signature: "0x" }
        }),
        validUntil
      })

    test("estimates with the signer's dummy signature, then signs the key's proposal with Slice's co-signature for two minutes", async () => {
      setSystemTime(new Date(now * 1_000))
      try {
        const {
          accountClient,
          coSign,
          key,
          operation,
          session,
          signManagementOperation
        } = await createManagementAccount({ coSign: honestCoSigner })
        const proposalAt = (validUntil: number) =>
          hashSliceWalletSessionProposal({
            account,
            callData: operation.callData,
            chainId: base.id,
            nonce: operation.nonce,
            permissionId: session.permissionId,
            validUntil
          })

        // The stub is the signer's dummy signature, with no proposal the
        // key signed: one would authorize the calls until the session ends.
        const stub = decodePermissionSignature(
          await accountClient.getStubSignature(operation)
        )
        expect(stub.at(-1)).toBe(cosignedSessionDummySignature)
        expect(signManagementOperation).not.toHaveBeenCalled()

        const signature = await accountClient.signUserOperation({
          ...operation,
          chainId: base.id,
          signature: "0x"
        })
        const validUntil = now + 120
        const unsigned = {
          callData: operation.callData,
          callGasLimit: operation.callGasLimit,
          maxFeePerGas: operation.maxFeePerGas,
          maxPriorityFeePerGas: operation.maxPriorityFeePerGas,
          nonce: operation.nonce,
          preVerificationGas: operation.preVerificationGas,
          sender: account,
          verificationGasLimit: operation.verificationGasLimit
        }
        expect(signManagementOperation).toHaveBeenCalledTimes(1)
        expect(signManagementOperation).toHaveBeenCalledWith({
          session: { account, chainId: base.id, grantKind: "management" },
          userOperation: unsigned,
          validUntil
        })
        expect(coSign).toHaveBeenCalledTimes(1)
        const [coSignRequest] = coSign.mock.calls[0] ?? []
        expect(coSignRequest).toEqual({
          signature: expect.stringMatching(/^0x[0-9a-f]{128}$/),
          userOperation: unsigned,
          validUntil,
          walletPermissionId: "management-1"
        })

        // No policy signs; the signer's part is the key's P-256 proposal,
        // Slice's 65-byte co-signature and the six-byte deadline.
        const parts = decodePermissionSignature(signature)
        // ScopedCallPolicy and TimestampPolicy: no DenySignaturePolicy.
        expect(parts.slice(0, -1)).toEqual(["0x", "0x"])
        const signerSignature = parts.at(-1) ?? "0x"
        expect(size(signerSignature)).toBe(135)
        expect(slice(signerSignature, 0, 64)).toBe(coSignRequest?.signature)
        expect(
          await verifySliceWalletP256({
            message: hexToBytes(proposalAt(validUntil)),
            publicKey: key.publicKeyHex,
            signature: slice(signerSignature, 0, 64)
          })
        ).toBe(true)
        expect(slice(signerSignature, 64, 129)).toBe(coSignature)
        expect(slice(signerSignature, 129)).toBe(toHex(validUntil, { size: 6 }))
      } finally {
        setSystemTime()
      }
    })

    test("ends the co-signature a second before the key does", async () => {
      // Sixty seconds before the session ends: two minutes would outlast it.
      setSystemTime(new Date((managementPolicy.validUntil - 60) * 1_000))
      try {
        const { accountClient, coSign, operation } =
          await createManagementAccount({ coSign: honestCoSigner })
        const signature = await accountClient.signUserOperation({
          ...operation,
          chainId: base.id
        })
        const validUntil = managementPolicy.validUntil - 1
        expect(coSign.mock.calls[0]?.[0]).toMatchObject({ validUntil })
        expect(
          slice(decodePermissionSignature(signature).at(-1) ?? "0x", 129)
        ).toBe(toHex(validUntil, { size: 6 }))
      } finally {
        setSystemTime()
      }
    })

    test("refuses a co-signature for another operation", async () => {
      setSystemTime(new Date(now * 1_000))
      try {
        const onExecutionKeyRemoved = mock(() => undefined)
        const { accountClient, operation } = await createManagementAccount({
          coSign: (session) => async (input) => ({
            ...(await honestCoSigner(session)(input)),
            userOperationHash: `0x${"99".repeat(32)}`
          }),
          onExecutionKeyRemoved
        })
        await expect(
          accountClient.signUserOperation({ ...operation, chainId: base.id })
        ).rejects.toThrow(
          "Slice co-signer response does not match the signed operation."
        )
        expect(onExecutionKeyRemoved).not.toHaveBeenCalled()
      } finally {
        setSystemTime()
      }
    })

    test("retires a key Slice no longer co-signs, once, as a key the account removed", async () => {
      setSystemTime(new Date(now * 1_000))
      try {
        const onExecutionKeyRemoved = mock(() => undefined)
        const {
          accountClient,
          coSign,
          operation,
          session,
          signManagementOperation
        } = await createManagementAccount({
          coSign: () => async () => {
            throw new SliceWalletExecutionRequestError(
              404,
              "wallet_permission_not_found",
              JSON.stringify({ error: "wallet_permission_not_found" })
            )
          },
          onExecutionKeyRemoved
        })
        const error = await accountClient
          .signUserOperation({ ...operation, chainId: base.id })
          .then(
            () => null,
            (caught: Error) => caught
          )
        expect(error).toBeInstanceOf(SliceWalletExecutionKeyRemovedError)
        expect(error).toMatchObject({
          account,
          chainId: base.id,
          code: "execution_key_removed",
          permissionId: session.permissionId
        })
        expect(onExecutionKeyRemoved).toHaveBeenCalledTimes(1)
        expect(onExecutionKeyRemoved).toHaveBeenCalledWith({
          permissionId: session.permissionId,
          state: { installNonce: 2n, status: "installed" }
        })
        // Every later operation rejects the same way, asking no one.
        await expect(
          accountClient.signUserOperation({ ...operation, chainId: base.id })
        ).rejects.toBeInstanceOf(SliceWalletExecutionKeyRemovedError)
        expect(signManagementOperation).toHaveBeenCalledTimes(1)
        expect(coSign).toHaveBeenCalledTimes(1)
        expect(onExecutionKeyRemoved).toHaveBeenCalledTimes(1)
      } finally {
        setSystemTime()
      }
    })

    test("passes on any other co-signer failure and keeps the key", async () => {
      setSystemTime(new Date(now * 1_000))
      try {
        const unavailable = new SliceWalletExecutionRequestError(
          503,
          "verification_unavailable",
          JSON.stringify({ error: "verification_unavailable" })
        )
        const onExecutionKeyRemoved = mock(() => undefined)
        const { accountClient, coSign, operation } =
          await createManagementAccount({
            coSign: () => async () => {
              throw unavailable
            },
            onExecutionKeyRemoved
          })
        await expect(
          accountClient.signUserOperation({ ...operation, chainId: base.id })
        ).rejects.toBe(unavailable)
        // The key stays: the next operation asks Slice again.
        await expect(
          accountClient.signUserOperation({ ...operation, chainId: base.id })
        ).rejects.toBe(unavailable)
        expect(coSign).toHaveBeenCalledTimes(2)
        expect(onExecutionKeyRemoved).not.toHaveBeenCalled()
      } finally {
        setSystemTime()
      }
    })
  })
})
