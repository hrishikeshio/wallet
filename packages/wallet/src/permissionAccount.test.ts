import { describe, expect, mock, test } from "bun:test"
import { createPublicClient, custom, decodeFunctionData, type Hex } from "viem"
import type { UserOperation } from "viem/account-abstraction"
import { base } from "viem/chains"
import {
  createSliceWalletPermissionAccount,
  isSliceWalletPermissionInstalled
} from "./permissionAccount"
import {
  buildSliceWalletPermissionInstallCalls,
  buildSliceWalletPermissionRevocationCalls,
  createNativeTransferCallRule,
  createSliceCheckoutPolicyDescriptor,
  getSliceWalletP256SignerId,
  getWalletPermissionId,
  type SliceWalletFrameSession
} from "./protocol/index"
import {
  getKernelPermissionNonceKey,
  kernelAccountAbi
} from "./protocol/kernel"
import type { SliceWalletSignerFrameClient } from "./types"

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
    calls: [
      createNativeTransferCallRule({ maximumValue: 1n, recipient: signer })
    ],
    chainId: base.id,
    grantKind: "generic",
    rateLimit: { count: 1, intervalSec: 60 },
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
    allowanceUsdMicros: "100000000",
    coSignerAddress: signer
  },
  expiresAt: checkoutPolicy.validUntil,
  grantKind: "checkout",
  permissionId: getWalletPermissionId(checkoutPolicy, checkoutSignerId),
  policy: checkoutPolicy,
  publicKey: checkoutPublicKey,
  signerId: checkoutSignerId
} satisfies SliceWalletFrameSession

describe("Kernel v4 permission lifecycle", () => {
  test("matches configured permission identity", () => {
    expect(
      isSliceWalletPermissionInstalled({
        configuredSigner: signer,
        expectedSigner: signer,
        selectorAllowed: true
      })
    ).toBe(true)
    expect(
      isSliceWalletPermissionInstalled({
        configuredSigner: signer,
        expectedSigner: signer,
        selectorAllowed: false
      })
    ).toBe(false)
  })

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
      6n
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
          if (request.method === "signCheckoutProposal") {
            return {
              proposalHash,
              signature: `0x${"77".repeat(64)}` as Hex
            }
          }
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
        proposalHash,
        remainingUsdMicros: "90000000",
        userOperationHash,
        validUntil: 1_999_999_970
      }))
      const accountClient = await createSliceWalletPermissionAccount({
        accountIndex: 0n,
        address: account,
        checkoutCoSigner: {
          coSign,
          createChallenge
        },
        client: undeployedClient,
        credential: {
          credentialIdHash: `0x${"88".repeat(32)}`,
          publicKey: `0x04${"99".repeat(64)}`
        },
        delegationId: "delegation-1",
        enableSignature: "0x1234",
        frameClient,
        mode: "checkout",
        session: checkoutSession
      })
      const nonce =
        getKernelPermissionNonceKey({
          enable: true,
          permissionId: checkoutSession.permissionId
        }) << 64n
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

      expect(frameMethods).toEqual([
        "signCheckoutProposal",
        "signCoSignRequest"
      ])
      expect(createChallenge).toHaveBeenCalledWith("delegation-1")
      expect(coSign).toHaveBeenCalledWith(
        expect.objectContaining({
          delegationId: "delegation-1",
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
    }
  )
})
