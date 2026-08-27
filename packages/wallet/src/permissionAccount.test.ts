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
import { isSliceWalletSimulationSignature } from "./simulation"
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

  test("canonicalizes the real checkout proposal stub for enable-mode simulation", async () => {
    let simulationSignature: Hex | undefined
    const frameClient = {
      destroy: () => undefined,
      request: mock(async (request) => {
        if (request.method === "signCheckoutProposal") {
          return {
            proposalHash: `0x${"66".repeat(32)}` as Hex,
            signature: `0x${"77".repeat(64)}` as Hex
          }
        }
        throw new Error(`Unexpected frame request: ${request.method}`)
      })
    } satisfies SliceWalletSignerFrameClient
    const accountClient = await createSliceWalletPermissionAccount({
      accountIndex: 0n,
      address: account,
      checkoutCeremony: {
        authorize: async (_userOperation, signature) => {
          simulationSignature = signature
          throw new Error("Stop after checkout ceremony authorization.")
        },
        close: () => undefined,
        update: () => undefined
      },
      checkoutCoSigner: {
        coSign: async () => {
          throw new Error("Checkout co-signing should not be reached.")
        },
        createChallenge: async () => {
          throw new Error("Checkout challenge creation should not be reached.")
        }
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

    await expect(
      accountClient.signUserOperation({
        ...operation,
        chainId: base.id,
        signature: preparedSignature
      })
    ).rejects.toThrow("Stop after checkout ceremony authorization.")
    if (simulationSignature === undefined) {
      throw new Error("Checkout simulation signature was not captured.")
    }
    expect(simulationSignature).not.toBe(preparedSignature)
    expect(isSliceWalletSimulationSignature(nonce, simulationSignature)).toBe(
      true
    )
  })
})
