import { describe, expect, mock, test } from "bun:test"
import {
  type Address,
  bytesToHex,
  decodeFunctionData,
  hexToBigInt,
  hexToBytes,
  isAddressEqual,
  keccak256,
  maxUint256,
  slice,
  toHex,
  zeroAddress
} from "viem"
import {
  assertSliceWalletAppAccountCalls,
  getSliceWalletGrantRevocationProofMessage,
  readSliceWalletGrantRevocation
} from "../appAccountCalls"
import { signSliceWalletP256 } from "../p256"
import {
  buildSliceWalletPermissionRevocationCalls,
  createPermit2AllowanceCallRules,
  encodeSliceWalletPermissionInstallCall,
  getSliceWalletP256SignerId,
  getWalletPermissionId,
  type SliceWalletFrameSession,
  sliceWalletPermit2Address,
  type WalletPolicyDescriptor
} from "../protocol/index"
import { kernelValidationManagementAbi } from "../protocol/kernel"
import { revokeSliceWalletGrantState } from "./grantRevocation"

describe("wallet grant revocation state", () => {
  test("keeps the grant retryable when the onchain uninstall fails", async () => {
    const uninstallError = new Error("bundler unavailable")
    const clearStored = mock(() => undefined)
    const clearSession = mock(async () => undefined)

    await expect(
      revokeSliceWalletGrantState({
        clearSession,
        clearStored,
        uninstall: async () => {
          throw uninstallError
        }
      })
    ).rejects.toBe(uninstallError)
    expect(clearSession).not.toHaveBeenCalled()
    expect(clearStored).not.toHaveBeenCalled()
  })

  test("does not touch frame state when the onchain revocation fails", async () => {
    const uninstallError = new Error("bundler unavailable")
    const clearSession = mock(async () => {
      throw new Error("frame unavailable")
    })
    const clearStored = mock(() => undefined)

    await expect(
      revokeSliceWalletGrantState({
        clearSession,
        clearStored,
        uninstall: async () => {
          throw uninstallError
        }
      })
    ).rejects.toBe(uninstallError)
    expect(clearSession).not.toHaveBeenCalled()
    expect(clearStored).not.toHaveBeenCalled()
  })

  test("clears local state after an authoritative onchain uninstall", async () => {
    const clearStored = mock(() => undefined)

    await expect(
      revokeSliceWalletGrantState({
        clearSession: async () => {
          throw new Error("frame unavailable")
        },
        clearStored,
        uninstall: async () => true
      })
    ).resolves.toBeUndefined()
    expect(clearStored).toHaveBeenCalledTimes(1)
  })

  test("keeps a grant never installed retryable until its key is deleted", async () => {
    const frameError = new Error("frame unavailable")
    const clearStored = mock(() => undefined)

    await expect(
      revokeSliceWalletGrantState({
        clearSession: async () => {
          throw frameError
        },
        clearStored,
        uninstall: async () => false
      })
    ).rejects.toBe(frameError)
    expect(clearStored).not.toHaveBeenCalled()
  })
})

describe("the revocation the provider sends", () => {
  const account = "0x00000000000000000000000000000000000000aa" as const
  const recipient = "0x00000000000000000000000000000000000000bb" as const
  const chainId = 8453
  const policy = {
    account,
    calls: [
      {
        parameterRules: [],
        selector: "0x00000000",
        target: recipient,
        valueLimit: maxUint256
      }
    ],
    chainId,
    feeLimit: { allowance: 10n ** 15n, periodSec: 604_800 },
    grantKind: "generic",
    rateLimit: { count: 1, intervalSec: 3600 },
    spendingLimits: [],
    validAfter: 1_800_000_000,
    validUntil: 1_800_003_600,
    version: 1
  } as const

  // A grant with a spending limit: SpendingLimitHook, and a Permit2 allowance
  // its revocation sets to zero.
  const usdc = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913" as const
  const limitedPolicy = {
    ...policy,
    calls: createPermit2AllowanceCallRules({
      spender: recipient,
      token: usdc,
      validUntil: policy.validUntil
    }),
    spendingLimits: [{ allowance: 20_000_000n, periodSec: 86_400, token: usdc }]
  } satisfies WalletPolicyDescriptor

  /** A grant whose session key this test holds, as the signer frame does. */
  const grantKey = async (grantPolicy: WalletPolicyDescriptor = policy) => {
    const keys = await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"]
    )
    const publicKey = bytesToHex(
      new Uint8Array(await crypto.subtle.exportKey("raw", keys.publicKey))
    )
    const signerId = getSliceWalletP256SignerId(publicKey)
    const session: SliceWalletFrameSession = {
      account,
      chainId,
      expiresAt: grantPolicy.validUntil,
      grantKind: "generic",
      permissionId: getWalletPermissionId(grantPolicy, signerId),
      policy: grantPolicy,
      publicKey,
      signerId
    }
    return { privateKey: keys.privateKey, publicKey, session }
  }

  /** A chain holding the grant (or not), its key where its signer keeps it. */
  const chain = (session: SliceWalletFrameSession, installed: boolean) => {
    // The modules the grant installs, in install order, read from its install.
    const { args } = decodeFunctionData({
      abi: kernelValidationManagementAbi,
      data: encodeSliceWalletPermissionInstallCall(session).data
    })
    const installs = args[0] as readonly {
      module: Address
      moduleType: bigint
    }[]
    const policies = installs
      .filter(({ moduleType }) => moduleType === 5n)
      .map(({ module }) => module)
    const signer = installs.find(({ moduleType }) => moduleType === 6n)?.module
    const hook =
      installs.find(({ moduleType }) => moduleType === 11n)?.module ??
      zeroAddress
    const x = hexToBigInt(slice(session.publicKey, 1, 33))
    const y = hexToBigInt(slice(session.publicKey, 33))
    return {
      getCode: async () => "0x1234",
      multicall: async ({
        allowFailure,
        contracts
      }: {
        allowFailure: boolean
        contracts: readonly { functionName: string }[]
      }) =>
        contracts.map(({ functionName }) => {
          const result =
            functionName === "nonce"
              ? 4n
              : functionName === "isModuleInstalled"
                ? installed
                : functionName === "webAuthnSignerStorage"
                  ? [x, y]
                  : functionName === "configuration"
                    ? [0n, 0n, zeroAddress, false]
                    : {
                        installed,
                        nonce: 0,
                        policies: installed ? policies : [],
                        scopedExecutionHook: installed ? hook : zeroAddress,
                        signer: installed ? signer : zeroAddress
                      }
          return allowFailure ? { result, status: "success" } : result
        })
    } as never
  }

  test.each([
    ["without a spending limit", policy],
    ["with a spending limit and a Permit2 allowance", limitedPolicy]
  ] as const)(
    "uninstalls an installed grant whole, with its key's proof, %s",
    async (_, grantPolicy) => {
      const { privateKey, session } = await grantKey(grantPolicy)
      const client = chain(session, true)
      const { calls, installed } =
        await buildSliceWalletPermissionRevocationCalls({
          account,
          client,
          enableNonce: 4n,
          session
        })
      expect(installed).toBe(true)
      expect(readSliceWalletGrantRevocation({ account, calls })).toEqual([
        expect.objectContaining({ id: session.permissionId })
      ])
      const callData = keccak256(toHex("the operation's call data"))
      const signature = await signSliceWalletP256({
        key: privateKey,
        message: hexToBytes(
          getSliceWalletGrantRevocationProofMessage({
            account,
            callData,
            chainId,
            permissionId: session.permissionId
          })
        )
      })
      await assertSliceWalletAppAccountCalls({
        account,
        callData,
        calls,
        chainId,
        client,
        proofs: [{ permissionId: session.permissionId, signature }]
      })
      // A Permit2 allowance's grant ends with its lockdown, after its signer.
      expect(
        isAddressEqual(
          calls.at(-1)?.to ?? zeroAddress,
          sliceWalletPermit2Address
        )
      ).toBe(grantPolicy === limitedPolicy)
    }
  )

  test("reports a grant never used as not installed", async () => {
    const { session } = await grantKey()
    const { installed } = await buildSliceWalletPermissionRevocationCalls({
      account,
      client: chain(session, false),
      enableNonce: 4n,
      session
    })
    expect(installed).toBe(false)
  })
})
