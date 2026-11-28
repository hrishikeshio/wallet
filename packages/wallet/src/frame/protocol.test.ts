import { describe, expect, it } from "bun:test"
import { type Address, zeroAddress } from "viem"
import {
  createErc20TransferCallRule,
  createSliceCheckoutPolicyDescriptor,
  createSliceStoreManagementPolicyDescriptor,
  type SliceWalletProtocolValue
} from "../protocol/index"
import {
  parseSliceWalletCheckoutGrant,
  parseSliceWalletFrameRequest,
  parseSliceWalletUnsignedUserOperation
} from "./protocol"

const account = "0x1000000000000000000000000000000000000001" as Address
const recipient = "0x2000000000000000000000000000000000000002" as Address
// Base's USDC: app permissions name only allowlisted tokens.
const token = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913" as Address

const request = {
  id: "request-1",
  method: "createSession",
  params: {
    policy: {
      account,
      calls: [
        createErc20TransferCallRule({
          recipient,
          token
        })
      ],
      chainId: 8453,
      feeLimit: { allowance: 10n ** 15n, periodSec: 604_800 },
      grantKind: "generic",
      rateLimit: { count: 1, intervalSec: 60 },
      spendingLimits: [{ allowance: 20_000_000n, periodSec: 86_400, token }],
      validAfter: 100,
      validUntil: 200,
      version: 1
    }
  },
  version: 1
} as const satisfies SliceWalletProtocolValue

describe("signer-frame protocol parser", () => {
  it("accepts a canonical request", () => {
    expect(parseSliceWalletFrameRequest(request)).toMatchObject({
      id: "request-1",
      method: "createSession",
      params: {
        policy: {
          feeLimit: { allowance: 10n ** 15n, periodSec: 604_800 },
          spendingLimits: [{ allowance: 20_000_000n, periodSec: 86_400, token }]
        }
      },
      version: 1
    })
    const sponsor = "0x4000000000000000000000000000000000000004" as Address
    expect(
      parseSliceWalletFrameRequest({
        ...request,
        params: {
          policy: { ...request.params.policy, feeLimit: { sponsor } }
        }
      })
    ).toMatchObject({ params: { policy: { feeLimit: { sponsor } } } })
  })

  it("rejects unknown limit fields and an app grant without its limits", () => {
    for (const policy of [
      { ...request.params.policy, feeLimit: { sponsor: account, total: 1n } },
      {
        ...request.params.policy,
        spendingLimits: [
          {
            allowance: 1n,
            periodSec: 86_400,
            token,
            window: 0
          }
        ]
      }
    ]) {
      expect(() =>
        parseSliceWalletFrameRequest({ ...request, params: { policy } })
      ).toThrow("unknown field")
    }
    const { spendingLimits: _, ...withoutLimits } = request.params.policy
    expect(() =>
      parseSliceWalletFrameRequest({
        ...request,
        params: { policy: withoutLimits }
      })
    ).toThrow("requires its spending and fee limits")
  })

  it("rejects unknown top-level and nested policy fields", () => {
    expect(() =>
      parseSliceWalletFrameRequest({ ...request, publicKey: "0x1234" })
    ).toThrow("unknown field")
    expect(() =>
      parseSliceWalletFrameRequest({
        ...request,
        params: {
          policy: {
            ...request.params.policy,
            calls: [
              {
                ...request.params.policy.calls[0],
                callType: "delegatecall"
              }
            ]
          }
        }
      })
    ).toThrow("unknown field")
  })

  it("rejects parent-supplied signer identifiers", () => {
    expect(() =>
      parseSliceWalletFrameRequest({
        ...request,
        params: {
          ...request.params,
          signerId: account
        }
      })
    ).toThrow("unknown field")
  })

  it("accepts only an account for lock-state requests", () => {
    const lockRequest = {
      id: "lock-1",
      method: "lockAccount",
      params: { account },
      version: 1
    } as const satisfies SliceWalletProtocolValue
    expect(parseSliceWalletFrameRequest(lockRequest)).toEqual(lockRequest)
    expect(
      parseSliceWalletFrameRequest({
        ...lockRequest,
        id: "state-1",
        method: "getAccountLockState"
      })
    ).toMatchObject({ method: "getAccountLockState", params: { account } })
    expect(() =>
      parseSliceWalletFrameRequest({
        ...lockRequest,
        params: { account, unlocked: true }
      })
    ).toThrow("unknown field")
  })

  it("takes Slice's co-signer beside a checkout or store-management key's policy, and none beside an app's grant", () => {
    const management = {
      id: "management",
      method: "createSession",
      params: {
        coSignerAddress: recipient,
        policy: createSliceStoreManagementPolicyDescriptor({
          account,
          chainId: 8453,
          expiresAt: 200,
          startsAt: 100
        })
      },
      version: 1
    } as const satisfies SliceWalletProtocolValue
    expect(parseSliceWalletFrameRequest(management)).toMatchObject({
      params: { coSignerAddress: recipient }
    })
    const checkout = {
      id: "checkout",
      method: "createSession",
      params: {
        checkout: { allowanceUsdMicros: "100000000" },
        coSignerAddress: recipient,
        policy: createSliceCheckoutPolicyDescriptor({
          account,
          chainId: 8453,
          expiresAt: 200,
          startsAt: 100
        })
      },
      version: 1
    } as const satisfies SliceWalletProtocolValue
    expect(parseSliceWalletFrameRequest(checkout)).toMatchObject({
      params: {
        checkout: { allowanceUsdMicros: "100000000" },
        coSignerAddress: recipient
      }
    })
    const { coSignerAddress: _coSignerAddress, ...withoutCoSigner } =
      management.params
    for (const [params, reason] of [
      [withoutCoSigner, "names its co-signer"],
      [{ ...management.params, coSignerAddress: zeroAddress }, "zero address"],
      [{ ...request.params, coSignerAddress: recipient }, "no co-signer"]
    ] as const)
      expect(() =>
        parseSliceWalletFrameRequest({ ...management, params })
      ).toThrow(reason)
    // The co-signer is the key's, never its checkout terms'.
    expect(() =>
      parseSliceWalletCheckoutGrant({
        allowanceUsdMicros: "100000000",
        coSignerAddress: recipient
      })
    ).toThrow("unknown field")
  })

  it("parses a store-management operation for the frame to sign until a validity", () => {
    const userOperation = {
      callData: "0x1234",
      callGasLimit: 100_000n,
      maxFeePerGas: 1n,
      maxPriorityFeePerGas: 1n,
      nonce: 7n,
      preVerificationGas: 50_000n,
      sender: account,
      verificationGasLimit: 100_000n
    } as const
    const operation = {
      id: "operate",
      method: "signManagementOperation",
      params: {
        session: { account, chainId: 8453, grantKind: "management" },
        userOperation,
        validUntil: 150
      },
      version: 1
    } as const satisfies SliceWalletProtocolValue
    expect(parseSliceWalletFrameRequest(operation)).toEqual(operation)
    expect(() =>
      parseSliceWalletFrameRequest({
        ...operation,
        params: { ...operation.params, signature: "0x" }
      })
    ).toThrow("unknown field")
    expect(() =>
      parseSliceWalletFrameRequest({
        ...operation,
        params: { ...operation.params, validUntil: 1.5 }
      })
    ).toThrow()
  })

  it("takes a paymaster's signature only beside its paymaster, and at most 65,535 bytes of it", () => {
    const userOperation = {
      callData: "0x1234",
      callGasLimit: 100_000n,
      maxFeePerGas: 1n,
      maxPriorityFeePerGas: 1n,
      nonce: 7n,
      paymaster: recipient,
      paymasterData: "0x12",
      paymasterPostOpGasLimit: 0n,
      paymasterSignature: `0x${"ab".repeat(65_535)}`,
      paymasterVerificationGasLimit: 60_000n,
      preVerificationGas: 50_000n,
      sender: account,
      verificationGasLimit: 100_000n
    } as const
    expect(parseSliceWalletUnsignedUserOperation(userOperation)).toEqual(
      userOperation
    )
    const {
      paymaster: _paymaster,
      paymasterData: _data,
      paymasterPostOpGasLimit: _postOp,
      paymasterVerificationGasLimit: _verification,
      ...unpaid
    } = userOperation
    expect(() => parseSliceWalletUnsignedUserOperation(unpaid)).toThrow(
      "A paymaster signature needs its paymaster."
    )
    expect(() =>
      parseSliceWalletUnsignedUserOperation({
        ...userOperation,
        paymasterSignature: `0x${"ab".repeat(65_536)}`
      })
    ).toThrow("A paymaster signature is at most 65,535 bytes.")
  })

  it("accepts only the session key in signing requests", () => {
    const signingRequest = {
      id: "request-2",
      method: "signManagementOperation",
      params: {
        session: { account, chainId: 8453, grantKind: "management" },
        userOperation: {
          callData: "0x",
          callGasLimit: 100_000n,
          maxFeePerGas: 1n,
          maxPriorityFeePerGas: 1n,
          nonce: 0n,
          preVerificationGas: 50_000n,
          sender: account,
          verificationGasLimit: 100_000n
        },
        validUntil: 200
      },
      version: 1
    } as const satisfies SliceWalletProtocolValue

    expect(parseSliceWalletFrameRequest(signingRequest)).toMatchObject({
      id: "request-2",
      method: "signManagementOperation"
    })
    // A key signs no bare proposal: its half leaves only inside an operation
    // Slice co-signs.
    expect(() =>
      parseSliceWalletFrameRequest({
        id: "request-2",
        method: "signSessionProposal",
        params: {
          callData: "0x",
          nonce: 0n,
          sender: account,
          session: { account, chainId: 8453, grantKind: "checkout" },
          validUntil: 200
        },
        version: 1
      })
    ).toThrow()
    expect(() =>
      parseSliceWalletFrameRequest({
        ...signingRequest,
        params: {
          ...signingRequest.params,
          session: { ...signingRequest.params.session, expiresAt: 200 }
        }
      })
    ).toThrow("unknown field")
  })

  it("accepts only structured checkout session status and revoke proofs", () => {
    const sessionRequest = {
      id: "request-3",
      method: "signSessionRequest",
      params: {
        action: "status",
        challenge: `0x${"44".repeat(32)}`,
        walletPermissionId: "permission-1",
        expiresAt: 220,
        session: { account, chainId: 8453, grantKind: "checkout" }
      },
      version: 1
    } as const satisfies SliceWalletProtocolValue

    expect(parseSliceWalletFrameRequest(sessionRequest)).toMatchObject({
      method: "signSessionRequest",
      params: { action: "status", walletPermissionId: "permission-1" }
    })
    expect(() =>
      parseSliceWalletFrameRequest({
        ...sessionRequest,
        params: { ...sessionRequest.params, digest: `0x${"55".repeat(32)}` }
      })
    ).toThrow("unknown field")
  })

  it("rejects grant scopes that can alter the signed message grammar", () => {
    expect(() =>
      parseSliceWalletFrameRequest({
        id: "grant-proof",
        method: "signGrantProof",
        params: {
          expiresAt: 200,
          nonce: `0x${"44".repeat(32)}`,
          scopes: ["wallet_execution\nExpires At: 1970-01-01", "other,scope"],
          session: { account, chainId: 8453, grantKind: "management" }
        },
        version: 1
      })
    ).toThrow("scope is invalid")
  })
})
