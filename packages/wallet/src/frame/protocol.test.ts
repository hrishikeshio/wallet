import { describe, expect, it } from "bun:test"
import type { Address } from "viem"
import {
  createErc20TransferCallRule,
  type SliceWalletProtocolValue
} from "../protocol/index"
import { parseSliceWalletFrameRequest } from "./protocol"

const account = "0x1000000000000000000000000000000000000001" as Address
const recipient = "0x2000000000000000000000000000000000000002" as Address
const token = "0x3000000000000000000000000000000000000003" as Address

const request = {
  id: "request-1",
  method: "createSession",
  params: {
    policy: {
      account,
      calls: [
        createErc20TransferCallRule({
          maximumAmount: 100n,
          recipient,
          token
        })
      ],
      chainId: 8453,
      grantKind: "generic",
      rateLimit: { count: 1, intervalSec: 60 },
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
      version: 1
    })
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

  it("accepts only the session key in signing requests", () => {
    const signingRequest = {
      id: "request-2",
      method: "signCheckoutProposal",
      params: {
        callData: "0x",
        nonce: 0n,
        sender: account,
        session: { account, chainId: 8453, grantKind: "checkout" },
        validUntil: 200
      },
      version: 1
    } as const satisfies SliceWalletProtocolValue

    expect(parseSliceWalletFrameRequest(signingRequest)).toMatchObject({
      id: "request-2",
      method: "signCheckoutProposal"
    })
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
  it("narrows pending limit updates to one checkout session and canonical positive windows", () => {
    const request = {
      id: "limits",
      method: "updatePendingCheckoutLimits",
      params: {
        session: { account, chainId: 8453, grantKind: "checkout" },
        limits: { dailyUsdMicros: "75000000", monthlyUsdMicros: "250000000" }
      },
      version: 1
    } as const
    expect(parseSliceWalletFrameRequest(request)).toEqual(request)
    expect(() =>
      parseSliceWalletFrameRequest({
        ...request,
        params: { ...request.params, limits: {} }
      })
    ).toThrow("daily or monthly")
    expect(() =>
      parseSliceWalletFrameRequest({
        ...request,
        params: { ...request.params, limits: { dailyUsdMicros: "0" } }
      })
    ).toThrow()
    expect(() =>
      parseSliceWalletFrameRequest({
        ...request,
        params: {
          ...request.params,
          session: { ...request.params.session, publicKey: "0x" }
        }
      })
    ).toThrow("unknown field")
  })
})
