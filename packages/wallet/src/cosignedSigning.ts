import { type Hex, hexToBytes, isAddressEqual } from "viem"
import { getUserOperationHash } from "viem/account-abstraction"
import { assertSliceWalletExecutionSafety } from "./executionSafety"
import { signSliceWalletP256 } from "./p256"
import { decodeErc7579WalletCalls } from "./protocol/calls"
import { sliceWalletEntryPoint } from "./protocol/constants"
import { validateSliceWalletCheckoutSessionCalls } from "./protocol/execution/commerce/checkout"
import { hashSliceWalletCoSignRequest } from "./protocol/frame/messages"
import { hashSliceWalletSessionProposal } from "./protocol/p256Server"
import { assertWalletCallsMatchPolicy } from "./protocol/policy"
import type { SliceWalletFrameSession } from "./protocol/types/frame"
import type {
  SliceWalletFrameRequest,
  SliceWalletSignerFrameControllerOptions
} from "./types/frame"
import type { SliceWalletCosignedSigner } from "./types/permission"

/**
 * The session's TimestampPolicy window as EntryPoint v0.9 and Kernel enforce
 * it: open strictly after `validAfter`. Signing stops before `validUntil`.
 */
const isCosignedSessionCurrent = (
  session: SliceWalletFrameSession,
  timestamp: number
) => timestamp > session.policy.validAfter && timestamp < session.expiresAt

/**
 * A store-management key's calls, held to its policy as the chain holds
 * them; its hook checks the stores they reach as they run.
 */
const assertManagementCalls = (
  session: SliceWalletFrameSession,
  callData: Hex,
  decodeCalls: NonNullable<
    SliceWalletSignerFrameControllerOptions["decodeScopedCalls"]
  >
) => {
  if (
    !isAddressEqual(session.policy.account, session.account) ||
    session.policy.chainId !== session.chainId ||
    session.policy.grantKind !== session.grantKind ||
    session.policy.validUntil !== session.expiresAt
  )
    throw new Error("Wallet session metadata does not match its policy.")
  assertWalletCallsMatchPolicy(decodeCalls(callData), session.policy)
}

/**
 * The browser frame and hosted wallet sign for co-signed keys with the same
 * checks: a checkout key's calls are payments, a store-management key's are
 * its policy's.
 */
export const createSliceWalletCosignedSigner = ({
  appOrigin,
  privateKey,
  session,
  cryptoImpl = crypto,
  now = () => Math.floor(Date.now() / 1000),
  decodeScopedCalls = decodeErc7579WalletCalls,
  validateCheckoutCalls = validateSliceWalletCheckoutSessionCalls
}: {
  appOrigin: string
  privateKey: CryptoKey
  session: SliceWalletFrameSession
  cryptoImpl?: Crypto
  now?: () => number
  decodeScopedCalls?: SliceWalletSignerFrameControllerOptions["decodeScopedCalls"]
  validateCheckoutCalls?: SliceWalletSignerFrameControllerOptions["validateCheckoutCalls"]
}): SliceWalletCosignedSigner => ({
  async signSessionProposal(
    params: Extract<
      SliceWalletFrameRequest,
      { method: "signSessionProposal" }
    >["params"]
  ) {
    if (session.grantKind !== "checkout" && session.grantKind !== "management")
      throw new Error("Only checkout and store-management keys sign proposals.")
    if (!isCosignedSessionCurrent(session, now()))
      throw new Error("Wallet session is not currently valid.")
    if (!isAddressEqual(params.sender, session.account)) {
      throw new Error("Proposal sender does not match the wallet session.")
    }
    if (params.validUntil <= now() || params.validUntil > session.expiresAt) {
      throw new Error("Proposal validity is outside the wallet session.")
    }
    if (session.grantKind === "checkout")
      validateCheckoutCalls(decodeScopedCalls(params.callData), session)
    else assertManagementCalls(session, params.callData, decodeScopedCalls)
    const proposalHash = hashSliceWalletSessionProposal({
      account: session.account,
      callData: params.callData,
      chainId: session.chainId,
      nonce: params.nonce,
      permissionId: session.permissionId,
      validUntil: params.validUntil
    })
    const signature = await signSliceWalletP256({
      cryptoImpl,
      key: privateKey,
      message: hexToBytes(proposalHash)
    })
    return { proposalHash, signature }
  },
  async signManagementOperation({ userOperation, validUntil }) {
    if (session.grantKind !== "management")
      throw new Error("Only store-management keys sign management operations.")
    if (!isCosignedSessionCurrent(session, now()))
      throw new Error("Wallet session is not currently valid.")
    if (!isAddressEqual(userOperation.sender, session.account))
      throw new Error(
        "User operation sender does not match the wallet session."
      )
    if (validUntil <= now() || validUntil > session.expiresAt)
      throw new Error("Proposal validity is outside the wallet session.")
    assertManagementCalls(session, userOperation.callData, decodeScopedCalls)
    assertSliceWalletExecutionSafety({
      chainId: session.chainId,
      userOperation
    })
    const proposalHash = hashSliceWalletSessionProposal({
      account: session.account,
      callData: userOperation.callData,
      chainId: session.chainId,
      nonce: userOperation.nonce,
      permissionId: session.permissionId,
      validUntil
    })
    const signature = await signSliceWalletP256({
      cryptoImpl,
      key: privateKey,
      message: hexToBytes(proposalHash)
    })
    return {
      proposalHash,
      signature,
      userOperationHash: getUserOperationHash({
        chainId: session.chainId,
        entryPointAddress: sliceWalletEntryPoint.address,
        entryPointVersion: sliceWalletEntryPoint.version,
        userOperation: { ...userOperation, signature: "0x" }
      })
    }
  },
  async signCoSignRequest(
    params: Extract<
      SliceWalletFrameRequest,
      { method: "signCoSignRequest" }
    >["params"]
  ) {
    if (session.grantKind !== "checkout") {
      throw new Error("Only checkout sessions may request co-signing.")
    }
    if (!isCosignedSessionCurrent(session, now()))
      throw new Error("Checkout session is not currently valid.")
    if (
      params.challengeIssuedAt > now() ||
      params.challengeExpiresAt <= now() ||
      params.challengeExpiresAt > params.challengeIssuedAt + 120 ||
      params.validUntil <= now() ||
      params.validUntil > params.challengeExpiresAt ||
      params.validUntil > session.expiresAt ||
      params.windowStart > params.challengeIssuedAt ||
      params.windowEndExclusive <= params.challengeIssuedAt ||
      (session.checkout?.limits !== undefined &&
        params.validUntil >= params.windowEndExclusive)
    ) {
      throw new Error("Co-sign challenge expiration is invalid.")
    }
    if (!isAddressEqual(params.userOperation.sender, session.account)) {
      throw new Error(
        "User operation sender does not match the wallet session."
      )
    }
    validateCheckoutCalls(
      decodeScopedCalls(params.userOperation.callData),
      session
    )
    assertSliceWalletExecutionSafety({
      chainId: session.chainId,
      userOperation: params.userOperation
    })
    const userOperationHash = getUserOperationHash({
      chainId: session.chainId,
      entryPointAddress: sliceWalletEntryPoint.address,
      entryPointVersion: sliceWalletEntryPoint.version,
      userOperation: {
        ...params.userOperation,
        signature: "0x"
      }
    })
    const proposalHash = hashSliceWalletSessionProposal({
      account: session.account,
      callData: params.userOperation.callData,
      chainId: session.chainId,
      nonce: params.userOperation.nonce,
      permissionId: session.permissionId,
      validUntil: params.validUntil
    })
    const digest = hashSliceWalletCoSignRequest({
      accountNonce: params.userOperation.nonce,
      appOrigin: appOrigin,
      challenge: params.challenge,
      challengeExpiresAt: params.challengeExpiresAt,
      challengeIssuedAt: params.challengeIssuedAt,
      walletPermissionId: params.walletPermissionId,
      proposalHash,
      session: session,
      userOperationHash,
      validUntil: params.validUntil,
      windowEndExclusive: params.windowEndExclusive,
      windowId: params.windowId,
      windowStart: params.windowStart
    })
    const [proofSignature, signature] = await Promise.all([
      signSliceWalletP256({
        cryptoImpl,
        key: privateKey,
        message: hexToBytes(digest)
      }),
      signSliceWalletP256({
        cryptoImpl,
        key: privateKey,
        message: hexToBytes(proposalHash)
      })
    ])
    return {
      proofSignature,
      proposalHash,
      signature,
      userOperationHash
    }
  }
})
