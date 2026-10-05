import { hexToBytes, isAddressEqual } from "viem"
import { getUserOperationHash } from "viem/account-abstraction"
import { assertSliceWalletExecutionSafety } from "./executionSafety"
import { signSliceWalletP256 } from "./p256"
import { decodeErc7579WalletCalls } from "./protocol/calls"
import { sliceWalletEntryPoint } from "./protocol/constants"
import { validateSliceWalletCheckoutSessionCalls } from "./protocol/execution/commerce/checkout"
import { hashSliceWalletCoSignRequest } from "./protocol/frame/messages"
import { hashSliceWalletWeightedP256Proposal } from "./protocol/p256Server"
import type { SliceWalletFrameSession } from "./protocol/types/frame"
import type {
  SliceWalletFrameRequest,
  SliceWalletSignerFrameControllerOptions
} from "./types/frame"
import type { SliceWalletCheckoutSigner } from "./types/permission"

/**
 * The session's TimestampPolicy window as EntryPoint v0.9 and Kernel enforce
 * it: open strictly after `validAfter`. Signing stops before `validUntil`.
 */
const isCheckoutSessionCurrent = (
  session: SliceWalletFrameSession,
  timestamp: number
) => timestamp > session.policy.validAfter && timestamp < session.expiresAt

/** The browser frame and hosted wallet use the same checkout proof checks. */
export const createSliceWalletCheckoutSigner = ({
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
}): SliceWalletCheckoutSigner => ({
  async signCheckoutProposal(
    params: Extract<
      SliceWalletFrameRequest,
      { method: "signCheckoutProposal" }
    >["params"]
  ) {
    if (!isCheckoutSessionCurrent(session, now()))
      throw new Error("Checkout session is not currently valid.")
    if (session.grantKind !== "checkout") {
      throw new Error("Only checkout sessions may sign checkout proposals.")
    }
    if (!isAddressEqual(params.sender, session.account)) {
      throw new Error("Checkout sender does not match the wallet session.")
    }
    if (params.validUntil <= now() || params.validUntil > session.expiresAt) {
      throw new Error("Checkout validity is outside the wallet session.")
    }
    validateCheckoutCalls(decodeScopedCalls(params.callData), session)
    const proposalHash = hashSliceWalletWeightedP256Proposal({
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
  async signCoSignRequest(
    params: Extract<
      SliceWalletFrameRequest,
      { method: "signCoSignRequest" }
    >["params"]
  ) {
    if (!isCheckoutSessionCurrent(session, now()))
      throw new Error("Checkout session is not currently valid.")
    if (session.grantKind !== "checkout") {
      throw new Error("Only checkout sessions may request co-signing.")
    }
    if (
      params.challengeIssuedAt > now() ||
      params.challengeExpiresAt <= now() ||
      params.challengeExpiresAt > params.challengeIssuedAt + 120 ||
      params.validUntil <= now() ||
      params.validUntil > params.challengeExpiresAt ||
      params.validUntil > session.expiresAt ||
      params.windowStart > params.challengeIssuedAt ||
      params.windowEndExclusive <= params.challengeIssuedAt ||
      ((session.checkout?.budgetPeriodSec === 86_400 ||
        session.checkout?.limits !== undefined) &&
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
    const proposalHash = hashSliceWalletWeightedP256Proposal({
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
      delegationId: params.delegationId,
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
