import { type Address, type Hex, stringToBytes } from "viem"
import {
  walletExecutionPermissionExecutionScope,
  walletExecutionPermissionStoreManagementScope
} from "../executionPermission"
import {
  formatSliceWalletExecutionGrantMessage,
  hashSliceWalletCoSignRequest,
  hashSliceWalletSessionRequest
} from "../frame/messages"
import {
  getSliceWalletP256SignerId,
  hashSliceWalletSessionProposal,
  verifySliceWalletP256
} from "../p256Server"
import { getSliceWalletSessionCoSigner } from "../permission"
import {
  getWalletPermissionId,
  parseSerializedWalletPolicyDescriptor,
  serializeWalletPolicyDescriptor
} from "../policy"
import type {
  SliceWalletCheckoutLimits,
  SliceWalletFrameSession
} from "../types/frame"
import type { WalletPolicyDescriptor } from "../types/policy"
import { normalizeSliceWalletCheckoutGrant } from "./checkoutLimits"
import {
  assertSliceCheckoutPolicyDescriptor,
  assertSliceStoreManagementPolicyDescriptor
} from "./commerce/policies"

type SliceWalletExecutionGrantKind = "checkout" | "management"

export const resolveSliceWalletExecutionPolicy = ({
  grantKind,
  serializedPolicy
}: {
  grantKind: SliceWalletExecutionGrantKind
  serializedPolicy: Parameters<typeof parseSerializedWalletPolicyDescriptor>[0]
}) => {
  const parsed = parseSerializedWalletPolicyDescriptor(serializedPolicy)
  if (grantKind === "checkout") {
    return assertSliceCheckoutPolicyDescriptor(parsed)
  }
  return assertSliceStoreManagementPolicyDescriptor(parsed)
}

const resolveSliceWalletExecutionIdentity = ({
  policy,
  publicKey
}: {
  policy: WalletPolicyDescriptor
  publicKey: Hex
}) => {
  const signerId = getSliceWalletP256SignerId(publicKey)
  return {
    permissionId: getWalletPermissionId(policy, signerId),
    signerId
  }
}

const createSliceWalletExecutionSession = ({
  account,
  chainId,
  checkout,
  coSignerAddress,
  expiresAt,
  grantKind,
  policy,
  publicKey
}: {
  account: Address
  chainId: number
  checkout?: SliceWalletFrameSession["checkout"]
  coSignerAddress: Address
  expiresAt: number
  grantKind: SliceWalletExecutionGrantKind
  policy: WalletPolicyDescriptor
  publicKey: Hex
}): SliceWalletFrameSession => {
  const normalizedCheckout =
    checkout === undefined
      ? undefined
      : normalizeSliceWalletCheckoutGrant(checkout)
  const { permissionId, signerId } = resolveSliceWalletExecutionIdentity({
    policy,
    publicKey
  })
  // A zero co-signer can never sign.
  getSliceWalletSessionCoSigner({ coSignerAddress, grantKind })
  return {
    account,
    chainId,
    ...(normalizedCheckout === undefined
      ? {}
      : { checkout: normalizedCheckout }),
    coSignerAddress,
    expiresAt,
    grantKind,
    permissionId,
    policy,
    publicKey,
    signerId
  }
}

export const prepareSliceWalletExecutionGrant = ({
  account,
  appOrigin,
  connectionScope,
  chainId,
  checkout,
  coSignerAddress,
  expiresAt,
  grantKind,
  nonce,
  policy,
  publicKey
}: {
  account: Address
  appOrigin: string
  connectionScope?: string
  chainId: number
  checkout?: SliceWalletFrameSession["checkout"]
  /** Slice's co-signer, which approves each of the key's operations. */
  coSignerAddress: Address
  expiresAt: number
  grantKind: SliceWalletExecutionGrantKind
  nonce: Hex
  policy: WalletPolicyDescriptor
  publicKey: Hex
}) => {
  if ((grantKind === "checkout") !== (checkout !== undefined)) {
    throw new Error("Checkout grants require checkout metadata.")
  }
  const session = createSliceWalletExecutionSession({
    account,
    chainId,
    ...(checkout === undefined ? {} : { checkout }),
    coSignerAddress,
    expiresAt,
    grantKind,
    policy,
    publicKey
  })
  return {
    message: formatSliceWalletExecutionGrantMessage({
      appOrigin,
      ...(connectionScope === undefined ? {} : { connectionScope }),
      expiresAt,
      nonce,
      scopes: [
        grantKind === "checkout"
          ? walletExecutionPermissionExecutionScope
          : walletExecutionPermissionStoreManagementScope
      ],
      session
    }),
    serializedPolicy: serializeWalletPolicyDescriptor(policy),
    session
  }
}

export const verifySliceWalletExecutionP256Proof = ({
  message,
  publicKey,
  signature
}: {
  message: Uint8Array | string
  publicKey: Hex
  signature: Hex
}) =>
  verifySliceWalletP256({
    message: typeof message === "string" ? stringToBytes(message) : message,
    publicKey,
    signature
  })

export const getSliceWalletExecutionCoSignProofHashes = ({
  accountNonce,
  appOrigin,
  callData,
  challenge,
  challengeExpiresAt,
  challengeIssuedAt,
  walletPermissionId,
  session,
  validUntil,
  windowEndExclusive,
  windowId,
  windowStart,
  userOperationHash
}: {
  accountNonce: bigint
  appOrigin: string
  callData: Hex
  challenge: Hex
  challengeExpiresAt: number
  challengeIssuedAt: number
  walletPermissionId: string
  session: SliceWalletFrameSession
  validUntil: number
  windowEndExclusive: number
  windowId: string
  windowStart: number
  userOperationHash: Hex
}) => {
  const proposalHash = hashSliceWalletSessionProposal({
    account: session.account,
    callData,
    chainId: session.chainId,
    nonce: accountNonce,
    permissionId: session.permissionId,
    validUntil
  })
  return {
    proofDigest: hashSliceWalletCoSignRequest({
      accountNonce,
      appOrigin,
      challenge,
      challengeExpiresAt,
      challengeIssuedAt,
      walletPermissionId,
      proposalHash,
      session,
      validUntil,
      windowEndExclusive,
      windowId,
      windowStart,
      userOperationHash
    }),
    proposalHash
  }
}

export const getSliceWalletExecutionSessionProofHash = ({
  action,
  appOrigin,
  challenge,
  walletPermissionId,
  expiresAt,
  session
}: {
  action:
    | "finalize_replacement"
    | "predecessor_descriptors"
    | "revoke"
    | "status"
  appOrigin: string
  challenge: Hex
  walletPermissionId: string
  expiresAt: number
  session: SliceWalletFrameSession
}) =>
  hashSliceWalletSessionRequest({
    action,
    appOrigin,
    challenge,
    walletPermissionId,
    expiresAt,
    session
  })

export const resolveStoredSliceWalletCheckoutSession = ({
  account,
  allowanceUsdMicros,
  chainId,
  coSignerAddress,
  expiresAt,
  limits,
  permissionId,
  publicKey,
  serializedPolicy,
  signerId,
  termsHash,
  termsSalt,
  termsVersion
}: {
  account: Address
  allowanceUsdMicros?: string
  chainId: number
  coSignerAddress: Address
  expiresAt: number
  limits?: SliceWalletCheckoutLimits
  permissionId: Hex
  publicKey: Hex
  serializedPolicy: Parameters<typeof parseSerializedWalletPolicyDescriptor>[0]
  signerId: Address
  termsHash?: Hex
  termsSalt?: Hex
  termsVersion?: number
}): SliceWalletFrameSession | null => {
  try {
    const policy = resolveSliceWalletExecutionPolicy({
      grantKind: "checkout",
      serializedPolicy
    })
    const session = createSliceWalletExecutionSession({
      account,
      chainId,
      checkout: {
        ...(allowanceUsdMicros === undefined ? {} : { allowanceUsdMicros }),
        ...(limits === undefined ? {} : { limits }),
        ...(termsVersion === undefined ? {} : { termsVersion }),
        ...(termsSalt === undefined ? {} : { termsSalt }),
        ...(termsHash === undefined ? {} : { termsHash })
      },
      coSignerAddress,
      expiresAt,
      grantKind: "checkout",
      policy,
      publicKey
    })
    if (
      session.signerId.toLowerCase() !== signerId.toLowerCase() ||
      session.permissionId.toLowerCase() !== permissionId.toLowerCase()
    ) {
      return null
    }
    return session
  } catch {
    return null
  }
}
