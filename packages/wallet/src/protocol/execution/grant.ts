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
  hashSliceWalletCheckoutProposal,
  verifySliceWalletP256
} from "../p256Server"
import {
  getWalletPermissionId,
  parseSerializedWalletPolicyDescriptor,
  serializeWalletPolicyDescriptor
} from "../policy"
import type {
  SliceWalletCheckoutGrant,
  SliceWalletCheckoutLimits,
  SliceWalletFrameSession
} from "../types/frame"
import type { WalletPolicyDescriptor } from "../types/policy"
import { parseWalletAllowanceUsdMicros } from "./allowance"
import {
  getSliceWalletCheckoutGrantTerms,
  getSliceWalletCheckoutGrantTermsHash,
  parseSliceWalletCheckoutTermsVersion
} from "./checkoutLimits"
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

/**
 * A checkout grant in its canonical form: a connection's allowance alone,
 * new terms (limits with their version and salt), or the held terms'
 * commitment (a version and a hash, no amounts).
 */
const normalizeCheckoutGrant = (
  checkout: SliceWalletCheckoutGrant
): SliceWalletCheckoutGrant => {
  if (checkout.termsHash !== undefined) {
    if (checkout.allowanceUsdMicros !== undefined)
      throw new Error("A terms commitment carries no allowance.")
    // Checks the commitment is a version and a hash alone.
    const termsHash = getSliceWalletCheckoutGrantTermsHash(checkout)
    if (termsHash === null) throw new Error("Checkout terms hash is missing.")
    return {
      coSignerAddress: checkout.coSignerAddress,
      termsHash,
      termsVersion: parseSliceWalletCheckoutTermsVersion(checkout.termsVersion)
    }
  }
  if (checkout.allowanceUsdMicros === undefined)
    throw new Error("A checkout grant carries its allowance.")
  const grant = {
    allowanceUsdMicros: parseWalletAllowanceUsdMicros(
      checkout.allowanceUsdMicros
    ),
    coSignerAddress: checkout.coSignerAddress
  }
  const terms = getSliceWalletCheckoutGrantTerms(checkout)
  if (terms === null) {
    if (checkout.termsVersion !== undefined || checkout.termsSalt !== undefined)
      throw new Error("Checkout terms need their limits.")
    return grant
  }
  const { salt, version, ...limits } = terms
  return { ...grant, limits, termsSalt: salt, termsVersion: version }
}

const createSliceWalletExecutionSession = ({
  account,
  chainId,
  checkout,
  expiresAt,
  grantKind,
  policy,
  publicKey
}: {
  account: Address
  chainId: number
  checkout?: SliceWalletFrameSession["checkout"]
  expiresAt: number
  grantKind: SliceWalletExecutionGrantKind
  policy: WalletPolicyDescriptor
  publicKey: Hex
}): SliceWalletFrameSession => {
  const normalizedCheckout =
    checkout === undefined ? undefined : normalizeCheckoutGrant(checkout)
  const { permissionId, signerId } = resolveSliceWalletExecutionIdentity({
    policy,
    publicKey
  })
  return {
    account,
    chainId,
    ...(normalizedCheckout === undefined
      ? {}
      : { checkout: normalizedCheckout }),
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
  const proposalHash = hashSliceWalletCheckoutProposal({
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
        coSignerAddress,
        ...(limits === undefined ? {} : { limits }),
        ...(termsVersion === undefined ? {} : { termsVersion }),
        ...(termsSalt === undefined ? {} : { termsSalt }),
        ...(termsHash === undefined ? {} : { termsHash })
      },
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
