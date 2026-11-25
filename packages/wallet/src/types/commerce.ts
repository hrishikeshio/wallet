import type { Address, Hex } from "viem"
import type {
  SliceUserOperationPolicyFetch,
  SliceWalletExecutionSessionDescriptor
} from "../protocol/execution"
import type {
  SerializedWalletPolicyDescriptor,
  SliceWalletCheckoutCurrency,
  SliceWalletCheckoutLimits,
  SliceWalletCheckoutPaymentAuthorization,
  SliceWalletPermissionAuthorization
} from "../protocol/index"
import type {
  SliceWalletCheckoutCoSignerClient,
  SliceWalletManagementCoSignerClient
} from "./permission"

export type SliceWalletCheckoutExecutionGrantRegistration = {
  /** A connection's key alone: its lifetime allowance in USD micros. */
  allowanceUsdMicros?: string
  limits?: SliceWalletCheckoutLimits
  termsVersion?: number
  termsSalt?: Hex
  termsHash?: Hex
  coSignerAddress: Address
  walletPermissionId: string
  expiresAt: string
  permissionId: Hex
  previousSessions: readonly SliceWalletExecutionSessionDescriptor[]
  requiresFinalization: boolean
  signerAddress: Address
}
export type SliceWalletCheckoutExecutionPermissionSnapshot = {
  /** The budget with the least remaining, in micros of `currency`. */
  allowanceMicros: string
  /** The terms' currency for a browser's key, USD for a connection's. */
  currency: SliceWalletCheckoutCurrency
  /** A browser's key: the account's terms, which every key of the account spends from. */
  limits?: SliceWalletCheckoutLimits
  termsVersion?: number
  coSignerAddress: Address
  walletPermissionId: string
  expiresAt: string
  remainingMicros: string
  signerAddress: Address
  signerScheme: "p256"
  permissionId: Hex
  walletPolicy: SerializedWalletPolicyDescriptor
}
export type SliceWalletCheckoutExecutionPermissionState = {
  coSignerAddress: Address
  walletPermission: SliceWalletCheckoutExecutionPermissionSnapshot | null
}
export type SliceWalletExecutionSessionProof = {
  challenge: Hex
  walletPermissionId: string
  expiresAt: number
  proofSignature: Hex
}
export type SliceWalletReplacementFinalization =
  SliceWalletExecutionSessionProof & {
    expectedDisableCallHash?: Hex
    userOperationHash?: Hex
  }
export type CreateSliceWalletCheckoutExecutionClientParameters = {
  fetch?: SliceUserOperationPolicyFetch
}
export type SliceWalletCheckoutExecutionClient =
  SliceWalletCheckoutCoSignerClient & {
    createGrantChallenge: (appOrigin: string) => Promise<{ nonce: Hex }>
    createSessionChallenge: (
      walletPermissionId: string
    ) => Promise<{ challenge: Hex; expiresAt: number }>
    fetchWalletPermission: (
      proof: SliceWalletExecutionSessionProof
    ) => Promise<SliceWalletCheckoutExecutionPermissionState>
    fetchPredecessorDescriptors: (
      proof: SliceWalletExecutionSessionProof
    ) => Promise<{
      previousSessions: readonly SliceWalletExecutionSessionDescriptor[]
    }>
    finalizeReplacement: (
      proof: SliceWalletReplacementFinalization
    ) => Promise<{ finalized: true }>
    getConfiguration: (chainId: number) => Promise<{ coSignerAddress: Address }>
    registerAuthorization: (
      authorization:
        | SliceWalletPermissionAuthorization
        | SliceWalletCheckoutPaymentAuthorization
    ) => Promise<SliceWalletCheckoutExecutionGrantRegistration>
    revokeWalletPermission: (
      proof: SliceWalletReplacementFinalization
    ) => Promise<{ revoked: true }>
  }
export type SliceWalletManagementExecutionGrantRegistration = {
  coSignerAddress: Address
  walletPermissionId: string
  expiresAt: string
  permissionId: Hex
  previousSessions: readonly SliceWalletExecutionSessionDescriptor[]
  requiresFinalization: boolean
  signerAddress: Address
}
export type SliceWalletManagementExecutionClient =
  SliceWalletManagementCoSignerClient & {
    createSessionChallenge: (
      walletPermissionId: string
    ) => Promise<{ challenge: Hex; expiresAt: number }>
    finalizeReplacement: (
      proof: SliceWalletReplacementFinalization
    ) => Promise<{ finalized: true }>
    fetchPredecessorDescriptors: (
      proof: SliceWalletExecutionSessionProof
    ) => Promise<{
      previousSessions: readonly SliceWalletExecutionSessionDescriptor[]
    }>
    /** Slice's co-signer on a chain and whether wallets are in private preview. */
    getConfiguration: (
      chainId: number
    ) => Promise<{ coSignerAddress: Address; walletsPreview?: true }>
    registerAuthorization: (
      authorization: SliceWalletPermissionAuthorization,
      transport?: "slice-id-preview"
    ) => Promise<SliceWalletManagementExecutionGrantRegistration>
    revokeWalletPermission: (
      proof: SliceWalletReplacementFinalization
    ) => Promise<{ revoked: true }>
  }

export type SliceWalletOwnerPermissionDescriptor = {
  kind: "p256"
  session: SliceWalletExecutionSessionDescriptor
  /**
   * The key was installed by an operation of the account, never by an
   * approval: it is revoked once uninstalled, and its removal burns no
   * approval. Absent, the session's `enableNonce` names the approval its
   * removal must burn while unspent.
   */
  withoutApproval?: true
}
