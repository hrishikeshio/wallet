import type { Address, Hex } from "viem"
import type {
  SliceKernelFactoryArgs,
  SliceWalletCheckoutCurrency,
  SliceWalletExecutionKeyState,
  SliceWalletFrameSession,
  SliceWalletRegisteredRootCredential
} from "../protocol/index"
import type { SliceWalletPublicClient, SliceWalletRootSigner } from "./account"
import type {
  SliceWalletFrameRequest,
  SliceWalletSignerFrameClient,
  SliceWalletUnsignedUserOperation
} from "./frame"

export type SliceWalletCheckoutSigner = {
  signCheckoutProposal: (
    params: Extract<
      SliceWalletFrameRequest,
      { method: "signCheckoutProposal" }
    >["params"]
  ) => Promise<{ proposalHash: Hex; signature: Hex }>
  signCoSignRequest: (
    params: Extract<
      SliceWalletFrameRequest,
      { method: "signCoSignRequest" }
    >["params"]
  ) => Promise<{
    proofSignature: Hex
    proposalHash: Hex
    signature: Hex
    userOperationHash: Hex
  }>
}
export type SliceWalletCheckoutCoSignChallenge = {
  challenge: Hex
  challengeExpiresAt: number
  challengeIssuedAt: number
  validUntil: number
  windowEndExclusive: number
  windowId: string
  windowStart: number
}

export type SliceWalletCheckoutCoSignResult = {
  coSignature: Hex
  /** The currency of the key's budget: the terms', or USD for a connection's key. */
  currency: SliceWalletCheckoutCurrency
  proposalHash: Hex
  /** What is left of the budget after this payment, in micros of `currency`. */
  remainingMicros: string
  userOperationHash: Hex
  validUntil: number
}

export type SliceWalletCheckoutCoSignerClient = {
  coSign: (input: {
    challenge: Hex
    challengeExpiresAt: number
    challengeIssuedAt: number
    walletPermissionId: string
    proofSignature: Hex
    userOperation: SliceWalletUnsignedUserOperation
    validUntil: number
    windowEndExclusive: number
    windowId: string
    windowStart: number
  }) => Promise<SliceWalletCheckoutCoSignResult>
  createChallenge: (
    walletPermissionId: string
  ) => Promise<SliceWalletCheckoutCoSignChallenge>
}

/** An execution key its account no longer holds, as its operation found it. */
export type SliceWalletExecutionKeyRemoval = {
  permissionId: Hex
  state: SliceWalletExecutionKeyState
}

type SliceWalletPermissionAccountCommonParameters = {
  address: Address
  accountIndex: bigint
  client: SliceWalletPublicClient
  credential: SliceWalletRegisteredRootCredential
  /** The install nonce `enableSignature` approves; without it the key is never enabled lazily. */
  enableNonce?: bigint
  enableSignature?: Hex
  factoryVersion?: string
  /**
   * The root account's KernelFactory deployment (its
   * `getCounterfactualFactoryArgs`), for a root not deployed yet.
   */
  getCounterfactualFactoryArgs?: () => Promise<SliceKernelFactoryArgs>
  /**
   * Runs once when an operation finds the key removed, before it rejects with
   * `SliceWalletExecutionKeyRemovedError`: the place to retire the key.
   */
  onExecutionKeyRemoved?: (
    removal: SliceWalletExecutionKeyRemoval
  ) => Promise<void> | void
  rootSigner?: SliceWalletRootSigner
  session: SliceWalletFrameSession
}

export type CreateSliceWalletPermissionAccountParameters =
  SliceWalletPermissionAccountCommonParameters &
    (
      | {
          checkoutCoSigner: SliceWalletCheckoutCoSignerClient
          walletPermissionId: string
          frameClient: SliceWalletSignerFrameClient
          checkoutSigner?: never
          mode: "checkout"
        }
      | {
          checkoutCoSigner: SliceWalletCheckoutCoSignerClient
          walletPermissionId: string
          frameClient?: never
          checkoutSigner: SliceWalletCheckoutSigner
          mode: "checkout"
        }
      | {
          frameClient: SliceWalletSignerFrameClient
          mode: "generic" | "management"
          scopedSigner?: never
        }
      | {
          frameClient?: never
          mode: "generic" | "management"
          /** Signs the validated operation hash with the policy signer's encoding. */
          scopedSigner: (userOperationHash: Hex) => Promise<Hex>
        }
    )
