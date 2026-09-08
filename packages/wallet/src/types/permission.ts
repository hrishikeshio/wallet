import type { Address, Hex } from "viem"
import type { createSliceWalletCheckoutSigner } from "../checkoutSigning"
import type {
  SliceWalletFrameSession,
  SliceWalletRegisteredRootCredential
} from "../protocol/index"
import type { SliceWalletPublicClient, SliceWalletRootSigner } from "./account"
import type {
  SliceWalletSignerFrameClient,
  SliceWalletUnsignedUserOperation
} from "./frame"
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
  proposalHash: Hex
  remainingUsdMicros: string
  userOperationHash: Hex
  validUntil: number
}

export type SliceWalletCheckoutCoSignerClient = {
  coSign: (input: {
    challenge: Hex
    challengeExpiresAt: number
    challengeIssuedAt: number
    delegationId: string
    proofSignature: Hex
    userOperation: SliceWalletUnsignedUserOperation
    validUntil: number
    windowEndExclusive: number
    windowId: string
    windowStart: number
  }) => Promise<SliceWalletCheckoutCoSignResult>
  createChallenge: (
    delegationId: string
  ) => Promise<SliceWalletCheckoutCoSignChallenge>
}

type SliceWalletPermissionAccountCommonParameters = {
  address: Address
  accountIndex: bigint
  client: SliceWalletPublicClient
  credential: SliceWalletRegisteredRootCredential
  enableSignature?: Hex
  factoryVersion?: string
  getFactoryArgs?: () => Promise<{
    factory?: Address
    factoryData?: Hex
  }>
  rootSigner?: SliceWalletRootSigner
  session: SliceWalletFrameSession
}

export type CreateSliceWalletPermissionAccountParameters =
  SliceWalletPermissionAccountCommonParameters &
    (
      | {
          checkoutCoSigner: SliceWalletCheckoutCoSignerClient
          delegationId: string
          frameClient: SliceWalletSignerFrameClient
          checkoutSigner?: never
          mode: "checkout"
        }
      | {
          checkoutCoSigner: SliceWalletCheckoutCoSignerClient
          delegationId: string
          frameClient?: never
          checkoutSigner: ReturnType<typeof createSliceWalletCheckoutSigner>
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
          /** Returns the policy signer's encoded signature, not a root signature. */
          scopedSigner: (
            userOperation: SliceWalletUnsignedUserOperation
          ) => Promise<Hex>
        }
    )
