import type { Address, Hex } from "viem"
import type { WalletGrantKind, WalletPolicyDescriptor } from "./policy"
import type { SliceUserOperation } from "./userOperation"

export type SliceWalletProtocolValue =
  | bigint
  | boolean
  | null
  | number
  | string
  | readonly SliceWalletProtocolValue[]
  | { readonly [key: string]: SliceWalletProtocolValue }

export type SliceWalletCheckoutLimits = {
  dailyUsdMicros?: string
  monthlyUsdMicros?: string
}

export type SliceWalletCheckoutGrant = {
  limits?: SliceWalletCheckoutLimits
  allowanceUsdMicros: string
  budgetPeriodSec?: number
  coSignerAddress: Address
}

export type SliceWalletFrameSession = {
  account: Address
  chainId: number
  checkout?: SliceWalletCheckoutGrant
  expiresAt: number
  grantKind: WalletGrantKind
  permissionId: Hex
  policy: WalletPolicyDescriptor
  publicKey: Hex
  signerId: Address
}

export type SliceWalletFrameSessionKey = Pick<
  SliceWalletFrameSession,
  "account" | "chainId" | "grantKind"
>

export type SliceWalletPermissionAuthorization = {
  accountIndex: number
  accountFactory?: Address
  accountFactoryData?: Hex
  appOrigin: string
  enableNonce: string
  enableSignature: Hex
  executionGrant?: {
    expiresAt: number
    nonce: Hex
    scopes: readonly string[]
    signerProof: Hex
  }
  rootCredential: {
    credentialIdHash: Hex
    publicKey: Hex
  }
  session: SliceWalletFrameSession
}

/** A root-signed payment installs the checkout permission atomically. */
export type SliceWalletCheckoutPaymentAuthorization = Omit<
  SliceWalletPermissionAuthorization,
  "enableNonce" | "enableSignature" | "executionGrant"
> & {
  executionGrant: NonNullable<
    SliceWalletPermissionAuthorization["executionGrant"]
  >
  rootUserOperation: SliceUserOperation
}
