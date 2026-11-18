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

/**
 * An account's Faster checkout terms on one chain: its limits, a version
 * that only grows, and a random 32-byte salt made with them, which keeps the
 * limits out of the commitment a key's install puts on chain. One set per
 * account and chain; every key of the account spends from the budget they
 * set.
 */
export type SliceWalletCheckoutTerms = SliceWalletCheckoutLimits & {
  salt: Hex
  version: number
}

export type SliceWalletCheckoutGrant = {
  limits?: SliceWalletCheckoutLimits
  /**
   * With `limits`, the version and salt of the account's terms the key's
   * install commits to (`hashSliceWalletCheckoutTerms`). A key with no
   * limits, a connection's, has its own allowance and no terms.
   */
  termsVersion?: number
  termsSalt?: Hex
  allowanceUsdMicros: string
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
  /**
   * The root's approval of the permission's enable digest, or `0x` for a
   * permission the account installed itself (`installUserOperationHash`).
   */
  enableSignature: Hex
  executionGrant?: {
    expiresAt: number
    nonce: Hex
    scopes: readonly string[]
    signerProof: Hex
  }
  /**
   * The account's own operation that installed a checkout or
   * store-management permission, a device passkey's: Slice's API reads it
   * on chain, with exactly this session's install, in place of a root
   * approval.
   */
  installUserOperationHash?: Hex
  rootCredential: {
    credentialIdHash: Hex
    publicKey: Hex
  }
  session: SliceWalletFrameSession
}

/** A root-signed payment installs the checkout permission atomically. */
export type SliceWalletCheckoutPaymentAuthorization = Omit<
  SliceWalletPermissionAuthorization,
  | "enableNonce"
  | "enableSignature"
  | "executionGrant"
  | "installUserOperationHash"
> & {
  executionGrant: NonNullable<
    SliceWalletPermissionAuthorization["executionGrant"]
  >
  rootUserOperation: SliceUserOperation
}
