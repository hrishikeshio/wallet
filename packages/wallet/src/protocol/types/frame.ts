import type { Address, Hex } from "viem"
import type { sliceWalletCheckoutCurrencies } from "../execution/checkoutLimits"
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

/** A fiat currency Faster checkout limits are set in. */
export type SliceWalletCheckoutCurrency =
  (typeof sliceWalletCheckoutCurrencies)[number]

/**
 * Faster checkout limits: whole units of `currency` per UTC day and per UTC
 * month, at least one of the two. Payments count against them at the rate
 * of the time of each payment.
 */
export type SliceWalletCheckoutLimits = {
  currency: SliceWalletCheckoutCurrency
  daily?: number
  monthly?: number
}

/** A site's proposal of limits: without a currency, the person's. */
export type SliceWalletCheckoutLimitsProposal = Omit<
  SliceWalletCheckoutLimits,
  "currency"
> & { currency?: SliceWalletCheckoutCurrency }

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

/**
 * A checkout key's spending authority, in one of three forms:
 *
 * - a connection's key: its own `allowanceUsdMicros` for its lifetime, and
 *   no terms;
 * - a browser's key that authorizes new terms of the account: `limits` at
 *   `termsVersion` with `termsSalt`, and no allowance;
 * - a browser's key that commits to the terms the account already holds,
 *   known only by their version and salted hash (`termsVersion` and
 *   `termsHash`): no amounts and no allowance.
 *
 * A browser key's install commits to its terms' hash either way
 * (`getSliceWalletCheckoutGrantTermsHash`).
 */
export type SliceWalletCheckoutGrant = {
  limits?: SliceWalletCheckoutLimits
  termsVersion?: number
  termsSalt?: Hex
  termsHash?: Hex
  allowanceUsdMicros?: string
}

export type SliceWalletFrameSession = {
  account: Address
  chainId: number
  checkout?: SliceWalletCheckoutGrant
  /**
   * Slice's co-signer, which approves each operation of a checkout or
   * store-management key beside the key itself (CosignedSessionSigner). An
   * app's generic grant has none.
   */
  coSignerAddress?: Address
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
  /** A browser's checkout key: a short label of the browser that holds it. */
  deviceLabel?: string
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
