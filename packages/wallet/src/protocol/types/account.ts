import type { Address, Hex } from "viem"

export type SliceWalletRegisteredRootCredential = {
  credentialIdHash: Hex
  publicKey: Hex
}

/**
 * What Slice's index holds of an account's root on one chain: whether the
 * account is deployed there, every owner of its root (none without a root
 * of WeightedValidator's), and which of them sign for it alone.
 */
export type SliceWalletIndexedRoot = {
  deployed: boolean
  owners: readonly Address[]
  /** The owners whose weight alone reaches the root's threshold. */
  signers: readonly Address[]
}

/**
 * Reads an account's root on a chain from Slice's index, for a caller that
 * holds it (the API, the ID registry). Null where the index can't answer
 * (its checkpoint is past `getSliceIndexMaxAgeSeconds`, or it can't be
 * reached): the chain is read instead.
 */
export type SliceWalletIndexedRootReader = (input: {
  account: Address
  chainId: number
}) => Promise<SliceWalletIndexedRoot | null>
