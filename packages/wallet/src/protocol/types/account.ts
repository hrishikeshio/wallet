import type { Address, Hex } from "viem"

export type SliceWalletRegisteredRootCredential = {
  credentialIdHash: Hex
  publicKey: Hex
}

/**
 * What Slice's index holds of an account's root on one chain: whether the
 * account is deployed there, and the owner holding its root alone with the
 * configuration hash WeightedValidator keeps (both null without such a root).
 */
export type SliceWalletIndexedRoot = {
  configuration: Hex | null
  deployed: boolean
  owner: Address | null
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
