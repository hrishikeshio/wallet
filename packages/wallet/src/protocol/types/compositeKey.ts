import type { Hex } from "viem"

/**
 * A composite key's parts (`encodeSliceWalletCompositeKey`): `threshold` of
 * its `members` must sign, each an Ethereum address (20 bytes) or an
 * ERC-7913 signer (a verifier's address, then its key), a composite key's
 * among them; `salt`, any bytes, only tells two keys of the same members
 * apart.
 */
export type SliceWalletCompositeKey = {
  members: readonly Hex[]
  salt?: Hex
  threshold: number
}

/** One member's signature in a composite signature: its index in the key. */
export type SliceWalletCompositeSignatureEntry = {
  index: number
  signature: Hex
}
