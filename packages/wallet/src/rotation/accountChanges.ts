import { sliceWalletChainRotationNonceKey } from "../protocol/rotationNonce"
import type { SliceWalletAccountState } from "../types/rotation"

/**
 * The next nonce of a change's own operation on the chain a state was read
 * from: its chain-bound rotation key, where the state stands.
 */
export const getSliceWalletAccountChangeNonce = ({
  reference
}: {
  reference: Pick<SliceWalletAccountState, "nonces">
}) => {
  const sequence = reference.nonces.get(sliceWalletChainRotationNonceKey)
  if (sequence === undefined)
    throw new Error("The rotation key is outside the state that was read.")
  return (sliceWalletChainRotationNonceKey << 64n) | sequence
}
