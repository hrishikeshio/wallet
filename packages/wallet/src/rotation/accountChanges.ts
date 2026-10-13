import type {
  SliceWalletAccountState,
  SliceWalletRotationAuthority
} from "../types/rotation"
import { getSliceWalletRotationNonceKey } from "./operation"

/** The acting key's next nonce in a state that was read. */
export const getSliceWalletAccountChangeNonce = ({
  authority,
  reference
}: {
  authority: SliceWalletRotationAuthority
  reference: Pick<SliceWalletAccountState, "nonces">
}) => {
  const key = getSliceWalletRotationNonceKey(authority)
  const sequence = reference.nonces.get(key)
  if (sequence === undefined)
    throw new Error("The signer's key is outside the state that was read.")
  return (key << 64n) | sequence
}
