import type { Address, Hex } from "viem"
import { verifySliceWalletDeviceApproval } from "../deviceApproval"
import type {
  SliceWalletRelayPasskey,
  SliceWalletRelayPasskeyRefusal
} from "../types/relay"

/**
 * Whether the Slice relayer installs the passkey `credentialIdHash` for
 * `account`, with no chain read. Every check must hold, in this order:
 *
 * 1. the account's rows hold the passkey (`passkey_unknown`);
 * 2. the account did not remove it (`passkey_removed`): a removed passkey
 *    may still hold an approval no chain ended, and the relayer never
 *    hands it in;
 * 3. it holds an approval, and each one it holds is its signer's approval
 *    of this passkey for this account (`verifySliceWalletDeviceApproval`;
 *    `passkey_not_approved`).
 *
 * Which approval a chain takes, if any, is `planSliceWalletRelay`'s to say,
 * from a read of that chain.
 */
export const parseSliceWalletRelayPasskey = ({
  account,
  credentialIdHash,
  idOrigin,
  passkeys
}: {
  account: Address
  credentialIdHash: Hex
  idOrigin: string
  /** The registry's rows of the account's passkeys. */
  passkeys: readonly SliceWalletRelayPasskey[]
}):
  | { passkey: SliceWalletRelayPasskey }
  | { refused: SliceWalletRelayPasskeyRefusal } => {
  const passkey = passkeys.find(
    ({ credential }) =>
      credential.credentialIdHash.toLowerCase() ===
      credentialIdHash.toLowerCase()
  )
  if (passkey === undefined) return { refused: "passkey_unknown" }
  if (passkey.removed) return { refused: "passkey_removed" }
  if (
    passkey.approvals.length === 0 ||
    !passkey.approvals.every((approval) =>
      verifySliceWalletDeviceApproval({
        account,
        approval,
        credential: passkey.credential,
        idOrigin,
        rootCredential: approval.root
      })
    )
  )
    return { refused: "passkey_not_approved" }
  return { passkey }
}
