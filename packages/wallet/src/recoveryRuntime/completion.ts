import type { Address, Hex } from "viem"
import { getSliceWalletP256SignerId } from "../protocol/p256Server"
import { isSliceWalletRootOwner } from "../protocol/weightedRoot"
import type {
  SliceWalletRecoverySession,
  SliceWalletRecoverySessionCredential
} from "../types/recoveryRuntime"
import { saveSliceWalletRecoverySession } from "./session"

const selectedAccount = (
  session: SliceWalletRecoverySession | null,
  account: Address,
  accountIndex: number
) =>
  session?.accounts.find(
    (candidate) =>
      candidate.accountIndex === accountIndex &&
      candidate.account.toLowerCase() === account.toLowerCase()
  )

/**
 * What reads the account's root on every chain a recovery ran on, asking
 * which of `owners` (owner ids) each holds: null for a chain with no root
 * of WeightedValidator's.
 */
type SliceWalletRecoveryRootsRead = (
  owners: readonly Address[]
) => Promise<readonly ({ owners: readonly Address[] } | null)[]>

/**
 * Whether the given passkey is an owner of the account's root on every
 * chain `readRoots` reads.
 */
export const verifySliceWalletRecoveredRoot = async ({
  publicKey,
  readRoots
}: {
  publicKey: Hex
  readRoots: SliceWalletRecoveryRootsRead
}) => {
  const roots = await readRoots([getSliceWalletP256SignerId(publicKey)])
  return (
    roots.length > 0 &&
    roots.every(
      (root) =>
        root !== null &&
        isSliceWalletRootOwner({ owners: root.owners, publicKey })
    )
  )
}

/** Records a verified root before any retry journal is removed. */
export const recordSliceWalletRecoveryCompletion = ({
  account,
  accountIndex,
  chainIds,
  credential,
  invalidatedEpoch,
  session,
  storage
}: {
  account: Address
  accountIndex: number
  /** The chains the recovery ran on: the ones its root is verified on. */
  chainIds: readonly number[]
  credential: SliceWalletRecoverySessionCredential
  invalidatedEpoch?: number
  session: SliceWalletRecoverySession
  storage: Storage
}) => {
  const existing = selectedAccount(session, account, accountIndex)
  if (existing === undefined) {
    throw new Error("The recovery checkpoint does not match this account.")
  }
  const next = {
    ...session,
    accounts: session.accounts.map((candidate) => {
      if (candidate !== existing) return candidate
      // A verified recovery keeps no request.
      const { requests: _requests, ...rest } = candidate
      return {
        ...rest,
        ...(invalidatedEpoch === undefined ? {} : { invalidatedEpoch }),
        phase: "verified" as const,
        verifiedChainIds: chainIds,
        verifiedRootPublicKey: credential.credentialPublicKey
      }
    }),
    idCredential: credential
  } satisfies SliceWalletRecoverySession
  saveSliceWalletRecoverySession(storage, next)
}

export const readSliceWalletRecoveryCompletion = async ({
  account,
  accountIndex,
  invalidatedEpoch,
  readAuthorizationEpoch,
  readRoots,
  session
}: {
  account: Address
  accountIndex: number
  invalidatedEpoch?: number
  readAuthorizationEpoch: () => Promise<number>
  readRoots: SliceWalletRecoveryRootsRead
  session: SliceWalletRecoverySession | null
}) => {
  const checkpoint = selectedAccount(session, account, accountIndex)
  const epochs = [checkpoint?.invalidatedEpoch, invalidatedEpoch].filter(
    (epoch): epoch is number => epoch !== undefined
  )
  const savedEpoch = epochs.length === 0 ? undefined : Math.max(...epochs)
  const verifiedKey =
    checkpoint?.phase === "verified"
      ? checkpoint.verifiedRootPublicKey
      : undefined
  const [completed, currentEpoch] = await Promise.all([
    verifiedKey === undefined
      ? false
      : verifySliceWalletRecoveredRoot({
          publicKey: verifiedKey,
          readRoots
        }),
    savedEpoch === undefined ? null : readAuthorizationEpoch()
  ])
  return {
    authorizationInvalidationConfirmed:
      savedEpoch !== undefined &&
      currentEpoch !== null &&
      currentEpoch >= savedEpoch,
    completed
  }
}
