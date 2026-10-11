import type { Address, Hex } from "viem"
import { parseSliceWalletUncompressedPublicKey } from "../rootValidator"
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
 * Whether the account's onchain root is the given passkey public key on every
 * chain `readRootPublicKeys` reads.
 */
export const verifySliceWalletRecoveredRoot = async ({
  publicKey,
  readRootPublicKeys
}: {
  publicKey: Hex
  readRootPublicKeys: () => Promise<
    readonly ({ x: bigint; y: bigint } | null)[]
  >
}) => {
  const expected = parseSliceWalletUncompressedPublicKey(publicKey)
  const roots = await readRootPublicKeys()
  return (
    roots.length > 0 &&
    roots.every(
      (root) => root !== null && root.x === expected.x && root.y === expected.y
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
  readRootPublicKeys,
  session
}: {
  account: Address
  accountIndex: number
  invalidatedEpoch?: number
  readAuthorizationEpoch: () => Promise<number>
  readRootPublicKeys: () => Promise<
    readonly ({ x: bigint; y: bigint } | null)[]
  >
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
          readRootPublicKeys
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
