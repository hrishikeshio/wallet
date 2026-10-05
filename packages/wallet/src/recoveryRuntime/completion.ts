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

/** Whether the account's onchain root is the given passkey public key. */
export const verifySliceWalletRecoveredRoot = async ({
  publicKey,
  readRootPublicKey
}: {
  publicKey: Hex
  readRootPublicKey: () => Promise<{ x: bigint; y: bigint } | null>
}) => {
  const expected = parseSliceWalletUncompressedPublicKey(publicKey)
  const root = await readRootPublicKey()
  return root !== null && root.x === expected.x && root.y === expected.y
}

/** Records a verified root before any retry journal is removed. */
export const recordSliceWalletRecoveryCompletion = ({
  account,
  accountIndex,
  credential,
  invalidatedEpoch,
  session,
  storage
}: {
  account: Address
  accountIndex: number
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
    accounts: session.accounts.map((candidate) =>
      candidate === existing
        ? {
            ...candidate,
            ...(invalidatedEpoch === undefined ? {} : { invalidatedEpoch }),
            phase: "verified" as const,
            proposal: null,
            verifiedRootPublicKey: credential.credentialPublicKey
          }
        : candidate
    ),
    idCredential: credential
  } satisfies SliceWalletRecoverySession
  saveSliceWalletRecoverySession(storage, next)
}

export const readSliceWalletRecoveryCompletion = async ({
  account,
  accountIndex,
  invalidatedEpoch,
  readAuthorizationEpoch,
  readRootPublicKey,
  session
}: {
  account: Address
  accountIndex: number
  invalidatedEpoch?: number
  readAuthorizationEpoch: () => Promise<number>
  readRootPublicKey: () => Promise<{ x: bigint; y: bigint } | null>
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
          readRootPublicKey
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
