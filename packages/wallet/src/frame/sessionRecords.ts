import type { SliceWalletFrameSessionKey } from "../protocol/index"
import type {
  SliceWalletStoredGrantMetadata,
  SliceWalletStoredSession
} from "../types"

export const normalizeOrigin = (origin: string) => new URL(origin).origin
/**
 * A checkout key is the account's on a chain, whatever site it serves, so
 * its record is keyed by account and chain alone. Every other key belongs to
 * the app origin it was created for.
 */
export const getCheckoutRecordKey = (key: SliceWalletFrameSessionKey) =>
  ["checkout", key.account.toLowerCase(), key.chainId].join(":")
/** The mark that this browser's checkout key of the account was removed. */
export const getRemovedCheckoutRecordKey = (key: SliceWalletFrameSessionKey) =>
  `removed:${getCheckoutRecordKey(key)}`
export const getRecordKey = (
  appOrigin: string,
  key: SliceWalletFrameSessionKey
) =>
  key.grantKind === "checkout"
    ? getCheckoutRecordKey(key)
    : [
        normalizeOrigin(appOrigin),
        key.account.toLowerCase(),
        key.chainId,
        key.grantKind
      ].join(":")
export const getPendingRecordKey = (
  appOrigin: string,
  key: SliceWalletFrameSessionKey
) => `${getRecordKey(appOrigin, key)}:pending`
export const getGrantRecordKey = (
  appOrigin: string,
  key: SliceWalletFrameSessionKey
) => `grant:${getRecordKey(appOrigin, key)}`
export const getAccountUnlockKey = (appOrigin: string, account: string) =>
  `unlock:${normalizeOrigin(appOrigin)}:${account.toLowerCase()}`

export const grantMetadata = (
  record: SliceWalletStoredSession,
  persistenceGranted: boolean,
  recordedAt = Date.now()
): SliceWalletStoredGrantMetadata => ({
  account: record.session.account,
  appOrigin: normalizeOrigin(record.appOrigin),
  chainId: record.session.chainId,
  expiresAt: record.session.expiresAt,
  grantKind: record.session.grantKind,
  permissionId: record.session.permissionId,
  persistenceGranted,
  recordedAt,
  signerId: record.session.signerId
})
