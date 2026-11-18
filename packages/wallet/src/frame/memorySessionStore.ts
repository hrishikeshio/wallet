import type { SliceWalletFrameSessionKey } from "../protocol/index"
import type {
  SliceWalletSessionStore,
  SliceWalletStoredGrantMetadata,
  SliceWalletStoredSession
} from "../types"
import {
  getAccountUnlockKey,
  getCheckoutRecordKey,
  getGrantRecordKey,
  getPendingRecordKey,
  getRecordKey,
  getRemovedCheckoutRecordKey,
  grantMetadata
} from "./sessionRecords"

export const createSliceWalletMemorySessionStore =
  (): SliceWalletSessionStore => {
    const records = new Map<string, SliceWalletStoredSession>()
    const grants = new Map<string, SliceWalletStoredGrantMetadata>()
    const unlockedAccounts = new Set<string>()
    const removedCheckoutKeys = new Set<string>()
    const read = (
      appOrigin: string,
      key: SliceWalletFrameSessionKey,
      pending: boolean
    ) =>
      records.get(
        pending
          ? getPendingRecordKey(appOrigin, key)
          : getRecordKey(appOrigin, key)
      ) ?? null
    return {
      commitPending: async (appOrigin, key) => {
        const pendingKey = getPendingRecordKey(appOrigin, key)
        const pending = read(appOrigin, key, true)
        if (pending === null) {
          throw new Error("Pending wallet session is unavailable.")
        }
        records.set(getRecordKey(appOrigin, key), pending)
        records.delete(pendingKey)
        grants.set(
          getGrantRecordKey(appOrigin, key),
          grantMetadata(pending, true)
        )
        if (key.grantKind === "checkout")
          removedCheckoutKeys.delete(getRemovedCheckoutRecordKey(key))
        return pending
      },
      delete: async (appOrigin, key) => {
        if (key.grantKind === "checkout" && read(appOrigin, key, false))
          removedCheckoutKeys.add(getRemovedCheckoutRecordKey(key))
        records.delete(getRecordKey(appOrigin, key))
        records.delete(getPendingRecordKey(appOrigin, key))
        grants.delete(getGrantRecordKey(appOrigin, key))
      },
      deletePending: async (appOrigin, key) => {
        records.delete(getPendingRecordKey(appOrigin, key))
      },
      get: async (appOrigin, key) => read(appOrigin, key, false),
      getPending: async (appOrigin, key) => read(appOrigin, key, true),
      getState: async (appOrigin, key) => {
        const record = read(appOrigin, key, false)
        if (record !== null) return { record, status: "available" }
        const metadata = grants.get(getGrantRecordKey(appOrigin, key))
        return metadata === undefined
          ? { status: "missing" }
          : { metadata, status: "evicted" }
      },
      isAccountUnlocked: async (appOrigin, account) =>
        unlockedAccounts.has(getAccountUnlockKey(appOrigin, account)),
      isCheckoutKeyRemoved: async (key) =>
        key.grantKind === "checkout" &&
        removedCheckoutKeys.has(getRemovedCheckoutRecordKey(key)),
      putPending: async (record) => {
        records.set(
          getPendingRecordKey(record.appOrigin, record.session),
          record
        )
      },
      setAccountUnlocked: async (appOrigin, account, unlocked) => {
        const key = getAccountUnlockKey(appOrigin, account)
        if (unlocked) unlockedAccounts.add(key)
        else unlockedAccounts.delete(key)
      },
      updateCheckoutKey: async (key, { checkoutKey, pending, signerId }) => {
        if (key.grantKind !== "checkout") return null
        const id = `${getCheckoutRecordKey(key)}${pending ? ":pending" : ""}`
        const record = records.get(id)
        if (
          record === undefined ||
          record.session.signerId.toLowerCase() !== signerId.toLowerCase()
        )
          return null
        const updated = { ...record, checkoutKey }
        records.set(id, updated)
        return updated
      }
    }
  }
