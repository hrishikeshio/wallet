import type { SliceWalletFrameSessionKey } from "../protocol/index"
import type {
  SliceWalletSessionState,
  SliceWalletSessionStore,
  SliceWalletStoredSession
} from "../types"
import { createDatabaseSessionStore } from "./sessionDatabase"

/** The first answer of `stores` that `pick` accepts, in order. */
const firstOf = async <Result>(
  stores: readonly SliceWalletSessionStore[],
  read: (store: SliceWalletSessionStore) => Promise<Result>,
  pick: (result: Result) => boolean,
  fallback: Result
) => {
  for (const store of stores) {
    const result = await read(store)
    if (pick(result)) return result
  }
  return fallback
}

/**
 * The signer's IndexedDB store. A checkout key, the account's whatever site
 * it serves, is also read from and saved to Slice ID's first-party store
 * where `firstParty` hands one over: the first-party key is preferred, so a
 * key made in any Slice ID document serves every site that reaches it.
 * A key is committed or deleted only where a store holds that very key (its
 * signer), never over another one of the account's. Without it, or when it
 * fails, checkout keys live in this document's own partition only.
 * Everything else stays in this document's own store.
 */
export const createSliceWalletIndexedDbSessionStore = (
  indexedDb: IDBFactory = indexedDB,
  {
    firstParty,
    persistenceGranted = false
  }: {
    /**
     * Slice ID's first-party IndexedDB, where this document is partitioned
     * and the browser hands it over without a prompt; null otherwise.
     * Checkout keys are read from it first and saved to it as well.
     */
    firstParty?: () => Promise<IDBFactory | null>
    persistenceGranted?: boolean | (() => boolean)
  } = {}
): SliceWalletSessionStore => {
  const getPersistenceGranted =
    typeof persistenceGranted === "function"
      ? persistenceGranted
      : () => persistenceGranted
  const own = createDatabaseSessionStore(indexedDb, getPersistenceGranted)
  const shared = new WeakMap<IDBFactory, SliceWalletSessionStore>()
  /** The stores a checkout key may be in: the first-party one first. */
  const checkoutStores = async (): Promise<SliceWalletSessionStore[]> => {
    const factory =
      firstParty === undefined ? null : await firstParty().catch(() => null)
    if (factory === null || factory === indexedDb) return [own]
    let store = shared.get(factory)
    if (store === undefined) {
      store = createDatabaseSessionStore(factory, getPersistenceGranted)
      shared.set(factory, store)
    }
    return [guardedStore(store), own]
  }
  /** The first-party store fails as if it were empty: the partition still works. */
  const guardedStore = (
    store: SliceWalletSessionStore
  ): SliceWalletSessionStore => ({
    ...store,
    delete: (appOrigin, key) =>
      store.delete(appOrigin, key).catch(() => undefined),
    deletePending: (appOrigin, key) =>
      store.deletePending(appOrigin, key).catch(() => undefined),
    get: (appOrigin, key) => store.get(appOrigin, key).catch(() => null),
    getPending: (appOrigin, key) =>
      store.getPending(appOrigin, key).catch(() => null),
    getState: (appOrigin, key) =>
      store
        .getState(appOrigin, key)
        .catch((): SliceWalletSessionState => ({ status: "missing" })),
    isCheckoutKeyRemoved: (key) =>
      store.isCheckoutKeyRemoved(key).catch(() => false),
    putPending: (record) => store.putPending(record).catch(() => undefined),
    updateCheckoutKey: (key, update) =>
      store.updateCheckoutKey(key, update).catch(() => null)
  })
  const isCheckout = (key: SliceWalletFrameSessionKey) =>
    key.grantKind === "checkout"
  /**
   * The checkout stores whose record of `key` (`read`: committed or pending)
   * is the same key as the first one found: the one a read answers. A store
   * holding another browser document's key of the account keeps it.
   */
  const holdingFirst = async (
    read: (
      store: SliceWalletSessionStore
    ) => Promise<SliceWalletStoredSession | null>
  ) => {
    let signerId: string | null = null
    const holding: SliceWalletSessionStore[] = []
    for (const store of await checkoutStores()) {
      const record = await read(store)
      if (record === null) continue
      const signer = record.session.signerId.toLowerCase()
      signerId ??= signer
      if (signer === signerId) holding.push(store)
    }
    return holding
  }
  return {
    ...own,
    commitPending: async (appOrigin, key) => {
      if (!isCheckout(key)) return own.commitPending(appOrigin, key)
      let committed: SliceWalletStoredSession | null = null
      for (const store of await holdingFirst((store) =>
        store.getPending(appOrigin, key)
      )) {
        const result = await store
          .commitPending(appOrigin, key)
          .catch(() => null)
        committed ??= result
      }
      if (committed === null)
        throw new Error("Pending wallet session is unavailable.")
      return committed
    },
    delete: async (appOrigin, key) => {
      if (!isCheckout(key)) return own.delete(appOrigin, key)
      for (const store of await holdingFirst((store) =>
        store.get(appOrigin, key)
      ))
        await store.delete(appOrigin, key)
    },
    deletePending: async (appOrigin, key) => {
      if (!isCheckout(key)) return own.deletePending(appOrigin, key)
      for (const store of await holdingFirst((store) =>
        store.getPending(appOrigin, key)
      ))
        await store.deletePending(appOrigin, key)
    },
    get: async (appOrigin, key) =>
      isCheckout(key)
        ? firstOf(
            await checkoutStores(),
            (store) => store.get(appOrigin, key),
            (record) => record !== null,
            null
          )
        : own.get(appOrigin, key),
    getPending: async (appOrigin, key) =>
      isCheckout(key)
        ? firstOf(
            await checkoutStores(),
            (store) => store.getPending(appOrigin, key),
            (record) => record !== null,
            null
          )
        : own.getPending(appOrigin, key),
    getState: async (appOrigin, key) => {
      if (!isCheckout(key)) return own.getState(appOrigin, key)
      const states: SliceWalletSessionState[] = []
      for (const store of await checkoutStores()) {
        const state = await store.getState(appOrigin, key)
        if (state.status === "available") return state
        states.push(state)
      }
      // This document's own record says best why no key is available.
      return (
        states.findLast((state) => state.status !== "missing") ?? {
          status: "missing"
        }
      )
    },
    isCheckoutKeyRemoved: async (key) =>
      isCheckout(key) &&
      firstOf(
        await checkoutStores(),
        (store) => store.isCheckoutKeyRemoved(key),
        (removed) => removed,
        false
      ),
    putPending: async (record) => {
      if (!isCheckout(record.session)) return own.putPending(record)
      // Saved wherever this document reaches, so a later document finds it
      // in whichever store it can open.
      for (const store of await checkoutStores()) await store.putPending(record)
    },
    updateCheckoutKey: async (key, update) => {
      if (!isCheckout(key)) return null
      let updated: SliceWalletStoredSession | null = null
      for (const store of await checkoutStores()) {
        const result = await store.updateCheckoutKey(key, update)
        updated ??= result
      }
      return updated
    }
  }
}
