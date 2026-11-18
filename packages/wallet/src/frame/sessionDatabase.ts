import { parseSliceWalletFrameSession } from "../ceremony/protocol"
import type { SliceWalletFrameSessionKey } from "../protocol/index"
import type {
  SliceWalletSessionState,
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
  grantMetadata,
  normalizeOrigin
} from "./sessionRecords"

const databaseName = "slice-wallet-signer"
const databaseVersion = 2
const objectStoreName = "sessions"
const recordSchemaVersion = 2

type PersistedSession = SliceWalletStoredSession & {
  id: string
  recordType: "session"
  schemaVersion: typeof recordSchemaVersion
}
type PersistedGrant = SliceWalletStoredGrantMetadata & {
  id: string
  recordType: "grant"
  schemaVersion: typeof recordSchemaVersion
}
type PersistedAccountUnlock = {
  id: string
  recordType: "unlock"
  schemaVersion: typeof recordSchemaVersion
  unlocked: true
}
/** This browser's checkout key of an account was removed. */
type PersistedCheckoutKeyRemoval = {
  id: string
  recordType: "removed"
  schemaVersion: typeof recordSchemaVersion
}

const requestResult = <T>(request: IDBRequest<T>) =>
  new Promise<T>((resolve, reject) => {
    request.addEventListener("success", () => resolve(request.result), {
      once: true
    })
    request.addEventListener(
      "error",
      () => reject(request.error ?? new Error("IndexedDB request failed.")),
      { once: true }
    )
  })

const transactionComplete = (transaction: IDBTransaction) =>
  new Promise<void>((resolve, reject) => {
    transaction.addEventListener("complete", () => resolve(), { once: true })
    transaction.addEventListener(
      "abort",
      () =>
        reject(
          transaction.error ?? new Error("IndexedDB transaction aborted.")
        ),
      { once: true }
    )
    transaction.addEventListener(
      "error",
      () =>
        reject(transaction.error ?? new Error("IndexedDB transaction failed.")),
      { once: true }
    )
  })

const openDatabase = (indexedDb: IDBFactory) => {
  const request = indexedDb.open(databaseName, databaseVersion)
  // Records of an older version are never read: its store starts empty.
  request.addEventListener("upgradeneeded", () => {
    const database = request.result
    if (database.objectStoreNames.contains(objectStoreName))
      database.deleteObjectStore(objectStoreName)
    database.createObjectStore(objectStoreName, { keyPath: "id" })
  })
  return requestResult(request)
}

const validPrivateKey = (key: CryptoKey) =>
  key.type === "private" &&
  key.extractable === false &&
  key.algorithm.name === "ECDSA" &&
  "namedCurve" in key.algorithm &&
  key.algorithm.namedCurve === "P-256" &&
  key.usages.length === 1 &&
  key.usages[0] === "sign"

const parseSession = (
  record: PersistedSession | undefined,
  expectedId: string
) => {
  if (
    record === undefined ||
    record.id !== expectedId ||
    record.recordType !== "session" ||
    record.schemaVersion !== recordSchemaVersion ||
    !(record.privateKey instanceof CryptoKey) ||
    !validPrivateKey(record.privateKey)
  ) {
    return null
  }
  try {
    const session = parseSliceWalletFrameSession(record.session)
    if (
      normalizeOrigin(record.appOrigin) !== record.appOrigin ||
      getRecordKey(record.appOrigin, session) !==
        expectedId.replace(/:pending$/, "")
    ) {
      return null
    }
    return { ...record, session }
  } catch {
    return null
  }
}

const parseGrant = (value: PersistedGrant | undefined, expectedId: string) => {
  try {
    return value !== undefined &&
      value.id === expectedId &&
      value.recordType === "grant" &&
      value.schemaVersion === recordSchemaVersion &&
      /^0x[0-9a-fA-F]{40}$/.test(value.account) &&
      normalizeOrigin(value.appOrigin) === value.appOrigin &&
      Number.isSafeInteger(value.chainId) &&
      value.chainId > 0 &&
      Number.isSafeInteger(value.expiresAt) &&
      value.expiresAt > 0 &&
      (value.grantKind === "checkout" ||
        value.grantKind === "generic" ||
        value.grantKind === "management") &&
      /^0x[0-9a-fA-F]{8}$/.test(value.permissionId) &&
      typeof value.persistenceGranted === "boolean" &&
      Number.isSafeInteger(value.recordedAt) &&
      value.recordedAt > 0 &&
      /^0x[0-9a-fA-F]{40}$/.test(value.signerId) &&
      getGrantRecordKey(value.appOrigin, value) === expectedId
      ? value
      : null
  } catch {
    return null
  }
}

const readPersistedSession = async (store: IDBObjectStore, id: string) => {
  const direct = (await requestResult(store.get(id))) as
    | PersistedSession
    | undefined
  return parseSession(direct, id)
}

const readPersistedState = async (
  store: IDBObjectStore,
  appOrigin: string,
  key: SliceWalletFrameSessionKey
): Promise<SliceWalletSessionState> => {
  const id = getRecordKey(appOrigin, key)
  const directRequest = requestResult(store.get(id)) as Promise<
    PersistedSession | undefined
  >
  const metadataId = getGrantRecordKey(appOrigin, key)
  const metadataRequest = requestResult(store.get(metadataId)) as Promise<
    PersistedGrant | undefined
  >
  const [direct, rawMetadata] = await Promise.all([
    directRequest,
    metadataRequest
  ])
  const metadata = parseGrant(rawMetadata, metadataId)
  const record = parseSession(direct, id)
  if (record !== null) return { record, status: "available" }
  if (direct !== undefined) store.delete(id)
  if (rawMetadata !== undefined && metadata === null) store.delete(metadataId)
  if (
    direct !== undefined ||
    (rawMetadata !== undefined && metadata === null)
  ) {
    return {
      ...(metadata === null ? {} : { metadata }),
      status: "corrupt"
    }
  }
  if (metadata === null) return { status: "missing" }
  return {
    metadata,
    status: direct === undefined ? "evicted" : "corrupt"
  }
}

const deleteExpiredSessions = async (database: IDBDatabase) => {
  const transaction = database.transaction(objectStoreName, "readwrite")
  const completed = transactionComplete(transaction)
  const request = transaction.objectStore(objectStoreName).openCursor()
  const cursorCompleted = new Promise<void>((resolve, reject) => {
    request.addEventListener("success", () => {
      const cursor = request.result
      if (cursor === null) {
        resolve()
        return
      }
      const value = cursor.value as
        | PersistedAccountUnlock
        | PersistedCheckoutKeyRemoval
        | PersistedGrant
        | PersistedSession
      const expiresAt =
        "session" in value
          ? value.session.expiresAt
          : value.recordType === "grant"
            ? value.expiresAt
            : null
      if (expiresAt !== null && expiresAt <= Math.floor(Date.now() / 1_000)) {
        cursor.delete()
      }
      cursor.continue()
    })
    request.addEventListener(
      "error",
      () => reject(request.error ?? new Error("IndexedDB cursor failed.")),
      { once: true }
    )
  })
  await Promise.all([cursorCompleted, completed])
}

/** One IndexedDB: this document's own, or Slice ID's first-party one. */
export const createDatabaseSessionStore = (
  indexedDb: IDBFactory,
  getPersistenceGranted: () => boolean
): SliceWalletSessionStore => {
  let garbageCollectionScheduled = false
  const scheduleGarbageCollection = () => {
    if (garbageCollectionScheduled) return
    garbageCollectionScheduled = true
    const run = () => {
      void (async () => {
        const database = await openDatabase(indexedDb)
        try {
          await deleteExpiredSessions(database)
        } finally {
          database.close()
        }
      })().catch(() => undefined)
    }
    if (typeof requestIdleCallback === "function") {
      requestIdleCallback(run, { timeout: 5_000 })
    } else {
      setTimeout(run, 50)
    }
  }
  const closeSessionDatabase = (database: IDBDatabase) => {
    database.close()
    scheduleGarbageCollection()
  }
  const openSessionDatabase = () => openDatabase(indexedDb)
  const readSession = async (id: string) => {
    const database = await openSessionDatabase()
    const transaction = database.transaction(objectStoreName, "readonly")
    const record = await readPersistedSession(
      transaction.objectStore(objectStoreName),
      id
    )
    await transactionComplete(transaction)
    closeSessionDatabase(database)
    return record
  }
  const readAvailableSession = (
    appOrigin: string,
    key: SliceWalletFrameSessionKey
  ) => readSession(getRecordKey(appOrigin, key))
  return {
    commitPending: async (appOrigin, key) => {
      const database = await openSessionDatabase()
      const transaction = database.transaction(objectStoreName, "readwrite")
      const store = transaction.objectStore(objectStoreName)
      const pending = await readPersistedSession(
        store,
        getPendingRecordKey(appOrigin, key)
      )
      if (pending === null) {
        transaction.abort()
        closeSessionDatabase(database)
        throw new Error("Pending wallet session is unavailable.")
      }
      const committed = {
        ...pending,
        id: getRecordKey(appOrigin, key)
      } satisfies PersistedSession
      const metadata = grantMetadata(committed, getPersistenceGranted())
      store.put(committed)
      store.put({
        ...metadata,
        id: getGrantRecordKey(appOrigin, key),
        recordType: "grant",
        schemaVersion: recordSchemaVersion
      } satisfies PersistedGrant)
      store.delete(getPendingRecordKey(appOrigin, key))
      // A key of the account is here again.
      if (key.grantKind === "checkout")
        store.delete(getRemovedCheckoutRecordKey(key))
      await transactionComplete(transaction)
      closeSessionDatabase(database)
      return committed
    },
    delete: async (appOrigin, key) => {
      const database = await openSessionDatabase()
      const transaction = database.transaction(objectStoreName, "readwrite")
      const store = transaction.objectStore(objectStoreName)
      if (
        key.grantKind === "checkout" &&
        (await requestResult(store.getKey(getRecordKey(appOrigin, key)))) !==
          undefined
      )
        store.put({
          id: getRemovedCheckoutRecordKey(key),
          recordType: "removed",
          schemaVersion: recordSchemaVersion
        } satisfies PersistedCheckoutKeyRemoval)
      store.delete(getRecordKey(appOrigin, key))
      store.delete(getPendingRecordKey(appOrigin, key))
      store.delete(getGrantRecordKey(appOrigin, key))
      await transactionComplete(transaction)
      closeSessionDatabase(database)
    },
    deletePending: async (appOrigin, key) => {
      const database = await openSessionDatabase()
      const transaction = database.transaction(objectStoreName, "readwrite")
      transaction
        .objectStore(objectStoreName)
        .delete(getPendingRecordKey(appOrigin, key))
      await transactionComplete(transaction)
      closeSessionDatabase(database)
    },
    get: readAvailableSession,
    getPending: (appOrigin, key) =>
      readSession(getPendingRecordKey(appOrigin, key)),
    getState: async (appOrigin, key) => {
      const available = await readAvailableSession(appOrigin, key)
      if (available !== null) return { record: available, status: "available" }
      const database = await openSessionDatabase()
      const transaction = database.transaction(objectStoreName, "readwrite")
      const state = await readPersistedState(
        transaction.objectStore(objectStoreName),
        appOrigin,
        key
      )
      await transactionComplete(transaction)
      closeSessionDatabase(database)
      return state
    },
    isAccountUnlocked: async (appOrigin, account) => {
      const database = await openSessionDatabase()
      const transaction = database.transaction(objectStoreName, "readonly")
      const record = (await requestResult(
        transaction
          .objectStore(objectStoreName)
          .get(getAccountUnlockKey(appOrigin, account))
      )) as PersistedAccountUnlock | undefined
      await transactionComplete(transaction)
      closeSessionDatabase(database)
      return (
        record?.recordType === "unlock" &&
        record.schemaVersion === recordSchemaVersion &&
        record.unlocked
      )
    },
    isCheckoutKeyRemoved: async (key) => {
      if (key.grantKind !== "checkout") return false
      const database = await openSessionDatabase()
      const transaction = database.transaction(objectStoreName, "readonly")
      const record = (await requestResult(
        transaction
          .objectStore(objectStoreName)
          .get(getRemovedCheckoutRecordKey(key))
      )) as PersistedCheckoutKeyRemoval | undefined
      await transactionComplete(transaction)
      closeSessionDatabase(database)
      return (
        record?.recordType === "removed" &&
        record.schemaVersion === recordSchemaVersion
      )
    },
    putPending: async (record) => {
      const database = await openSessionDatabase()
      const transaction = database.transaction(objectStoreName, "readwrite")
      transaction.objectStore(objectStoreName).put({
        ...record,
        appOrigin: normalizeOrigin(record.appOrigin),
        id: getPendingRecordKey(record.appOrigin, record.session),
        recordType: "session",
        schemaVersion: recordSchemaVersion
      } satisfies PersistedSession)
      await transactionComplete(transaction)
      closeSessionDatabase(database)
    },
    setAccountUnlocked: async (appOrigin, account, unlocked) => {
      const database = await openSessionDatabase()
      const transaction = database.transaction(objectStoreName, "readwrite")
      const store = transaction.objectStore(objectStoreName)
      const id = getAccountUnlockKey(appOrigin, account)
      if (unlocked) {
        store.put({
          id,
          recordType: "unlock",
          schemaVersion: recordSchemaVersion,
          unlocked: true
        } satisfies PersistedAccountUnlock)
      } else {
        store.delete(id)
      }
      await transactionComplete(transaction)
      closeSessionDatabase(database)
    },
    updateCheckoutKey: async (key, { checkoutKey, pending, signerId }) => {
      const id = `${getCheckoutRecordKey(key)}${pending ? ":pending" : ""}`
      const database = await openSessionDatabase()
      const transaction = database.transaction(objectStoreName, "readwrite")
      const store = transaction.objectStore(objectStoreName)
      const record = await readPersistedSession(store, id)
      if (
        key.grantKind !== "checkout" ||
        record === null ||
        record.session.signerId.toLowerCase() !== signerId.toLowerCase()
      ) {
        transaction.abort()
        closeSessionDatabase(database)
        return null
      }
      const updated = { ...record, checkoutKey } satisfies PersistedSession
      store.put(updated)
      await transactionComplete(transaction)
      closeSessionDatabase(database)
      return updated
    }
  }
}
