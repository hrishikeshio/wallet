import { parseSliceWalletFrameSession } from "../ceremony/protocol"
import type { SliceWalletFrameSessionKey } from "../protocol/index"
import type {
  SliceWalletSessionState,
  SliceWalletSessionStore,
  SliceWalletStoredGrantMetadata,
  SliceWalletStoredSession
} from "../types"

const databaseName = "slice-wallet-signer"
const databaseVersion = 2
const objectStoreName = "sessions"
const recordSchemaVersion = 2

const normalizeOrigin = (origin: string) => new URL(origin).origin
const getRecordKey = (appOrigin: string, key: SliceWalletFrameSessionKey) =>
  [
    normalizeOrigin(appOrigin),
    key.account.toLowerCase(),
    key.chainId,
    key.grantKind
  ].join(":")
const getPendingRecordKey = (
  appOrigin: string,
  key: SliceWalletFrameSessionKey
) => `${getRecordKey(appOrigin, key)}:pending`
const getGrantRecordKey = (
  appOrigin: string,
  key: SliceWalletFrameSessionKey
) => `grant:${getRecordKey(appOrigin, key)}`
const getAccountUnlockKey = (appOrigin: string, account: string) =>
  `unlock:${normalizeOrigin(appOrigin)}:${account.toLowerCase()}`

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
type LegacyPersistedSession = SliceWalletStoredSession & { id: string }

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

const grantMetadata = (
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

const migrateLegacyRecords = (store: IDBObjectStore) => {
  const request = store.openCursor()
  request.addEventListener("success", () => {
    const cursor = request.result
    if (cursor === null) return
    const value = cursor.value as
      | LegacyPersistedSession
      | PersistedAccountUnlock
    try {
      if ("session" in value && typeof value.id === "string") {
        const record: PersistedSession = {
          ...value,
          appOrigin: normalizeOrigin(value.appOrigin),
          recordType: "session",
          schemaVersion: recordSchemaVersion
        }
        cursor.update(record)
        if (!value.id.endsWith(":pending")) {
          const metadata = grantMetadata(record, false)
          store.put({
            ...metadata,
            id: getGrantRecordKey(record.appOrigin, record.session),
            recordType: "grant",
            schemaVersion: recordSchemaVersion
          } satisfies PersistedGrant)
        }
      } else if ("unlocked" in value) {
        cursor.update({
          ...value,
          recordType: "unlock",
          schemaVersion: recordSchemaVersion
        } satisfies PersistedAccountUnlock)
      } else {
        cursor.delete()
      }
    } catch {
      cursor.delete()
    }
    cursor.continue()
  })
}

const openDatabase = (indexedDb: IDBFactory) => {
  const request = indexedDb.open(databaseName, databaseVersion)
  request.addEventListener("upgradeneeded", (event) => {
    const store = request.result.objectStoreNames.contains(objectStoreName)
      ? request.transaction?.objectStore(objectStoreName)
      : request.result.createObjectStore(objectStoreName, { keyPath: "id" })
    if (store !== undefined && event.oldVersion < databaseVersion) {
      migrateLegacyRecords(store)
    }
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
  value: LegacyPersistedSession | PersistedSession | undefined,
  expectedId: string
) => {
  const record =
    value === undefined
      ? null
      : "recordType" in value
        ? value
        : ({
            ...value,
            recordType: "session",
            schemaVersion: recordSchemaVersion
          } satisfies PersistedSession)
  if (
    record === null ||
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
    | LegacyPersistedSession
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
    LegacyPersistedSession | PersistedSession | undefined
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
  if (record !== null) {
    if (direct !== undefined && !("recordType" in direct)) store.put(record)
    if (metadata === null && !id.endsWith(":pending")) {
      const restoredMetadata = grantMetadata(record, false)
      store.put({
        ...restoredMetadata,
        id: metadataId,
        recordType: "grant",
        schemaVersion: recordSchemaVersion
      } satisfies PersistedGrant)
    }
    return { record, status: "available" }
  }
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

export const createSliceWalletIndexedDbSessionStore = (
  indexedDb: IDBFactory = indexedDB,
  {
    persistenceGranted = false
  }: { persistenceGranted?: boolean | (() => boolean) } = {}
): SliceWalletSessionStore => {
  let garbageCollectionScheduled = false
  const getPersistenceGranted =
    typeof persistenceGranted === "function"
      ? persistenceGranted
      : () => persistenceGranted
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
  const readAvailableSession = async (
    appOrigin: string,
    key: SliceWalletFrameSessionKey
  ) => {
    const database = await openSessionDatabase()
    const transaction = database.transaction(objectStoreName, "readonly")
    const record = await readPersistedSession(
      transaction.objectStore(objectStoreName),
      getRecordKey(appOrigin, key)
    )
    await transactionComplete(transaction)
    closeSessionDatabase(database)
    return record
  }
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
      await transactionComplete(transaction)
      closeSessionDatabase(database)
      return committed
    },
    delete: async (appOrigin, key) => {
      const database = await openSessionDatabase()
      const transaction = database.transaction(objectStoreName, "readwrite")
      const store = transaction.objectStore(objectStoreName)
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
    getPending: async (appOrigin, key) => {
      const database = await openSessionDatabase()
      const transaction = database.transaction(objectStoreName, "readonly")
      const record = await readPersistedSession(
        transaction.objectStore(objectStoreName),
        getPendingRecordKey(appOrigin, key)
      )
      await transactionComplete(transaction)
      closeSessionDatabase(database)
      return record
    },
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
    }
  }
}

export const createSliceWalletMemorySessionStore =
  (): SliceWalletSessionStore => {
    const records = new Map<string, SliceWalletStoredSession>()
    const grants = new Map<string, SliceWalletStoredGrantMetadata>()
    const unlockedAccounts = new Set<string>()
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
        return pending
      },
      delete: async (appOrigin, key) => {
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
      }
    }
  }
