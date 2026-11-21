import { describe, expect, it, spyOn } from "bun:test"
import {
  IDBDatabase as FakeIDBDatabase,
  IDBObjectStore as FakeIDBObjectStore,
  IDBFactory
} from "fake-indexeddb"
import type { Address } from "viem"
import { generateSliceWalletP256KeyPair } from "../p256"
import { createSliceCheckoutPolicyDescriptor } from "../protocol/execution"
import type { SliceWalletFrameSession } from "../protocol/index"
import { getWalletPermissionId } from "../protocol/index"
import { createSliceWalletMemorySessionStore } from "./memorySessionStore"
import { createSliceWalletIndexedDbSessionStore } from "./sessionStore"

const account = "0x1000000000000000000000000000000000000001" as Address
// A policy rule may not target the account itself.
const recipient = "0x1000000000000000000000000000000000000002" as Address

/** Writes records into the signer database at `version`, as a build would. */
const putRawRecords = (
  indexedDb: IDBFactory,
  version: number,
  records: readonly object[]
) =>
  new Promise<void>((resolve, reject) => {
    const request = indexedDb.open("slice-wallet-signer", version)
    request.addEventListener("upgradeneeded", () => {
      const store = request.result.createObjectStore("sessions", {
        keyPath: "id"
      })
      for (const record of records) store.put(record)
    })
    request.addEventListener("success", () => {
      request.result.close()
      resolve()
    })
    request.addEventListener("error", () => reject(request.error))
  })

describe("signer-frame session store", () => {
  it("partitions records by normalized app origin", async () => {
    const keyPair = await generateSliceWalletP256KeyPair()
    const session = {
      account,
      chainId: 8453,
      expiresAt: 4_000_000_000,
      grantKind: "generic",
      permissionId: "0x01020304",
      policy: {
        account,
        calls: [
          {
            parameterRules: [],
            selector: "0x00000000",
            target: recipient,
            valueLimit: 1n
          }
        ],
        chainId: 8453,
        grantKind: "generic",
        validAfter: 100,
        validUntil: 4_000_000_000,
        version: 1
      },
      publicKey: keyPair.publicKeyHex,
      signerId: keyPair.signerId
    } as const satisfies SliceWalletFrameSession
    const store = createSliceWalletMemorySessionStore()
    await store.putPending({
      appOrigin: "https://shop.example/path",
      privateKey: keyPair.privateKey,
      session
    })

    expect(await store.get("https://shop.example", session)).toBeNull()
    expect(
      (await store.getPending("https://shop.example", session))?.session
    ).toEqual(session)
    await store.commitPending("https://shop.example", session)
    expect((await store.get("https://shop.example", session))?.session).toEqual(
      session
    )
    expect(await store.get("https://other.example", session)).toBeNull()
  })

  it("preserves an active key when a replacement is discarded", async () => {
    const first = await generateSliceWalletP256KeyPair()
    const replacement = await generateSliceWalletP256KeyPair()
    const session = {
      account,
      chainId: 8453,
      expiresAt: 200,
      grantKind: "generic",
      permissionId: "0x01020304",
      policy: {
        account,
        calls: [],
        chainId: 8453,
        grantKind: "generic",
        validAfter: 100,
        validUntil: 200,
        version: 1
      },
      publicKey: first.publicKeyHex,
      signerId: first.signerId
    } as const satisfies SliceWalletFrameSession
    const store = createSliceWalletMemorySessionStore()
    await store.putPending({
      appOrigin: "https://shop.example",
      privateKey: first.privateKey,
      session
    })
    await store.commitPending("https://shop.example", session)
    await store.putPending({
      appOrigin: "https://shop.example",
      privateKey: replacement.privateKey,
      session: {
        ...session,
        publicKey: replacement.publicKeyHex,
        signerId: replacement.signerId
      }
    })
    await store.deletePending("https://shop.example", session)

    expect(
      (await store.get("https://shop.example", session))?.session.signerId
    ).toBe(first.signerId)
  })

  it("keeps one management session per account and chain", async () => {
    const first = await generateSliceWalletP256KeyPair()
    const second = await generateSliceWalletP256KeyPair()
    const createSession = (
      keyPair: Awaited<ReturnType<typeof generateSliceWalletP256KeyPair>>
    ) =>
      ({
        account,
        chainId: 8453,
        coSignerAddress: recipient,
        expiresAt: 200,
        grantKind: "management",
        permissionId: "0x01020304",
        policy: {
          account,
          calls: [],
          chainId: 8453,
          grantKind: "management",
          validAfter: 100,
          validUntil: 200,
          version: 1
        },
        publicKey: keyPair.publicKeyHex,
        signerId: keyPair.signerId
      }) satisfies SliceWalletFrameSession
    const firstSession = createSession(first)
    const secondSession = createSession(second)
    const store = createSliceWalletMemorySessionStore()

    await store.putPending({
      appOrigin: "https://shop.example",
      privateKey: first.privateKey,
      session: firstSession
    })
    await store.commitPending("https://shop.example", firstSession)
    await store.putPending({
      appOrigin: "https://shop.example",
      privateKey: second.privateKey,
      session: secondSession
    })
    await store.commitPending("https://shop.example", secondSession)

    await expect(
      store.get("https://shop.example", secondSession)
    ).resolves.toMatchObject({ session: { signerId: second.signerId } })
  })

  it("starts an older database version empty", async () => {
    const indexedDb = new IDBFactory()
    // An older version's store, holding a record in the current shape.
    await putRawRecords(indexedDb, 1, [
      {
        id: `unlock:https://shop.example:${account.toLowerCase()}`,
        recordType: "unlock",
        schemaVersion: 2,
        unlocked: true
      }
    ])
    const store = createSliceWalletIndexedDbSessionStore(indexedDb)
    await expect(
      store.isAccountUnlocked("https://shop.example", account)
    ).resolves.toBe(false)
  })

  it("collects expired IndexedDB sessions", async () => {
    const indexedDb = new IDBFactory()
    const keyPair = await generateSliceWalletP256KeyPair()
    const policy = {
      account,
      calls: [
        {
          parameterRules: [],
          selector: "0x00000000",
          target: recipient,
          valueLimit: 0n
        }
      ],
      chainId: 8453,
      grantKind: "management",
      validAfter: 100,
      validUntil: 200,
      version: 1
    } as const
    const session = {
      account,
      chainId: 8453,
      coSignerAddress: recipient,
      expiresAt: policy.validUntil,
      grantKind: "management",
      permissionId: getWalletPermissionId(policy, keyPair.signerId),
      policy,
      publicKey: keyPair.publicKeyHex,
      signerId: keyPair.signerId
    } as const satisfies SliceWalletFrameSession
    await putRawRecords(indexedDb, 2, [
      {
        appOrigin: "https://shop.example",
        id: `https://shop.example:${account.toLowerCase()}:8453:management`,
        privateKey: keyPair.privateKey,
        recordType: "session",
        schemaVersion: 2,
        session
      }
    ])
    const store = createSliceWalletIndexedDbSessionStore(indexedDb)
    await expect(
      store.get("https://shop.example", session)
    ).resolves.toMatchObject({ session: { signerId: keyPair.signerId } })
    await new Promise((resolve) => setTimeout(resolve, 75))
    await expect(
      store.getState("https://shop.example", session)
    ).resolves.toEqual({ status: "missing" })
  })

  it("keeps the store usable when best-effort garbage collection fails", async () => {
    const indexedDb = new IDBFactory()
    const transaction = FakeIDBDatabase.prototype.transaction
    let rejectGarbageCollection = true
    const transactionSpy = spyOn(
      FakeIDBDatabase.prototype,
      "transaction"
    ).mockImplementation(function (
      this: IDBDatabase,
      ...parameters: Parameters<IDBDatabase["transaction"]>
    ) {
      if (rejectGarbageCollection && parameters[1] === "readwrite") {
        rejectGarbageCollection = false
        throw new Error("IndexedDB cleanup failed.")
      }
      return transaction.apply(this, parameters)
    })
    try {
      const store = createSliceWalletIndexedDbSessionStore(indexedDb)
      await expect(
        store.get("https://shop.example", {
          account,
          chainId: 8453,
          grantKind: "generic"
        })
      ).resolves.toBeNull()
      await new Promise((resolve) => setTimeout(resolve, 75))
      await store.setAccountUnlocked("https://shop.example", account, true)
      await expect(
        store.isAccountUnlocked("https://shop.example", account)
      ).resolves.toBe(true)
      expect(rejectGarbageCollection).toBe(false)
    } finally {
      transactionSpy.mockRestore()
    }
  })

  it("distinguishes an evicted key from an ordinary missing grant", async () => {
    const indexedDb = new IDBFactory()
    const keyPair = await generateSliceWalletP256KeyPair()
    const policy = {
      account,
      calls: [
        {
          parameterRules: [],
          selector: "0x00000000",
          target: recipient,
          valueLimit: 0n
        }
      ],
      chainId: 8453,
      grantKind: "management",
      validAfter: 100,
      validUntil: 4_000_000_000,
      version: 1
    } as const
    const session = {
      account,
      chainId: 8453,
      coSignerAddress: recipient,
      expiresAt: policy.validUntil,
      grantKind: "management",
      permissionId: getWalletPermissionId(policy, keyPair.signerId),
      policy,
      publicKey: keyPair.publicKeyHex,
      signerId: keyPair.signerId
    } as const satisfies SliceWalletFrameSession
    let persistenceGranted = false
    const store = createSliceWalletIndexedDbSessionStore(indexedDb, {
      persistenceGranted: () => persistenceGranted
    })
    await store.putPending({
      appOrigin: "https://shop.example",
      privateKey: keyPair.privateKey,
      session
    })
    persistenceGranted = true
    await store.commitPending("https://shop.example", session)

    // Reading a key's state writes nothing. (The store's one cleanup of
    // expired records may run meanwhile; it deletes none of these.)
    const writes: string[] = []
    const { delete: remove, put } = FakeIDBObjectStore.prototype
    const putSpy = spyOn(
      FakeIDBObjectStore.prototype,
      "put"
    ).mockImplementation(function (
      this: IDBObjectStore,
      ...parameters: Parameters<IDBObjectStore["put"]>
    ) {
      writes.push("put")
      return put.apply(this, parameters)
    })
    const deleteSpy = spyOn(
      FakeIDBObjectStore.prototype,
      "delete"
    ).mockImplementation(function (
      this: IDBObjectStore,
      ...parameters: Parameters<IDBObjectStore["delete"]>
    ) {
      writes.push("delete")
      return remove.apply(this, parameters)
    })
    try {
      await expect(
        store.getState("https://shop.example", session)
      ).resolves.toMatchObject({ status: "available" })
      expect(writes).toEqual([])
    } finally {
      putSpy.mockRestore()
      deleteSpy.mockRestore()
    }

    await new Promise<void>((resolve, reject) => {
      const request = indexedDb.open("slice-wallet-signer", 2)
      request.addEventListener("success", () => {
        const transaction = request.result.transaction("sessions", "readwrite")
        transaction
          .objectStore("sessions")
          .delete(
            `https://shop.example:${account.toLowerCase()}:8453:management`
          )
        transaction.addEventListener("complete", () => {
          request.result.close()
          resolve()
        })
        transaction.addEventListener("error", () => reject(transaction.error))
      })
      request.addEventListener("error", () => reject(request.error))
    })

    await expect(
      store.getState("https://shop.example", session)
    ).resolves.toMatchObject({
      metadata: {
        permissionId: session.permissionId,
        persistenceGranted: true,
        signerId: session.signerId
      },
      status: "evicted"
    })
    await expect(
      store.getState("https://other.example", session)
    ).resolves.toEqual({ status: "missing" })

    await new Promise<void>((resolve, reject) => {
      const request = indexedDb.open("slice-wallet-signer", 2)
      request.addEventListener("success", () => {
        const transaction = request.result.transaction("sessions", "readwrite")
        transaction.objectStore("sessions").put({
          id: `https://shop.example:${account.toLowerCase()}:8453:management`,
          recordType: "session",
          schemaVersion: 2
        })
        transaction.addEventListener("complete", () => {
          request.result.close()
          resolve()
        })
        transaction.addEventListener("error", () => reject(transaction.error))
      })
      request.addEventListener("error", () => reject(request.error))
    })
    await expect(
      store.getState("https://shop.example", session)
    ).resolves.toMatchObject({ status: "corrupt" })
  })

  it("persists connection state by app origin until explicit lock", async () => {
    const store = createSliceWalletMemorySessionStore()

    expect(await store.isAccountUnlocked("https://shop.example", account)).toBe(
      false
    )
    await store.setAccountUnlocked("https://shop.example/path", account, true)
    expect(await store.isAccountUnlocked("https://shop.example", account)).toBe(
      true
    )
    expect(
      await store.isAccountUnlocked("https://other.example", account)
    ).toBe(false)

    await store.setAccountUnlocked("https://shop.example", account, false)
    expect(await store.isAccountUnlocked("https://shop.example", account)).toBe(
      false
    )
  })

  describe("checkout keys", () => {
    const sessionKey = {
      account,
      chainId: 8453,
      grantKind: "checkout"
    } as const
    const checkoutKey = async () => {
      const keyPair = await generateSliceWalletP256KeyPair()
      const policy = createSliceCheckoutPolicyDescriptor({
        account,
        chainId: 8453,
        expiresAt: 4_000_000_000,
        startsAt: 100
      })
      return {
        keyPair,
        session: {
          account,
          chainId: 8453,
          checkout: {
            allowanceUsdMicros: "250000000"
          },
          coSignerAddress: recipient,
          expiresAt: policy.validUntil,
          grantKind: "checkout",
          permissionId: getWalletPermissionId(policy, keyPair.signerId),
          policy,
          publicKey: keyPair.publicKeyHex,
          signerId: keyPair.signerId
        } satisfies SliceWalletFrameSession
      }
    }
    const save = async (
      store: ReturnType<typeof createSliceWalletIndexedDbSessionStore>,
      appOrigin: string,
      key: Awaited<ReturnType<typeof checkoutKey>>
    ) => {
      await store.putPending({
        appOrigin,
        privateKey: key.keyPair.privateKey,
        session: key.session
      })
      await store.commitPending(appOrigin, key.session)
    }

    it("keys the record by account and chain, whatever site it serves", async () => {
      const store = createSliceWalletIndexedDbSessionStore(new IDBFactory())
      const key = await checkoutKey()
      await save(store, "https://shop.example", key)
      for (const origin of ["https://shop.example", "https://other.example"])
        expect((await store.get(origin, sessionKey))?.session.signerId).toBe(
          key.keyPair.signerId
        )
      // Another app's generic key stays its own.
      expect(
        await store.get("https://other.example", {
          ...sessionKey,
          grantKind: "generic"
        })
      ).toBeNull()
    })

    it("remembers a deleted key as removed, in each store that held it, until another key commits", async () => {
      const partition = new IDBFactory()
      const firstPartyFactory = new IDBFactory()
      const frame = createSliceWalletIndexedDbSessionStore(partition, {
        firstParty: async () => firstPartyFactory
      })
      // Deleting where no key is marks nothing.
      await frame.delete("https://slice.so", sessionKey)
      expect(await frame.isCheckoutKeyRemoved(sessionKey)).toBe(false)
      await save(frame, "https://slice.so", await checkoutKey())
      await frame.delete("https://slice.so", sessionKey)
      expect(await frame.isCheckoutKeyRemoved(sessionKey)).toBe(true)
      for (const factory of [partition, firstPartyFactory])
        expect(
          await createSliceWalletIndexedDbSessionStore(
            factory
          ).isCheckoutKeyRemoved(sessionKey)
        ).toBe(true)
      // Another account's key, and a generic key, are never marked.
      expect(
        await frame.isCheckoutKeyRemoved({ ...sessionKey, chainId: 1 })
      ).toBe(false)
      expect(
        await frame.isCheckoutKeyRemoved({
          ...sessionKey,
          grantKind: "generic"
        })
      ).toBe(false)
      // A key that installs here and commits ends it in both.
      await save(frame, "https://slice.so", await checkoutKey())
      expect(await frame.isCheckoutKeyRemoved(sessionKey)).toBe(false)
      expect(
        await createSliceWalletIndexedDbSessionStore(
          partition
        ).isCheckoutKeyRemoved(sessionKey)
      ).toBe(false)
    })

    it("keeps the key in its own partition where no first-party store is handed over, as WebKit's frames are", async () => {
      const partition = new IDBFactory()
      const firstPartyFactory = new IDBFactory()
      const frame = createSliceWalletIndexedDbSessionStore(partition, {
        firstParty: async () => null
      })
      const key = await checkoutKey()
      await save(frame, "https://slice.so", key)
      expect(
        (await frame.get("https://slice.so", sessionKey))?.session.signerId
      ).toBe(key.keyPair.signerId)
      // Slice ID's own windows, first-party, hold no key from this partition.
      const window = createSliceWalletIndexedDbSessionStore(firstPartyFactory)
      expect(await window.get("https://slice.so", sessionKey)).toBeNull()
    })

    it("prefers the first-party key, saves new keys to both stores, and keeps working when the first-party store fails", async () => {
      const partition = new IDBFactory()
      const firstPartyFactory = new IDBFactory()
      // A key this partition made before the browser handed the first-party store over.
      const partitionKey = await checkoutKey()
      await save(
        createSliceWalletIndexedDbSessionStore(partition),
        "https://othersite.example",
        partitionKey
      )
      // The key Slice ID's own window made, first-party.
      const sharedKey = await checkoutKey()
      await save(
        createSliceWalletIndexedDbSessionStore(firstPartyFactory),
        "https://id.slice.so",
        sharedKey
      )
      const frame = createSliceWalletIndexedDbSessionStore(partition, {
        firstParty: async () => firstPartyFactory
      })
      expect(
        (await frame.get("https://othersite.example", sessionKey))?.session
          .signerId
      ).toBe(sharedKey.keyPair.signerId)
      expect(
        (await frame.getState("https://othersite.example", sessionKey)).status
      ).toBe("available")

      // A new key goes to both, so either document finds it later.
      await frame.delete("https://othersite.example", sessionKey)
      const replacement = await checkoutKey()
      await save(frame, "https://othersite.example", replacement)
      for (const factory of [partition, firstPartyFactory])
        expect(
          (
            await createSliceWalletIndexedDbSessionStore(factory).get(
              "https://othersite.example",
              sessionKey
            )
          )?.session.signerId
        ).toBe(replacement.keyPair.signerId)
      // Its journal follows it into both copies.
      await frame.updateCheckoutKey(sessionKey, {
        checkoutKey: { walletPermissionId: "wallet-permission-1" },
        pending: false,
        signerId: replacement.keyPair.signerId
      })
      for (const factory of [partition, firstPartyFactory])
        expect(
          (
            await createSliceWalletIndexedDbSessionStore(factory).get(
              "https://othersite.example",
              sessionKey
            )
          )?.checkoutKey
        ).toEqual({ walletPermissionId: "wallet-permission-1" })
      // Another key's signer writes nothing.
      expect(
        await frame.updateCheckoutKey(sessionKey, {
          checkoutKey: { walletPermissionId: "wallet-permission-2" },
          pending: false,
          signerId: partitionKey.keyPair.signerId
        })
      ).toBeNull()

      const failing = createSliceWalletIndexedDbSessionStore(partition, {
        firstParty: async () => {
          throw new Error("Storage access was revoked.")
        }
      })
      expect(
        (await failing.get("https://othersite.example", sessionKey))?.session
          .signerId
      ).toBe(replacement.keyPair.signerId)
    })

    it("commits and deletes only the key the first store holds, never another document's", async () => {
      const partition = new IDBFactory()
      const firstPartyFactory = new IDBFactory()
      const origin = "https://othersite.example"
      // Each store holds a key of its own document, pending and committed.
      const partitionKey = await checkoutKey()
      const sharedKey = await checkoutKey()
      await save(
        createSliceWalletIndexedDbSessionStore(partition),
        origin,
        partitionKey
      )
      await save(
        createSliceWalletIndexedDbSessionStore(firstPartyFactory),
        origin,
        sharedKey
      )
      const signerIn = async (factory: IDBFactory, pending = false) => {
        const store = createSliceWalletIndexedDbSessionStore(factory)
        const record = pending
          ? await store.getPending(origin, sessionKey)
          : await store.get(origin, sessionKey)
        return record?.session.signerId ?? null
      }
      const frame = createSliceWalletIndexedDbSessionStore(partition, {
        firstParty: async () => firstPartyFactory
      })
      // The first-party key is deleted; the partition's own stays.
      await frame.delete(origin, sessionKey)
      expect(await signerIn(firstPartyFactory)).toBeNull()
      expect(await signerIn(partition)).toBe(partitionKey.keyPair.signerId)
      expect((await frame.get(origin, sessionKey))?.session.signerId).toBe(
        partitionKey.keyPair.signerId
      )

      // Two pending keys: the first-party one is committed alone.
      const nextShared = await checkoutKey()
      const nextPartition = await checkoutKey()
      for (const [factory, key] of [
        [firstPartyFactory, nextShared],
        [partition, nextPartition]
      ] as const)
        await createSliceWalletIndexedDbSessionStore(factory).putPending({
          appOrigin: origin,
          privateKey: key.keyPair.privateKey,
          session: key.session
        })
      expect(
        (await frame.commitPending(origin, sessionKey)).session.signerId
      ).toBe(nextShared.keyPair.signerId)
      expect(await signerIn(firstPartyFactory)).toBe(
        nextShared.keyPair.signerId
      )
      expect(await signerIn(partition)).toBe(partitionKey.keyPair.signerId)
      expect(await signerIn(partition, true)).toBe(
        nextPartition.keyPair.signerId
      )
      // Deleting the pending key leaves the partition's own pending key.
      await createSliceWalletIndexedDbSessionStore(
        firstPartyFactory
      ).putPending({
        appOrigin: origin,
        privateKey: nextShared.keyPair.privateKey,
        session: nextShared.session
      })
      await frame.deletePending(origin, sessionKey)
      expect(await signerIn(firstPartyFactory, true)).toBeNull()
      expect(await signerIn(partition, true)).toBe(
        nextPartition.keyPair.signerId
      )
    })

    it("reads a first-party store that fails as an empty one, in every operation", async () => {
      const partition = new IDBFactory()
      // Storage access granted, then every request to it refused.
      const broken = Object.assign(new IDBFactory(), {
        open: () => {
          throw new Error("Storage access was revoked.")
        }
      })
      const frame = createSliceWalletIndexedDbSessionStore(partition, {
        firstParty: async () => broken
      })
      const origin = "https://othersite.example"
      const key = await checkoutKey()
      expect(await frame.get(origin, sessionKey)).toBeNull()
      expect(await frame.getPending(origin, sessionKey)).toBeNull()
      expect((await frame.getState(origin, sessionKey)).status).toBe("missing")
      // Saved, committed and journaled in the partition all the same.
      await save(frame, origin, key)
      expect((await frame.get(origin, sessionKey))?.session.signerId).toBe(
        key.keyPair.signerId
      )
      expect((await frame.getState(origin, sessionKey)).status).toBe(
        "available"
      )
      expect(
        (
          await frame.updateCheckoutKey(sessionKey, {
            checkoutKey: { walletPermissionId: "wallet-permission-1" },
            pending: false,
            signerId: key.keyPair.signerId
          })
        )?.checkoutKey
      ).toEqual({ walletPermissionId: "wallet-permission-1" })
      await frame.deletePending(origin, sessionKey)
      await frame.delete(origin, sessionKey)
      expect(await frame.get(origin, sessionKey)).toBeNull()
    })
  })
})
