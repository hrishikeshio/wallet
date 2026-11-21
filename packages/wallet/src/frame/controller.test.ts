import { describe, expect, test } from "bun:test"
import { type Address, type Hex, hexToBytes, stringToBytes } from "viem"
import { getSliceWalletGrantRevocationProofMessage } from "../appAccountCalls"
import {
  getSliceWalletPermissionUnavailableReason,
  SliceWalletCheckoutKeyBusyError
} from "../execution/utils/slicePermissionErrors"
import { generateSliceWalletP256KeyPair } from "../p256"
import {
  createSliceCheckoutPolicyDescriptor,
  createSliceStoreManagementPolicyDescriptor,
  withSliceWalletManagementEnd
} from "../protocol/execution"
import {
  createNativeTransferCallRule,
  getWalletPermissionId,
  getWalletPolicyHash,
  type SliceWalletFrameSession,
  type SliceWalletProtocolValue,
  sliceWalletGrantLatestEndSec,
  verifySliceWalletP256,
  type WalletPolicyDescriptor
} from "../protocol/index"
import {
  formatSliceWalletExecutionGrantMessage,
  hashSliceWalletAppPermissionRegistrationFields,
  hashSliceWalletAppPermissionRequestFields,
  hashSliceWalletSessionRequest
} from "../protocol/server"
import type {
  SliceWalletFrameResponse,
  SliceWalletMessageWindow,
  SliceWalletSessionStore,
  SliceWalletStoredSession,
  SliceWalletWindowMessage
} from "../types/frame"
import { attachSliceWalletSignerFrame } from "./controller"
import { createSliceWalletMemorySessionStore } from "./memorySessionStore"

const account = "0x1000000000000000000000000000000000000001" as Address
const recipient = "0x2000000000000000000000000000000000000002" as Address
const nonce = `0x${"33".repeat(32)}` as Hex

class MockMessageWindow implements SliceWalletMessageWindow {
  readonly listeners = new Set<(event: SliceWalletWindowMessage) => void>()

  constructor(readonly parent: MessageEventSource) {}

  addEventListener(
    _type: "message",
    listener: (event: SliceWalletWindowMessage) => void
  ) {
    this.listeners.add(listener)
  }

  dispatch(event: SliceWalletWindowMessage) {
    for (const listener of this.listeners) listener(event)
  }

  removeEventListener(
    _type: "message",
    listener: (event: SliceWalletWindowMessage) => void
  ) {
    this.listeners.delete(listener)
  }
}

class MemorySessionStore implements SliceWalletSessionStore {
  readonly records = new Map<string, SliceWalletStoredSession>()
  readonly pending = new Map<string, SliceWalletStoredSession>()
  readonly unlockedAccounts = new Set<string>()
  readonly removedCheckoutKeys = new Set<string>()

  private key(
    origin: string,
    session: {
      account: Address
      chainId: number
      grantKind: string
    }
  ) {
    return [origin, session.account, session.chainId, session.grantKind].join(
      ":"
    )
  }

  async delete(
    origin: string,
    session: Parameters<MemorySessionStore["key"]>[1]
  ) {
    if (
      session.grantKind === "checkout" &&
      this.records.has(this.key(origin, session))
    )
      this.removedCheckoutKeys.add(this.key(origin, session))
    this.records.delete(this.key(origin, session))
    this.pending.delete(this.key(origin, session))
  }

  async isCheckoutKeyRemoved(
    session: Parameters<MemorySessionStore["key"]>[1]
  ) {
    return [...this.removedCheckoutKeys].some((id) =>
      id.endsWith(this.key("", session))
    )
  }

  async deletePending(
    origin: string,
    session: Parameters<MemorySessionStore["key"]>[1]
  ) {
    this.pending.delete(this.key(origin, session))
  }

  async get(origin: string, session: Parameters<MemorySessionStore["key"]>[1]) {
    return this.records.get(this.key(origin, session)) ?? null
  }

  async getPending(
    origin: string,
    session: Parameters<MemorySessionStore["key"]>[1]
  ) {
    return this.pending.get(this.key(origin, session)) ?? null
  }

  async getState(
    origin: string,
    session: Parameters<MemorySessionStore["key"]>[1]
  ) {
    const record = await this.get(origin, session)
    return record === null
      ? ({ status: "missing" } as const)
      : ({ record, status: "available" } as const)
  }

  async isAccountUnlocked(origin: string, accountAddress: Address) {
    return this.unlockedAccounts.has(
      `${new URL(origin).origin}:${accountAddress.toLowerCase()}`
    )
  }

  async putPending(record: SliceWalletStoredSession) {
    this.pending.set(this.key(record.appOrigin, record.session), record)
  }

  async setAccountUnlocked(
    origin: string,
    accountAddress: Address,
    unlocked: boolean
  ) {
    const key = `${new URL(origin).origin}:${accountAddress.toLowerCase()}`
    if (unlocked) this.unlockedAccounts.add(key)
    else this.unlockedAccounts.delete(key)
  }

  async commitPending(
    origin: string,
    session: Parameters<MemorySessionStore["key"]>[1]
  ) {
    const id = this.key(origin, session)
    const record = this.pending.get(id)
    if (record === undefined) throw new Error("Missing pending session.")
    this.records.set(id, record)
    this.pending.delete(id)
    this.removedCheckoutKeys.delete(id)
    return record
  }

  async updateCheckoutKey(
    session: Parameters<MemorySessionStore["key"]>[1],
    {
      checkoutKey,
      pending,
      signerId
    }: Parameters<SliceWalletSessionStore["updateCheckoutKey"]>[1]
  ) {
    const records = pending ? this.pending : this.records
    for (const [id, record] of records)
      if (
        record.session.account === session.account &&
        record.session.chainId === session.chainId &&
        record.session.grantKind === "checkout" &&
        record.session.signerId === signerId
      ) {
        const updated = { ...record, checkoutKey }
        records.set(id, updated)
        return updated
      }
    return null
  }
}

const receive = (port: MessagePort, timeoutMs = 100) =>
  new Promise<SliceWalletFrameResponse | null>((resolve) => {
    const timeout = setTimeout(() => resolve(null), timeoutMs)
    port.addEventListener(
      "message",
      (event: MessageEvent<SliceWalletFrameResponse>) => {
        clearTimeout(timeout)
        resolve(event.data)
      },
      { once: true }
    )
    port.start()
  })

const unlockCommittedAccount = async (
  window: MockMessageWindow,
  parent: MessageEventSource
) => {
  const channel = new MessageChannel()
  const record = receive(channel.port1)
  window.dispatch({
    data: {
      account,
      nonce,
      type: "slice-wallet:bridge-unlock-challenge",
      version: 1
    },
    origin: "https://id.slice.so",
    ports: [channel.port2],
    source: parent
  })
  expect(await record).toMatchObject({
    account,
    nonce,
    origin: "https://app.example",
    type: "slice-wallet:bridge-unlock-record"
  })
  const response = receive(channel.port1)
  channel.port1.postMessage({
    account,
    nonce,
    type: "slice-wallet:bridge-unlock",
    version: 1
  } satisfies SliceWalletProtocolValue)
  expect(await response).toMatchObject({
    account,
    nonce,
    type: "slice-wallet:bridge-unlocked"
  })
}

describe("isolated signer-frame controller", () => {
  test("accepts extension unlocks only from its configured ID ceremony origin", async () => {
    const parent = new MessageChannel()
    const window = new MockMessageWindow(parent.port1)
    const store = new MemorySessionStore()
    const extensionOrigin =
      "chrome-extension://jdcifdpmfidcblbghgolnhdilgkccfeo"
    const detach = attachSliceWalletSignerFrame({
      trustedCheckoutOrigin: "https://app.example",
      allowParentAppOrigin: true,
      ceremonyOrigin: "https://id.slice.so",
      decodeScopedCalls: () => [],
      selfOrigin: extensionOrigin,
      sessionStore: store,
      validateCheckoutCalls: () => {},
      window
    })
    const connection = new MessageChannel()
    const connected = receive(connection.port1)
    window.dispatch({
      data: {
        appOrigin: "https://app.example",
        id: "connect-extension",
        method: "connect",
        version: 1
      },
      origin: extensionOrigin,
      ports: [connection.port2],
      source: parent.port1
    })
    expect(await connected).toMatchObject({
      id: "connect-extension",
      result: null
    })

    const rejected = new MessageChannel()
    const rejectedRecord = receive(rejected.port1, 25)
    window.dispatch({
      data: {
        account,
        nonce,
        type: "slice-wallet:bridge-unlock-challenge",
        version: 1
      },
      origin: extensionOrigin,
      ports: [rejected.port2],
      source: parent.port1
    })
    expect(await rejectedRecord).toBeNull()

    await unlockCommittedAccount(window, parent.port1)
    expect(await store.isAccountUnlocked("https://app.example", account)).toBe(
      true
    )
    detach()
  })

  test("rejects odd-length application permission identity fields", () => {
    expect(() =>
      hashSliceWalletAppPermissionRequestFields({
        accountAddress: account,
        accountIndex: 0,
        appOrigin: "https://app.example",
        chainId: 8453,
        permissionId: "0x1234567" as Hex,
        policyHash: `0x${"11".repeat(32)}`,
        signerAddress: recipient,
        signerPublicKey: `0x04${"22".repeat(64)}`
      })
    ).toThrow("Permission id must be canonical 4-byte hex.")
  })

  test("binds the first parent origin and rejects substitute connections", async () => {
    const parent = new MessageChannel()
    const window = new MockMessageWindow(parent.port1)
    const store = new MemorySessionStore()
    const detach = attachSliceWalletSignerFrame({
      trustedCheckoutOrigin: "https://app.example",
      decodeScopedCalls: () => [],
      selfOrigin: "https://id.slice.so",
      sessionStore: store,
      validateCheckoutCalls: () => {},
      window
    })
    const connection = new MessageChannel()
    const connected = receive(connection.port1)
    window.dispatch({
      data: { id: "connect-1", method: "connect", version: 1 },
      origin: "https://app.example",
      ports: [connection.port2],
      source: parent.port1
    })
    expect(await connected).toMatchObject({ id: "connect-1", result: null })

    const policy = {
      account,
      calls: [createNativeTransferCallRule({ maximumValue: 1n, recipient })],
      chainId: 8453,
      grantKind: "generic",
      rateLimit: { count: 1, intervalSec: 60 },
      validAfter: Math.floor(Date.now() / 1_000) - 300,
      validUntil: Math.floor(Date.now() / 1_000) + 3_600,
      version: 1
    } as const
    const created = receive(connection.port1)
    connection.port1.postMessage({
      id: "create-1",
      method: "createSession",
      params: { policy },
      version: 1
    } satisfies SliceWalletProtocolValue)
    const createdResponse = await created
    expect(createdResponse).not.toBeNull()
    expect(store.pending.size).toBe(1)
    expect([...store.pending.values()][0]?.appOrigin).toBe(
      "https://app.example"
    )

    const substituteParent = new MessageChannel()
    const substituteConnection = new MessageChannel()
    const substituteResponse = receive(substituteConnection.port1, 25)
    window.dispatch({
      data: { id: "connect-2", method: "connect", version: 1 },
      origin: "https://evil.example",
      ports: [substituteConnection.port2],
      source: substituteParent.port1
    })
    expect(await substituteResponse).toBeNull()
    detach()
  })

  test("allows only an opted-in extension frame to scope storage to the application origin", async () => {
    const appOrigin = "https://shop.example"
    const connect = async (allowParentAppOrigin: boolean) => {
      const parent = new MessageChannel()
      const window = new MockMessageWindow(parent.port1)
      const detach = attachSliceWalletSignerFrame({
        trustedCheckoutOrigin: "https://app.example",
        allowParentAppOrigin,
        decodeScopedCalls: () => [],
        selfOrigin: "chrome-extension://jdcifdpmfidcblbghgolnhdilgkccfeo",
        sessionStore: new MemorySessionStore(),
        validateCheckoutCalls: () => {},
        window
      })
      const connection = new MessageChannel()
      const response = receive(connection.port1, 25)
      window.dispatch({
        data: {
          appOrigin,
          id: "connect-extension",
          method: "connect",
          version: 1
        },
        origin: "chrome-extension://jdcifdpmfidcblbghgolnhdilgkccfeo",
        ports: [connection.port2],
        source: parent.port1
      })
      const result = await response
      detach()
      return result
    }

    expect(await connect(false)).toMatchObject({
      error: { code: "invalid_request" },
      id: "connect-extension"
    })
    await expect(connect(true)).resolves.toMatchObject({
      id: "connect-extension",
      result: null
    })
  })

  test("bridges no checkout key: Slice ID's checkout makes it", async () => {
    const parent = new MessageChannel()
    const window = new MockMessageWindow(parent.port1)
    const store = new MemorySessionStore()
    const detach = attachSliceWalletSignerFrame({
      trustedCheckoutOrigin: "https://app.example",
      decodeScopedCalls: () => [],
      now: () => 100,
      selfOrigin: "https://id.slice.so",
      sessionStore: store,
      validateCheckoutCalls: () => {},
      window
    })
    const connection = new MessageChannel()
    const connected = receive(connection.port1)
    window.dispatch({
      data: { id: "connect", method: "connect", version: 1 },
      origin: "https://app.example",
      ports: [connection.port2],
      source: parent.port1
    })
    await connected
    const created = receive(connection.port1)
    connection.port1.postMessage({
      id: "create-checkout",
      method: "createSession",
      params: {
        checkout: {
          allowanceUsdMicros: "100000000"
        },
        coSignerAddress: recipient,
        policy: createSliceCheckoutPolicyDescriptor({
          account,
          chainId: 8453,
          startsAt: 90,
          expiresAt: 1000
        })
      },
      version: 1
    } satisfies SliceWalletProtocolValue)
    await created
    expect(store.pending.size).toBe(1)
    const bridge = new MessageChannel()
    const record = receive(bridge.port1, 25)
    window.dispatch({
      data: {
        account,
        chainId: 8453,
        grantKind: "checkout",
        nonce,
        type: "slice-wallet:bridge-challenge",
        version: 1
      },
      origin: "https://id.slice.so",
      ports: [bridge.port2],
      source: parent.port1
    })
    expect(await record).toBeNull()
    detach()
  })

  test("rejects a non-canonical checkout policy at the frame boundary", async () => {
    const parent = new MessageChannel()
    const window = new MockMessageWindow(parent.port1)
    const store = new MemorySessionStore()
    const detach = attachSliceWalletSignerFrame({
      trustedCheckoutOrigin: "https://app.example",
      decodeScopedCalls: () => [],
      now: () => 100,
      selfOrigin: "https://id.slice.so",
      sessionStore: store,
      validateCheckoutCalls: () => {},
      window
    })
    const connection = new MessageChannel()
    const connected = receive(connection.port1)
    window.dispatch({
      data: { id: "connect", method: "connect", version: 1 },
      origin: "https://app.example",
      ports: [connection.port2],
      source: parent.port1
    })
    await connected

    const response = receive(connection.port1)
    connection.port1.postMessage({
      id: "create-checkout",
      method: "createSession",
      params: {
        checkout: {
          allowanceUsdMicros: "100000000"
        },
        coSignerAddress: recipient,
        policy: {
          account,
          calls: [
            createNativeTransferCallRule({ maximumValue: 1n, recipient })
          ],
          chainId: 8453,
          grantKind: "checkout",
          validAfter: 90,
          validUntil: 1_000,
          version: 1
        }
      },
      version: 1
    } satisfies SliceWalletProtocolValue)

    expect(await response).toMatchObject({
      error: {
        message: "Checkout wallet policy contains unsupported authority."
      },
      id: "create-checkout"
    })
    expect(store.pending.size).toBe(0)
    detach()
  })

  test("refuses a grant that ends after year 9999 or starts before it was asked for", async () => {
    const parent = new MessageChannel()
    const window = new MockMessageWindow(parent.port1)
    const store = new MemorySessionStore()
    const now = 1_000_000_000
    const detach = attachSliceWalletSignerFrame({
      trustedCheckoutOrigin: "https://app.example",
      decodeScopedCalls: () => [],
      now: () => now,
      selfOrigin: "https://id.slice.so",
      sessionStore: store,
      validateCheckoutCalls: () => {},
      window
    })
    const connection = new MessageChannel()
    const connected = receive(connection.port1)
    window.dispatch({
      data: { id: "connect", method: "connect", version: 1 },
      origin: "https://app.example",
      ports: [connection.port2],
      source: parent.port1
    })
    await connected
    const create = async (id: string, policy: WalletPolicyDescriptor) => {
      const response = receive(connection.port1)
      connection.port1.postMessage({
        id,
        method: "createSession",
        // Slice co-signs a store-management key; an app's grant signs alone.
        params:
          policy.grantKind === "generic"
            ? { policy }
            : { coSignerAddress: recipient, policy },
        version: 1
      } satisfies SliceWalletProtocolValue)
      return response
    }

    // A grant may last past 30 days, until a date the consent can show.
    const management = (expiresAt: number) =>
      createSliceStoreManagementPolicyDescriptor({
        account,
        chainId: 8453,
        expiresAt,
        startsAt: now - 300
      })
    expect(
      await create("management", management(sliceWalletGrantLatestEndSec + 1))
    ).toMatchObject({
      error: { message: "Wallet policy ends after year 9999." },
      id: "management"
    })
    expect(await create("year", management(now + 365 * 86_400))).toMatchObject({
      id: "year",
      result: { grantKind: "management" }
    })

    // A rate-limited grant starting days back would release its operations
    // at once; the SDK's own five minutes and the consent's ten pass.
    const generic = {
      account,
      calls: [createNativeTransferCallRule({ maximumValue: 1n, recipient })],
      chainId: 8453,
      grantKind: "generic",
      rateLimit: { count: 30, intervalSec: 86_400 },
      validAfter: now - 15 * 86_400,
      validUntil: now + 15 * 86_400,
      version: 1
    } as const
    expect(await create("backdated", generic)).toMatchObject({
      error: {
        message: "This permission request is out of date. Ask for it again."
      },
      id: "backdated"
    })
    expect(store.pending.size).toBe(1)
    expect(
      await create("current", { ...generic, validAfter: now - 900 })
    ).toMatchObject({ id: "current", result: { grantKind: "generic" } })
    detach()
  })

  test("unlocks a committed session only through the pinned id bridge", async () => {
    const parent = new MessageChannel()
    const window = new MockMessageWindow(parent.port1)
    const store = new MemorySessionStore()
    const detach = attachSliceWalletSignerFrame({
      trustedCheckoutOrigin: "https://app.example",
      decodeScopedCalls: () => [],
      selfOrigin: "https://id.slice.so",
      sessionStore: store,
      validateCheckoutCalls: () => {},
      window
    })
    const connection = new MessageChannel()
    const connected = receive(connection.port1)
    window.dispatch({
      data: { id: "connect", method: "connect", version: 1 },
      origin: "https://app.example",
      ports: [connection.port2],
      source: parent.port1
    })
    await connected
    const policy = {
      account,
      calls: [createNativeTransferCallRule({ maximumValue: 1n, recipient })],
      chainId: 8453,
      grantKind: "generic",
      rateLimit: { count: 1, intervalSec: 60 },
      validAfter: Math.floor(Date.now() / 1_000) - 300,
      validUntil: Math.floor(Date.now() / 1_000) + 3_600,
      version: 1
    } as const
    const created = receive(connection.port1)
    connection.port1.postMessage({
      id: "create",
      method: "createSession",
      params: { policy },
      version: 1
    } satisfies SliceWalletProtocolValue)
    await created
    const challenge = {
      account,
      chainId: 8453,
      grantKind: "generic",
      nonce,
      type: "slice-wallet:bridge-challenge",
      version: 1
    } as const

    const spoofed = new MessageChannel()
    const spoofedResponse = receive(spoofed.port1, 25)
    window.dispatch({
      data: challenge,
      origin: "https://app.example",
      ports: [spoofed.port2],
      source: parent.port1
    })
    expect(await spoofedResponse).toBeNull()

    const trusted = new MessageChannel()
    const trustedResponse = receive(trusted.port1)
    window.dispatch({
      data: challenge,
      origin: "https://id.slice.so",
      ports: [trusted.port2],
      source: parent.port1
    })
    expect(await trustedResponse).toMatchObject({
      nonce,
      origin: "https://app.example",
      type: "slice-wallet:bridge-record"
    })
    const pendingSession = [...store.pending.values()][0]?.session
    if (pendingSession === undefined) {
      throw new Error("Missing pending generic session.")
    }
    const registrationChallenge = `0x${"77".repeat(32)}` as Hex
    const registrationIdentity = {
      accountAddress: pendingSession.account,
      accountIndex: 0,
      appOrigin: "https://app.example",
      chainId: pendingSession.chainId,
      permissionId: pendingSession.permissionId,
      policyHash: getWalletPolicyHash(pendingSession.policy),
      signerAddress: pendingSession.signerId,
      signerPublicKey: pendingSession.publicKey
    }
    const requestHash =
      hashSliceWalletAppPermissionRequestFields(registrationIdentity)
    const registrationProof = receive(trusted.port1)
    trusted.port1.postMessage({
      accountIndex: 0,
      action: "register",
      challenge: registrationChallenge,
      challengeExpiresAt: 1_800_000_100,
      requestHash,
      session: { account, chainId: 8453, grantKind: "generic" },
      type: "slice-wallet:bridge-sign-registration",
      version: 1
    } satisfies SliceWalletProtocolValue)
    const proofResponse = await registrationProof
    if (
      proofResponse === null ||
      !("signature" in proofResponse) ||
      typeof proofResponse.signature !== "string"
    ) {
      throw new Error("Missing registration proof.")
    }
    const registrationSignature = proofResponse.signature as Hex
    expect(proofResponse).toMatchObject({
      signature: expect.stringMatching(/^0x[0-9a-f]{128}$/),
      type: "slice-wallet:bridge-registration-proof",
      version: 1
    })
    expect(
      await verifySliceWalletP256({
        message: hexToBytes(
          hashSliceWalletAppPermissionRegistrationFields({
            ...registrationIdentity,
            action: "register",
            challenge: registrationChallenge,
            challengeExpiresAt: 1_800_000_100,
            requestHash
          })
        ),
        publicKey: pendingSession.publicKey,
        signature: registrationSignature
      })
    ).toBe(true)

    const committed = receive(connection.port1)
    connection.port1.postMessage({
      id: "commit",
      method: "commitSession",
      params: { account, chainId: 8453, grantKind: "generic" },
      version: 1
    } satisfies SliceWalletProtocolValue)
    await committed
    const locked = receive(connection.port1)
    connection.port1.postMessage({
      id: "lock",
      method: "lockAccount",
      params: { account },
      version: 1
    } satisfies SliceWalletProtocolValue)
    await locked
    const lockedState = receive(connection.port1)
    connection.port1.postMessage({
      id: "locked-state",
      method: "getAccountLockState",
      params: { account },
      version: 1
    } satisfies SliceWalletProtocolValue)
    expect(await lockedState).toMatchObject({
      id: "locked-state",
      result: "locked"
    })

    const unlockChallenge = {
      account,
      nonce,
      type: "slice-wallet:bridge-unlock-challenge",
      version: 1
    } as const
    const untrustedUnlock = new MessageChannel()
    const untrustedUnlockResponse = receive(untrustedUnlock.port1, 25)
    window.dispatch({
      data: unlockChallenge,
      origin: "https://app.example",
      ports: [untrustedUnlock.port2],
      source: parent.port1
    })
    expect(await untrustedUnlockResponse).toBeNull()

    const trustedUnlock = new MessageChannel()
    const unlockRecord = receive(trustedUnlock.port1)
    window.dispatch({
      data: unlockChallenge,
      origin: "https://id.slice.so",
      ports: [trustedUnlock.port2],
      source: parent.port1
    })
    expect(await unlockRecord).toMatchObject({
      account,
      nonce,
      origin: "https://app.example",
      type: "slice-wallet:bridge-unlock-record"
    })
    const unlockResponse = receive(trustedUnlock.port1)
    trustedUnlock.port1.postMessage({
      account,
      nonce,
      type: "slice-wallet:bridge-unlock",
      version: 1
    } satisfies SliceWalletProtocolValue)
    expect(await unlockResponse).toMatchObject({
      account,
      nonce,
      type: "slice-wallet:bridge-unlocked"
    })
    const unlockedState = receive(connection.port1)
    connection.port1.postMessage({
      id: "unlocked-state",
      method: "getAccountLockState",
      params: { account },
      version: 1
    } satisfies SliceWalletProtocolValue)
    expect(await unlockedState).toMatchObject({
      id: "unlocked-state",
      result: "unlocked"
    })
    detach()

    const restartedParent = new MessageChannel()
    const restartedWindow = new MockMessageWindow(restartedParent.port1)
    const detachRestarted = attachSliceWalletSignerFrame({
      trustedCheckoutOrigin: "https://app.example",
      decodeScopedCalls: () => [],
      selfOrigin: "https://id.slice.so",
      sessionStore: store,
      validateCheckoutCalls: () => {},
      window: restartedWindow
    })
    const restartedConnection = new MessageChannel()
    const restarted = receive(restartedConnection.port1)
    restartedWindow.dispatch({
      data: { id: "reconnect", method: "connect", version: 1 },
      origin: "https://app.example",
      ports: [restartedConnection.port2],
      source: restartedParent.port1
    })
    await restarted
    const restartedState = receive(restartedConnection.port1)
    restartedConnection.port1.postMessage({
      id: "restarted-state",
      method: "getAccountLockState",
      params: { account },
      version: 1
    } satisfies SliceWalletProtocolValue)
    expect(await restartedState).toMatchObject({
      id: "restarted-state",
      result: "unlocked"
    })
    detachRestarted()
  })

  test("propagates an explicit account lock to another frame instance", async () => {
    const store = new MemorySessionStore()
    const firstParent = new MessageChannel()
    const firstWindow = new MockMessageWindow(firstParent.port1)
    const secondParent = new MessageChannel()
    const secondWindow = new MockMessageWindow(secondParent.port1)
    const detachFirst = attachSliceWalletSignerFrame({
      trustedCheckoutOrigin: "https://app.example",
      decodeScopedCalls: () => [],
      now: () => 100,
      selfOrigin: "https://id.slice.so",
      sessionStore: store,
      validateCheckoutCalls: () => {},
      window: firstWindow
    })
    const detachSecond = attachSliceWalletSignerFrame({
      trustedCheckoutOrigin: "https://app.example",
      decodeScopedCalls: () => [],
      now: () => 100,
      selfOrigin: "https://id.slice.so",
      sessionStore: store,
      validateCheckoutCalls: () => {},
      window: secondWindow
    })
    const firstConnection = new MessageChannel()
    const secondConnection = new MessageChannel()
    const firstConnected = receive(firstConnection.port1)
    const secondConnected = receive(secondConnection.port1)
    firstWindow.dispatch({
      data: { id: "connect-first", method: "connect", version: 1 },
      origin: "https://app.example",
      ports: [firstConnection.port2],
      source: firstParent.port1
    })
    secondWindow.dispatch({
      data: { id: "connect-second", method: "connect", version: 1 },
      origin: "https://app.example",
      ports: [secondConnection.port2],
      source: secondParent.port1
    })
    await Promise.all([firstConnected, secondConnected])
    const policy = createSliceCheckoutPolicyDescriptor({
      account,
      chainId: 8453,
      expiresAt: 1_000,
      startsAt: 90
    })
    const created = receive(secondConnection.port1)
    secondConnection.port1.postMessage({
      id: "create-second",
      method: "createSession",
      params: {
        checkout: {
          allowanceUsdMicros: "100000000"
        },
        coSignerAddress: recipient,
        policy
      },
      version: 1
    } satisfies SliceWalletProtocolValue)
    await created
    const committed = receive(secondConnection.port1)
    secondConnection.port1.postMessage({
      id: "commit-second",
      method: "commitSession",
      params: { account, chainId: 8453, grantKind: "checkout" },
      version: 1
    } satisfies SliceWalletProtocolValue)
    await committed
    await unlockCommittedAccount(firstWindow, firstParent.port1)

    const unlocked = receive(secondConnection.port1)
    secondConnection.port1.postMessage({
      id: "second-unlocked",
      method: "getAccountLockState",
      params: { account },
      version: 1
    } satisfies SliceWalletProtocolValue)
    expect(await unlocked).toMatchObject({
      id: "second-unlocked",
      result: "unlocked"
    })

    const locked = receive(firstConnection.port1)
    firstConnection.port1.postMessage({
      id: "lock-first",
      method: "lockAccount",
      params: { account },
      version: 1
    } satisfies SliceWalletProtocolValue)
    await locked
    const secondState = receive(secondConnection.port1)
    secondConnection.port1.postMessage({
      id: "second-locked",
      method: "getAccountLockState",
      params: { account },
      version: 1
    } satisfies SliceWalletProtocolValue)
    expect(await secondState).toMatchObject({
      id: "second-locked",
      result: "locked"
    })
    const refused = receive(secondConnection.port1)
    secondConnection.port1.postMessage({
      id: "sign-after-lock",
      method: "signSessionRequest",
      params: {
        action: "status",
        challenge: nonce,
        walletPermissionId: "wallet-permission-1",
        expiresAt: 200,
        session: { account, chainId: 8453, grantKind: "checkout" }
      },
      version: 1
    } satisfies SliceWalletProtocolValue)
    expect(await refused).toMatchObject({
      error: {
        code: "invalid_request",
        message: "Wallet session is locked. Connect with your passkey."
      },
      id: "sign-after-lock"
    })

    detachFirst()
    detachSecond()
  })

  test("answers an account-wide management bridge challenge and rejects slicer scope", async () => {
    const parent = new MessageChannel()
    const window = new MockMessageWindow(parent.port1)
    const store = new MemorySessionStore()
    const detach = attachSliceWalletSignerFrame({
      trustedCheckoutOrigin: "https://app.example",
      decodeScopedCalls: () => [],
      selfOrigin: "https://id.slice.so",
      sessionStore: store,
      validateCheckoutCalls: () => {},
      window
    })
    const connection = new MessageChannel()
    const connected = receive(connection.port1)
    window.dispatch({
      data: { id: "connect", method: "connect", version: 1 },
      origin: "https://app.example",
      ports: [connection.port2],
      source: parent.port1
    })
    await connected
    const created = receive(connection.port1)
    connection.port1.postMessage({
      id: "create-management",
      method: "createSession",
      params: {
        coSignerAddress: recipient,
        policy: createSliceStoreManagementPolicyDescriptor({
          account,
          chainId: 8453,
          expiresAt: Math.floor(Date.now() / 1_000) + 86_400,
          startsAt: 100
        })
      },
      version: 1
    } satisfies SliceWalletProtocolValue)
    await created

    const scoped = new MessageChannel()
    const scopedResponse = receive(scoped.port1, 25)
    window.dispatch({
      data: {
        account,
        chainId: 8453,
        grantKind: "management",
        nonce,
        slicerId: 0,
        type: "slice-wallet:bridge-challenge",
        version: 1
      },
      origin: "https://id.slice.so",
      ports: [scoped.port2],
      source: parent.port1
    })
    expect(await scopedResponse).toBeNull()

    const trusted = new MessageChannel()
    const trustedResponse = receive(trusted.port1)
    window.dispatch({
      data: {
        account,
        chainId: 8453,
        grantKind: "management",
        nonce,
        type: "slice-wallet:bridge-challenge",
        version: 1
      },
      origin: "https://id.slice.so",
      ports: [trusted.port2],
      source: parent.port1
    })
    expect(await trustedResponse).toMatchObject({
      session: { account, chainId: 8453, grantKind: "management" },
      type: "slice-wallet:bridge-record"
    })
    detach()
  })

  describe("a store-management key's end, as Slice ID's review moves it", () => {
    const day = 86_400
    /** The app's frame holding a pending store-management key, bridged to Slice ID. */
    const bridgeManagementKey = async () => {
      const parent = new MessageChannel()
      const window = new MockMessageWindow(parent.port1)
      const store = new MemorySessionStore()
      const detach = attachSliceWalletSignerFrame({
        trustedCheckoutOrigin: "https://app.example",
        decodeScopedCalls: () => [],
        now: () => 1_000,
        selfOrigin: "https://id.slice.so",
        sessionStore: store,
        validateCheckoutCalls: () => {},
        window
      })
      const connection = new MessageChannel()
      const connected = receive(connection.port1)
      window.dispatch({
        data: { id: "connect", method: "connect", version: 1 },
        origin: "https://app.example",
        ports: [connection.port2],
        source: parent.port1
      })
      await connected
      const created = receive(connection.port1)
      connection.port1.postMessage({
        id: "create-management",
        method: "createSession",
        params: {
          coSignerAddress: recipient,
          policy: createSliceStoreManagementPolicyDescriptor({
            account,
            chainId: 8453,
            expiresAt: 1_000 + 30 * day,
            startsAt: 990
          })
        },
        version: 1
      } satisfies SliceWalletProtocolValue)
      const pending = (
        (await created) as { result: SliceWalletFrameSession } | null
      )?.result
      if (pending === undefined) throw new Error("No key was created.")
      const bridge = new MessageChannel()
      const record = receive(bridge.port1)
      window.dispatch({
        data: {
          account,
          chainId: 8453,
          grantKind: "management",
          nonce,
          type: "slice-wallet:bridge-challenge",
          version: 1
        },
        origin: "https://id.slice.so",
        ports: [bridge.port2],
        source: parent.port1
      })
      expect(await record).toMatchObject({ session: pending })
      /** Posts `message` on the bridge and waits for the frame's answer. */
      const ask = (message: SliceWalletProtocolValue) => {
        const answer = new Promise<SliceWalletProtocolValue | null>(
          (resolve) => {
            const timeout = setTimeout(() => resolve(null), 100)
            bridge.port1.addEventListener(
              "message",
              (event: MessageEvent<SliceWalletProtocolValue>) => {
                clearTimeout(timeout)
                resolve(event.data)
              },
              { once: true }
            )
          }
        )
        bridge.port1.postMessage(message)
        return answer
      }
      const end = (expiresAt: number) =>
        ask({
          expiresAt,
          session: { account, chainId: 8453, grantKind: "management" },
          type: "slice-wallet:bridge-set-end",
          version: 1
        } satisfies SliceWalletProtocolValue)
      return { ask, bridge, detach, end, pending, store }
    }

    test("saves the pending key under the chosen end, and proves the grant with it", async () => {
      const { ask, bridge, detach, end, pending, store } =
        await bridgeManagementKey()
      const privateKey = [...store.pending.values()][0]?.privateKey
      const expiresAt = 1_000 + 7 * day
      const ended = withSliceWalletManagementEnd(pending, expiresAt)
      expect(await end(expiresAt)).toEqual({
        nonce,
        origin: "https://app.example",
        session: ended,
        type: "slice-wallet:bridge-record",
        version: 1
      })
      // The same key pair, now pending under the policy that ends then.
      expect([...store.pending.values()]).toEqual([
        {
          appOrigin: "https://app.example",
          privateKey: privateKey as CryptoKey,
          session: ended
        }
      ])
      const grantNonce = `0x${"44".repeat(32)}` as Hex
      const proof = (await ask({
        expiresAt,
        nonce: grantNonce,
        scopes: ["store_management"],
        session: { account, chainId: 8453, grantKind: "management" },
        type: "slice-wallet:bridge-sign-grant",
        version: 1
      } satisfies SliceWalletProtocolValue)) as {
        signature: Hex
        type: string
      } | null
      expect(proof?.type).toBe("slice-wallet:bridge-grant-proof")
      expect(
        await verifySliceWalletP256({
          message: stringToBytes(
            formatSliceWalletExecutionGrantMessage({
              appOrigin: "https://app.example",
              expiresAt,
              nonce: grantNonce,
              scopes: ["store_management"],
              session: ended
            })
          ),
          publicKey: pending.publicKey,
          signature: proof?.signature as Hex
        })
      ).toBe(true)
      bridge.port1.close()
      detach()
    })

    test("then proves no grant for the end the key had before", async () => {
      const { ask, bridge, detach, end, pending } = await bridgeManagementKey()
      await end(1_000 + 90 * day)
      expect(
        await ask({
          expiresAt: pending.expiresAt,
          nonce: `0x${"44".repeat(32)}`,
          scopes: ["store_management"],
          session: { account, chainId: 8453, grantKind: "management" },
          type: "slice-wallet:bridge-sign-grant",
          version: 1
        } satisfies SliceWalletProtocolValue)
      ).toEqual({
        error: "Bridge grant proof does not match the wallet session.",
        type: "slice-wallet:bridge-error",
        version: 1
      })
      bridge.port1.close()
      detach()
    })

    test.each([
      ["an end already past", 1_000, "Wallet policy is already expired."],
      [
        "an end after year 9999",
        sliceWalletGrantLatestEndSec + 1,
        "A store-management key ends after it starts and no later than year 9999."
      ],
      ["a fraction of a second", 1_000.5, "Bridge end request is invalid."]
    ] as const)(
      "refuses %s, keeping the key as it was",
      async (_case, expiresAt, error) => {
        const { bridge, detach, end, pending, store } =
          await bridgeManagementKey()
        expect(await end(expiresAt)).toEqual({
          error,
          type: "slice-wallet:bridge-error",
          version: 1
        })
        expect([...store.pending.values()][0]?.session).toEqual(pending)
        bridge.port1.close()
        detach()
      }
    )

    test("never rewrites a key the app made since", async () => {
      const { bridge, detach, end, store } = await bridgeManagementKey()
      const [id, held] = [...store.pending.entries()][0] ?? []
      if (id === undefined || held === undefined) throw new Error("No key.")
      const replaced = {
        ...held,
        session: {
          ...held.session,
          signerId: "0x3000000000000000000000000000000000000003" as Address
        }
      }
      store.pending.set(id, replaced)
      expect(await end(1_000 + 7 * day)).toEqual({
        error: "The pending wallet session is no longer this key.",
        type: "slice-wallet:bridge-error",
        version: 1
      })
      expect(store.pending.get(id)).toBe(replaced)
      bridge.port1.close()
      detach()
    })
  })

  test("signs structured status requests with the committed checkout key", async () => {
    const parent = new MessageChannel()
    const window = new MockMessageWindow(parent.port1)
    const store = new MemorySessionStore()
    const detach = attachSliceWalletSignerFrame({
      trustedCheckoutOrigin: "https://app.example",
      decodeScopedCalls: () => [],
      now: () => 100,
      selfOrigin: "https://id.slice.so",
      sessionStore: store,
      validateCheckoutCalls: () => {},
      window
    })
    const connection = new MessageChannel()
    const connected = receive(connection.port1)
    window.dispatch({
      data: { id: "connect", method: "connect", version: 1 },
      origin: "https://app.example",
      ports: [connection.port2],
      source: parent.port1
    })
    await connected

    const policy = createSliceCheckoutPolicyDescriptor({
      account,
      chainId: 8453,
      expiresAt: 1_000,
      startsAt: 90
    })
    const created = receive(connection.port1)
    connection.port1.postMessage({
      id: "create",
      method: "createSession",
      params: {
        checkout: {
          allowanceUsdMicros: "100000000"
        },
        coSignerAddress: recipient,
        policy
      },
      version: 1
    } satisfies SliceWalletProtocolValue)
    await created

    const committed = receive(connection.port1)
    connection.port1.postMessage({
      id: "commit",
      method: "commitSession",
      params: { account, chainId: 8453, grantKind: "checkout" },
      version: 1
    } satisfies SliceWalletProtocolValue)
    await committed
    await unlockCommittedAccount(window, parent.port1)

    const signed = receive(connection.port1)
    connection.port1.postMessage({
      id: "status",
      method: "signSessionRequest",
      params: {
        action: "status",
        challenge: nonce,
        walletPermissionId: "delegation-1",
        expiresAt: 200,
        session: { account, chainId: 8453, grantKind: "checkout" }
      },
      version: 1
    } satisfies SliceWalletProtocolValue)
    expect(await signed).toMatchObject({
      id: "status",
      result: expect.stringMatching(/^0x[0-9a-f]{128}$/)
    })
    detach()
  })

  test.each(["finalize_replacement", "revoke"] as const)(
    "signs %s with the pending checkout key, not the committed one",
    async (action) => {
      const parent = new MessageChannel()
      const window = new MockMessageWindow(parent.port1)
      const store = new MemorySessionStore()
      const detach = attachSliceWalletSignerFrame({
        trustedCheckoutOrigin: "https://app.example",
        decodeScopedCalls: () => [],
        now: () => 100,
        selfOrigin: "https://id.slice.so",
        sessionStore: store,
        validateCheckoutCalls: () => {},
        window
      })
      const connection = new MessageChannel()
      const connected = receive(connection.port1)
      window.dispatch({
        data: { id: "connect", method: "connect", version: 1 },
        origin: "https://app.example",
        ports: [connection.port2],
        source: parent.port1
      })
      await connected
      const policy = createSliceCheckoutPolicyDescriptor({
        account,
        chainId: 8453,
        expiresAt: 1_000,
        startsAt: 90
      })
      const create = async (id: string) => {
        const response = receive(connection.port1)
        connection.port1.postMessage({
          id,
          method: "createSession",
          params: {
            checkout: {
              allowanceUsdMicros: "100000000"
            },
            coSignerAddress: recipient,
            policy
          },
          version: 1
        } satisfies SliceWalletProtocolValue)
        await response
        const created = [...store.pending.values()][0]?.session
        if (created === undefined) throw new Error("Missing pending session.")
        return created
      }
      const committedSession = await create("old")
      const committed = receive(connection.port1)
      connection.port1.postMessage({
        id: "commit",
        method: "commitSession",
        params: { account, chainId: 8453, grantKind: "checkout" },
        version: 1
      } satisfies SliceWalletProtocolValue)
      await committed
      const pendingSession = await create("new")
      expect([...store.records.values()][0]?.session).toEqual(committedSession)
      const signed = receive(connection.port1)
      connection.port1.postMessage({
        id: "finalize",
        method: "signSessionRequest",
        params: {
          action,
          ...(action === "revoke" ? { pending: true } : {}),
          challenge: nonce,
          walletPermissionId: "new-delegation",
          expiresAt: 200,
          session: { account, chainId: 8453, grantKind: "checkout" }
        },
        version: 1
      } satisfies SliceWalletProtocolValue)
      const response = await signed
      if (
        response === null ||
        !("result" in response) ||
        typeof response.result !== "string"
      ) {
        throw new Error("Missing replacement signature.")
      }
      const signature = response.result as Hex
      const message = hexToBytes(
        hashSliceWalletSessionRequest({
          action,
          appOrigin: "https://app.example",
          challenge: nonce,
          walletPermissionId: "new-delegation",
          expiresAt: 200,
          session: pendingSession
        })
      )
      expect(
        await verifySliceWalletP256({
          message,
          publicKey: pendingSession.publicKey,
          signature
        })
      ).toBe(true)
      expect(
        await verifySliceWalletP256({
          message,
          publicKey: committedSession.publicKey,
          signature
        })
      ).toBe(false)
      if (action === "revoke") {
        await store.setAccountUnlocked("https://app.example", account, true)
        const activeSigned = receive(connection.port1)
        connection.port1.postMessage({
          id: "active-revoke",
          method: "signSessionRequest",
          params: {
            action,
            challenge: nonce,
            walletPermissionId: "old-delegation",
            expiresAt: 200,
            session: { account, chainId: 8453, grantKind: "checkout" }
          },
          version: 1
        } satisfies SliceWalletProtocolValue)
        const activeResponse = await activeSigned
        if (
          activeResponse === null ||
          !("result" in activeResponse) ||
          typeof activeResponse.result !== "string"
        )
          throw new Error("Missing active revocation signature.")
        expect(
          await verifySliceWalletP256({
            message: hexToBytes(
              hashSliceWalletSessionRequest({
                action,
                appOrigin: "https://app.example",
                challenge: nonce,
                walletPermissionId: "old-delegation",
                expiresAt: 200,
                session: committedSession
              })
            ),
            publicKey: committedSession.publicKey,
            signature: activeResponse.result as Hex
          })
        ).toBe(true)
        await store.deletePending("https://app.example", {
          account,
          chainId: 8453,
          grantKind: "checkout"
        })
        const missing = receive(connection.port1)
        connection.port1.postMessage({
          id: "missing-pending",
          method: "signSessionRequest",
          params: {
            action,
            pending: true,
            challenge: nonce,
            walletPermissionId: "new-delegation",
            expiresAt: 200,
            session: { account, chainId: 8453, grantKind: "checkout" }
          },
          version: 1
        } satisfies SliceWalletProtocolValue)
        expect(await missing).toMatchObject({
          error: { message: "Pending wallet session is unavailable." }
        })
      }
      detach()
    }
  )

  test("signs replacement finalization from a pending management session", async () => {
    const parent = new MessageChannel()
    const window = new MockMessageWindow(parent.port1)
    const store = new MemorySessionStore()
    const detach = attachSliceWalletSignerFrame({
      trustedCheckoutOrigin: "https://app.example",
      decodeScopedCalls: () => [],
      now: () => 100,
      selfOrigin: "https://id.slice.so",
      sessionStore: store,
      validateCheckoutCalls: () => {},
      window
    })
    const connection = new MessageChannel()
    const connected = receive(connection.port1)
    window.dispatch({
      data: { id: "connect", method: "connect", version: 1 },
      origin: "https://app.example",
      ports: [connection.port2],
      source: parent.port1
    })
    await connected
    const response = receive(connection.port1)
    connection.port1.postMessage({
      id: "create",
      method: "createSession",
      params: {
        coSignerAddress: recipient,
        policy: createSliceStoreManagementPolicyDescriptor({
          account,
          chainId: 8453,
          expiresAt: 1_000,
          startsAt: 90
        })
      },
      version: 1
    } satisfies SliceWalletProtocolValue)
    await response
    const pendingSession = [...store.pending.values()][0]?.session
    const signed = receive(connection.port1)
    connection.port1.postMessage({
      id: "finalize",
      method: "signSessionRequest",
      params: {
        action: "finalize_replacement",
        challenge: nonce,
        walletPermissionId: "management-delegation",
        expiresAt: 200,
        session: {
          account,
          chainId: 8453,
          grantKind: "management"
        }
      },
      version: 1
    } satisfies SliceWalletProtocolValue)
    expect(await signed).toMatchObject({
      id: "finalize",
      result: expect.stringMatching(/^0x[0-9a-f]{128}$/)
    })
    expect(pendingSession.grantKind).toBe("management")

    const committed = receive(connection.port1)
    connection.port1.postMessage({
      id: "commit",
      method: "commitSession",
      params: {
        account,
        chainId: 8453,
        grantKind: "management"
      },
      version: 1
    } satisfies SliceWalletProtocolValue)
    await committed
    await unlockCommittedAccount(window, parent.port1)
    const revoked = receive(connection.port1)
    connection.port1.postMessage({
      id: "revoke",
      method: "signSessionRequest",
      params: {
        action: "revoke",
        challenge: nonce,
        walletPermissionId: "management-delegation",
        expiresAt: 200,
        session: {
          account,
          chainId: 8453,
          grantKind: "management"
        }
      },
      version: 1
    } satisfies SliceWalletProtocolValue)
    expect(await revoked).toMatchObject({
      id: "revoke",
      result: expect.stringMatching(/^0x[0-9a-f]{128}$/)
    })
    detach()
  })

  test("signs a revocation proof only for this app's own session, over a message it builds", async () => {
    const parent = new MessageChannel()
    const window = new MockMessageWindow(parent.port1)
    const store = new MemorySessionStore()
    const detach = attachSliceWalletSignerFrame({
      trustedCheckoutOrigin: "https://app.example",
      decodeScopedCalls: () => [],
      now: () => 100,
      selfOrigin: "https://id.slice.so",
      sessionStore: store,
      validateCheckoutCalls: () => {},
      window
    })
    const connection = new MessageChannel()
    const connected = receive(connection.port1)
    window.dispatch({
      data: { id: "connect", method: "connect", version: 1 },
      origin: "https://app.example",
      ports: [connection.port2],
      source: parent.port1
    })
    await connected
    const created = receive(connection.port1)
    connection.port1.postMessage({
      id: "create",
      method: "createSession",
      params: {
        coSignerAddress: recipient,
        policy: createSliceStoreManagementPolicyDescriptor({
          account,
          chainId: 8453,
          expiresAt: 1_000,
          startsAt: 90
        })
      },
      version: 1
    } satisfies SliceWalletProtocolValue)
    await created
    const session = [...store.pending.values()][0]?.session
    if (session === undefined) throw new Error("Missing pending session.")
    const callData = `0x${"ab".repeat(68)}` as Hex
    const request = (id: string, permissionId: Hex) => {
      const answer = receive(connection.port1)
      connection.port1.postMessage({
        id,
        method: "signGrantRevocationProof",
        params: {
          callData,
          permissionId,
          session: { account, chainId: 8453, grantKind: "management" }
        },
        version: 1
      } satisfies SliceWalletProtocolValue)
      return answer
    }

    // A pending session, and the same one committed, without a passkey.
    for (const step of ["pending", "committed"]) {
      if (step === "committed") {
        const committed = receive(connection.port1)
        connection.port1.postMessage({
          id: "commit",
          method: "commitSession",
          params: { account, chainId: 8453, grantKind: "management" },
          version: 1
        } satisfies SliceWalletProtocolValue)
        await committed
      }
      const answer = await request(step, session.permissionId)
      const proof = answer !== null && "result" in answer ? answer.result : null
      if (
        proof === null ||
        typeof proof !== "object" ||
        !("signature" in proof)
      )
        throw new Error("Missing revocation proof.")
      expect(proof).toMatchObject({ permissionId: session.permissionId })
      expect(
        await verifySliceWalletP256({
          message: hexToBytes(
            getSliceWalletGrantRevocationProofMessage({
              account,
              callData,
              chainId: 8453,
              permissionId: session.permissionId
            })
          ),
          publicKey: session.publicKey,
          signature: proof.signature
        })
      ).toBe(true)
    }

    // A permission this app doesn't hold gets no proof.
    expect(await request("other", "0xdeadbeef")).toMatchObject({
      error: { message: "This app holds no such wallet permission." }
    })
    // Nor does another app, through its own frame over the same store, for
    // this app's session on the same account.
    const otherParent = new MessageChannel()
    const otherWindow = new MockMessageWindow(otherParent.port1)
    const detachOther = attachSliceWalletSignerFrame({
      trustedCheckoutOrigin: "https://app.example",
      decodeScopedCalls: () => [],
      now: () => 100,
      selfOrigin: "https://id.slice.so",
      sessionStore: store,
      validateCheckoutCalls: () => {},
      window: otherWindow
    })
    const other = new MessageChannel()
    const otherConnected = receive(other.port1)
    otherWindow.dispatch({
      data: { id: "connect", method: "connect", version: 1 },
      origin: "https://other.example",
      ports: [other.port2],
      source: otherParent.port1
    })
    expect(await otherConnected).toMatchObject({ id: "connect" })
    const otherAnswer = receive(other.port1)
    other.port1.postMessage({
      id: "elsewhere",
      method: "signGrantRevocationProof",
      params: {
        callData,
        permissionId: session.permissionId,
        session: { account, chainId: 8453, grantKind: "management" }
      },
      version: 1
    } satisfies SliceWalletProtocolValue)
    expect(await otherAnswer).toMatchObject({
      error: { message: "This app holds no such wallet permission." }
    })
    detachOther()
    detach()
  })

  test("runs the malicious-transport drill before producing a co-sign proof", async () => {
    const parent = new MessageChannel()
    const window = new MockMessageWindow(parent.port1)
    const store = new MemorySessionStore()
    const detach = attachSliceWalletSignerFrame({
      trustedCheckoutOrigin: "https://app.example",
      decodeScopedCalls: () => [],
      now: () => 100,
      selfOrigin: "https://id.slice.so",
      sessionStore: store,
      validateCheckoutCalls: () => {},
      window
    })
    const connection = new MessageChannel()
    const connected = receive(connection.port1)
    window.dispatch({
      data: { id: "connect", method: "connect", version: 1 },
      origin: "https://app.example",
      ports: [connection.port2],
      source: parent.port1
    })
    await connected

    const policy = createSliceCheckoutPolicyDescriptor({
      account,
      chainId: 8453,
      expiresAt: 1_000,
      startsAt: 90
    })
    const created = receive(connection.port1)
    connection.port1.postMessage({
      id: "create",
      method: "createSession",
      params: {
        checkout: {
          allowanceUsdMicros: "100000000"
        },
        coSignerAddress: recipient,
        policy
      },
      version: 1
    } satisfies SliceWalletProtocolValue)
    await created
    const committed = receive(connection.port1)
    connection.port1.postMessage({
      id: "commit",
      method: "commitSession",
      params: { account, chainId: 8453, grantKind: "checkout" },
      version: 1
    } satisfies SliceWalletProtocolValue)
    await committed
    await unlockCommittedAccount(window, parent.port1)

    const refused = receive(connection.port1)
    connection.port1.postMessage({
      id: "co-sign",
      method: "signCoSignRequest",
      params: {
        challenge: nonce,
        challengeExpiresAt: 200,
        challengeIssuedAt: 100,
        walletPermissionId: "wallet-permission-1",
        session: { account, chainId: 8453, grantKind: "checkout" },
        userOperation: {
          callData: "0x",
          callGasLimit: 3_000_001n,
          maxFeePerGas: 1n,
          maxPriorityFeePerGas: 1n,
          nonce: 1n,
          preVerificationGas: 1n,
          sender: account,
          verificationGasLimit: 1n
        },
        validUntil: 200,
        windowEndExclusive: 2_000_000_001,
        windowId: "lifetime",
        windowStart: 0
      },
      version: 1
    } satisfies SliceWalletProtocolValue)
    expect(await refused).toMatchObject({
      error: {
        code: "invalid_request",
        message: "Wallet operation exceeds the gas safety envelope."
      },
      id: "co-sign"
    })
    detach()
  })

  test("runs the malicious-transport drill before scoped-session signing", async () => {
    const parent = new MessageChannel()
    const window = new MockMessageWindow(parent.port1)
    const store = new MemorySessionStore()
    const detach = attachSliceWalletSignerFrame({
      trustedCheckoutOrigin: "https://app.example",
      decodeScopedCalls: () => [{ to: recipient, value: 1n }],
      now: () => 100,
      selfOrigin: "https://id.slice.so",
      sessionStore: store,
      validateCheckoutCalls: () => {},
      window
    })
    const connection = new MessageChannel()
    const connected = receive(connection.port1)
    window.dispatch({
      data: { id: "connect", method: "connect", version: 1 },
      origin: "https://app.example",
      ports: [connection.port2],
      source: parent.port1
    })
    await connected

    const policy = {
      account,
      calls: [createNativeTransferCallRule({ maximumValue: 1n, recipient })],
      chainId: 8453,
      grantKind: "generic",
      rateLimit: { count: 1, intervalSec: 60 },
      validAfter: 90,
      validUntil: 1_000,
      version: 1
    } as const
    const created = receive(connection.port1)
    connection.port1.postMessage({
      id: "create",
      method: "createSession",
      params: { policy },
      version: 1
    } satisfies SliceWalletProtocolValue)
    await created
    const committed = receive(connection.port1)
    connection.port1.postMessage({
      id: "commit",
      method: "commitSession",
      params: { account, chainId: 8453, grantKind: "generic" },
      version: 1
    } satisfies SliceWalletProtocolValue)
    await committed
    await unlockCommittedAccount(window, parent.port1)

    const refused = receive(connection.port1)
    connection.port1.postMessage({
      id: "scoped-sign",
      method: "signScopedUserOperation",
      params: {
        session: { account, chainId: 8453, grantKind: "generic" },
        userOperation: {
          callData: "0x",
          callGasLimit: 3_000_001n,
          maxFeePerGas: 1n,
          maxPriorityFeePerGas: 1n,
          nonce: 1n,
          preVerificationGas: 1n,
          sender: account,
          verificationGasLimit: 1n
        }
      },
      version: 1
    } satisfies SliceWalletProtocolValue)
    expect(await refused).toMatchObject({
      error: {
        code: "invalid_request",
        message: "Wallet operation exceeds the gas safety envelope."
      },
      id: "scoped-sign"
    })
    detach()
  })

  describe("checkout keys", () => {
    const sessionKey = {
      account,
      chainId: 8453,
      grantKind: "checkout"
    } as const
    const userOperation = (operationNonce: bigint) => ({
      callData: "0x" as Hex,
      callGasLimit: 1n,
      maxFeePerGas: 1n,
      maxPriorityFeePerGas: 1n,
      nonce: operationNonce,
      preVerificationGas: 1n,
      sender: account,
      verificationGasLimit: 1n
    })
    const coSignRequest = (id: string, operationNonce: bigint) =>
      ({
        id,
        method: "signCoSignRequest",
        params: {
          challenge: nonce,
          challengeExpiresAt: 200,
          challengeIssuedAt: 100,
          walletPermissionId: "wallet-permission-1",
          session: sessionKey,
          userOperation: userOperation(operationNonce),
          validUntil: 150,
          windowEndExclusive: 2_000_000_001,
          windowId: "utc-month:2026-11",
          windowStart: 0
        },
        version: 1
      }) satisfies SliceWalletProtocolValue
    /** The account's key, as a Slice ID ceremony left it: committed and registered. */
    const storeKey = async (expiresAt = 1_000_000) => {
      const store = createSliceWalletMemorySessionStore()
      const keyPair = await generateSliceWalletP256KeyPair()
      const policy = createSliceCheckoutPolicyDescriptor({
        account,
        chainId: 8453,
        expiresAt,
        startsAt: 90
      })
      await store.putPending({
        appOrigin: "https://id.slice.so",
        privateKey: keyPair.privateKey,
        session: {
          account,
          chainId: 8453,
          checkout: {
            allowanceUsdMicros: "100000000"
          },
          coSignerAddress: recipient,
          expiresAt,
          grantKind: "checkout",
          permissionId: getWalletPermissionId(policy, keyPair.signerId),
          policy,
          publicKey: keyPair.publicKeyHex,
          signerId: keyPair.signerId
        }
      })
      await store.commitPending("https://id.slice.so", sessionKey)
      await store.updateCheckoutKey(sessionKey, {
        checkoutKey: { walletPermissionId: "wallet-permission-1" },
        pending: false,
        signerId: keyPair.signerId
      })
      for (const origin of ["https://slice.so", "https://other.example"])
        await store.setAccountUnlocked(origin, account, true)
      return { keyPair, store }
    }
    const connect = async (store: SliceWalletSessionStore, origin: string) => {
      const parent = new MessageChannel()
      const window = new MockMessageWindow(parent.port1)
      const detach = attachSliceWalletSignerFrame({
        decodeScopedCalls: () => [],
        now: () => 100,
        selfOrigin: "https://id.slice.so",
        sessionStore: store,
        trustedCheckoutOrigin: "https://slice.so",
        validateCheckoutCalls: () => {},
        window
      })
      const connection = new MessageChannel()
      const connected = receive(connection.port1)
      window.dispatch({
        data: { id: "connect", method: "connect", version: 1 },
        origin,
        ports: [connection.port2],
        source: parent.port1
      })
      await connected
      const request = (message: SliceWalletProtocolValue) => {
        const response = receive(connection.port1)
        connection.port1.postMessage(message)
        return response
      }
      return { detach, request }
    }

    test("another origin can't create, read, commit, prove, sign with or clear the account's key", async () => {
      const { keyPair, store } = await storeKey()
      const other = await connect(store, "https://other.example")
      const refusal = {
        code: "invalid_request",
        message:
          "Checkout keys answer only Slice's checkout. Pay through Slice ID."
      }
      const messages: readonly (SliceWalletProtocolValue & { id: string })[] = [
        { id: "get", method: "getSession", params: sessionKey, version: 1 },
        { id: "key", method: "getCheckoutKey", params: sessionKey, version: 1 },
        {
          id: "removed",
          method: "isCheckoutKeyRemoved",
          params: sessionKey,
          version: 1
        },
        {
          id: "propose",
          method: "signSessionProposal",
          params: {
            callData: "0x",
            nonce: 1n,
            sender: account,
            session: sessionKey,
            validUntil: 150
          },
          version: 1
        },
        coSignRequest("co-sign", 1n),
        { id: "clear", method: "clearSession", params: sessionKey, version: 1 },
        {
          id: "pending",
          method: "getPendingSession",
          params: sessionKey,
          version: 1
        },
        {
          id: "commit",
          method: "commitSession",
          params: sessionKey,
          version: 1
        },
        {
          id: "discard",
          method: "discardSession",
          params: sessionKey,
          version: 1
        },
        {
          id: "status",
          method: "signSessionRequest",
          params: {
            action: "status",
            challenge: nonce,
            expiresAt: 200,
            session: sessionKey,
            walletPermissionId: "wallet-permission-1"
          },
          version: 1
        },
        {
          id: "grant",
          method: "signGrantProof",
          params: {
            expiresAt: 1_000_000,
            nonce,
            scopes: ["wallet_execution"],
            session: sessionKey
          },
          version: 1
        },
        {
          id: "revoke",
          method: "signGrantRevocationProof",
          params: {
            callData: `0x${"ab".repeat(68)}`,
            permissionId: "0x01020304",
            session: sessionKey
          },
          version: 1
        },
        {
          id: "create",
          method: "createSession",
          params: {
            checkout: {
              allowanceUsdMicros: "100000000"
            },
            coSignerAddress: recipient,
            policy: createSliceCheckoutPolicyDescriptor({
              account,
              chainId: 8453,
              expiresAt: 1_000,
              startsAt: 90
            })
          },
          version: 1
        }
      ]
      for (const message of messages)
        expect(await other.request(message)).toMatchObject({
          error: refusal,
          id: message.id
        })
      other.detach()
      // The key is untouched, and Slice's checkout reaches it.
      expect(
        (await store.get("https://slice.so", sessionKey))?.checkoutKey
      ).toEqual({ walletPermissionId: "wallet-permission-1" })
      const trusted = await connect(store, "https://slice.so")
      expect(
        await trusted.request({
          id: "key",
          method: "getCheckoutKey",
          params: sessionKey,
          version: 1
        })
      ).toMatchObject({
        result: {
          session: { signerId: keyPair.signerId },
          walletPermissionId: "wallet-permission-1"
        }
      })
      trusted.detach()
    })

    test("answers Slice's checkout no key in its renewal window: its next payment goes through Slice ID, which renews it", async () => {
      const { store } = await storeKey(100 + 3 * 86_400)
      const trusted = await connect(store, "https://slice.so")
      expect(
        await trusted.request({
          id: "key",
          method: "getCheckoutKey",
          params: sessionKey,
          version: 1
        })
      ).toMatchObject({ id: "key", result: null })
      trusted.detach()
    })

    test("tells Slice's checkout the account removed this browser's key until another key is here", async () => {
      const { store } = await storeKey()
      const record = await store.get("https://slice.so", sessionKey)
      const trusted = await connect(store, "https://slice.so")
      const removed = async () =>
        (
          (await trusted.request({
            id: "removed",
            method: "isCheckoutKeyRemoved",
            params: sessionKey,
            version: 1
          })) as { result: string | null }
        ).result
      expect(await removed()).toBeNull()
      // The key is cleared once its account no longer holds it.
      await trusted.request({
        id: "clear",
        method: "clearSession",
        params: sessionKey,
        version: 1
      })
      expect(await removed()).toBe("removed")
      // A key installing here, then committed, ends that.
      if (record === null) throw new Error("No key.")
      await store.putPending(record)
      expect(await removed()).toBeNull()
      await store.commitPending("https://id.slice.so", sessionKey)
      expect(await store.isCheckoutKeyRemoved(sessionKey)).toBe(false)
      expect(await removed()).toBeNull()
      trusted.detach()
    })

    /** A key a passkey payment installs beside the committed one, still pending. */
    const storeInstall = async (
      store: SliceWalletSessionStore,
      replaced: Hex,
      passkey?: { accountIndex: number; credentialIdHash: Hex; publicKey: Hex }
    ) => {
      const keyPair = await generateSliceWalletP256KeyPair()
      const policy = createSliceCheckoutPolicyDescriptor({
        account,
        chainId: 8453,
        expiresAt: 1_000_000,
        startsAt: 90
      })
      await store.putPending({
        appOrigin: "https://id.slice.so",
        privateKey: keyPair.privateKey,
        session: {
          account,
          chainId: 8453,
          checkout: {
            allowanceUsdMicros: "100000000"
          },
          coSignerAddress: recipient,
          expiresAt: 1_000_000,
          grantKind: "checkout",
          permissionId: getWalletPermissionId(policy, keyPair.signerId),
          policy,
          publicKey: keyPair.publicKeyHex,
          signerId: keyPair.signerId
        }
      })
      const install = { nonce: "7", userOperationHash: nonce }
      await store.updateCheckoutKey(sessionKey, {
        checkoutKey: {
          install: passkey === undefined ? install : { ...install, passkey },
          replaces: {
            signerId: replaced,
            walletPermissionId: "wallet-permission-1"
          },
          ...(passkey === undefined
            ? { walletPermissionId: "wallet-permission-2" }
            : {})
        },
        pending: true,
        signerId: keyPair.signerId
      })
      return keyPair
    }

    test("answers Slice's checkout a registered install it can finish, then the key once committed", async () => {
      const { keyPair, store } = await storeKey()
      const installed = await storeInstall(store, keyPair.signerId)
      const trusted = await connect(store, "https://slice.so")
      const key = () =>
        trusted.request({
          id: "key",
          method: "getCheckoutKey",
          params: sessionKey,
          version: 1
        })
      expect(await key()).toMatchObject({
        result: {
          install: { userOperationHash: nonce },
          replaces: {
            signerId: keyPair.signerId,
            walletPermissionId: "wallet-permission-1"
          },
          session: { signerId: installed.signerId },
          walletPermissionId: "wallet-permission-2"
        }
      })
      // Activated at the API: the commit keeps only its row.
      expect(
        await trusted.request({
          id: "commit",
          method: "commitSession",
          params: sessionKey,
          version: 1
        })
      ).toMatchObject({ id: "commit", result: null })
      expect(
        (await store.get("https://slice.so", sessionKey))?.checkoutKey
      ).toEqual({ walletPermissionId: "wallet-permission-2" })
      const committed = await key()
      expect(committed).toMatchObject({
        result: {
          session: { signerId: installed.signerId },
          walletPermissionId: "wallet-permission-2"
        }
      })
      expect(
        (committed as { result: { install?: object } }).result.install
      ).toBeUndefined()
      trusted.detach()
    })

    test("answers an install a replacement payment carries with the payments it replaced", async () => {
      const { keyPair, store } = await storeKey()
      const installed = await storeInstall(store, keyPair.signerId)
      const replacement = `0x${"5b".repeat(32)}` as const
      const pending = await store.getPending("https://slice.so", sessionKey)
      const journal = pending?.checkoutKey
      if (journal?.install === undefined) throw new Error("Missing install.")
      await store.updateCheckoutKey(sessionKey, {
        checkoutKey: {
          ...journal,
          install: {
            ...journal.install,
            replaced: [journal.install.userOperationHash],
            userOperationHash: replacement
          }
        },
        pending: true,
        signerId: installed.signerId
      })
      const trusted = await connect(store, "https://slice.so")
      expect(
        await trusted.request({
          id: "key",
          method: "getCheckoutKey",
          params: sessionKey,
          version: 1
        })
      ).toMatchObject({
        result: {
          install: { replaced: [nonce], userOperationHash: replacement },
          session: { signerId: installed.signerId }
        }
      })
      trusted.detach()
    })

    test("leaves a device passkey's install, which registers once final, to Slice ID", async () => {
      const { keyPair, store } = await storeKey()
      await storeInstall(store, keyPair.signerId, {
        accountIndex: 0,
        credentialIdHash: nonce,
        publicKey: nonce
      })
      const trusted = await connect(store, "https://slice.so")
      // The committed key still answers; the install isn't the frame's to finish.
      expect(
        await trusted.request({
          id: "key",
          method: "getCheckoutKey",
          params: sessionKey,
          version: 1
        })
      ).toMatchObject({
        result: {
          session: { signerId: keyPair.signerId },
          walletPermissionId: "wallet-permission-1"
        }
      })
      expect(
        await trusted.request({
          id: "commit",
          method: "commitSession",
          params: sessionKey,
          version: 1
        })
      ).toMatchObject({
        error: { message: "Pending checkout key is unavailable." },
        id: "commit"
      })
      trusted.detach()
    })

    test("journals each co-signed payment and refuses a nonce the last one can still take", async () => {
      const { store } = await storeKey()
      const trusted = await connect(store, "https://slice.so")
      const first = await trusted.request(coSignRequest("first", 5n))
      expect(first).toMatchObject({
        id: "first",
        result: { signature: expect.any(String) }
      })
      const journal = (await store.get("https://slice.so", sessionKey))
        ?.checkoutKey
      expect(journal).toEqual({
        payment: {
          nonce: "5",
          userOperationHash: (first as { result: { userOperationHash: Hex } })
            .result.userOperationHash,
          validUntil: 150
        },
        walletPermissionId: "wallet-permission-1"
      })
      const again = await trusted.request(coSignRequest("again", 5n))
      expect(again).toMatchObject({
        error: { message: new SliceWalletCheckoutKeyBusyError().message },
        id: "again"
      })
      // The page reads the refusal as the key being busy, and pays with the
      // passkey instead.
      if (again === null || !("error" in again))
        throw new Error("Expected the frame to refuse the payment.")
      expect(
        getSliceWalletPermissionUnavailableReason(again.error.message)
      ).toBe("busy")
      // The chain moved past it: the next nonce signs, and is journaled.
      expect(await trusted.request(coSignRequest("next", 6n))).toMatchObject({
        id: "next",
        result: { signature: expect.any(String) }
      })
      expect(
        (await store.get("https://slice.so", sessionKey))?.checkoutKey?.payment
          ?.nonce
      ).toBe("6")
      trusted.detach()
    })
  })
})
