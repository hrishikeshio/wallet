import { describe, expect, test } from "bun:test"
import { type Address, type Hex, maxUint256, zeroAddress } from "viem"
import {
  getSliceWalletP256SignerId,
  getWalletPermissionId,
  serializeWalletPolicyDescriptor
} from "../protocol/index"
import { testOwnerKey } from "../protocol/test/testOwnerKey"
import { parseSliceWalletGrantPermissions } from "./protocol"
import {
  readStoredSliceWalletAccount,
  readStoredSliceWalletCall,
  readStoredSliceWalletGrant,
  readStoredSliceWalletGrantRotation,
  writeStoredSliceWalletAccount,
  writeStoredSliceWalletCall,
  writeStoredSliceWalletGrant,
  writeStoredSliceWalletGrantRotation
} from "./storage"

class MemoryStorage implements Storage {
  readonly values = new Map<string, string>()

  get length() {
    return this.values.size
  }

  clear() {
    this.values.clear()
  }

  getItem(key: string) {
    return this.values.get(key) ?? null
  }

  key(index: number) {
    return [...this.values.keys()][index] ?? null
  }

  removeItem(key: string) {
    this.values.delete(key)
  }

  setItem(key: string, value: string) {
    this.values.set(key, value)
  }
}

const account = "0x0000000000000000000000000000000000000001" as Address
const target = "0x0000000000000000000000000000000000000002" as Address
const publicKey = `0x04${"11".repeat(64)}` as Hex
const replacementPublicKey = `0x04${"22".repeat(64)}` as Hex
/** The account owner's key: a passkey's, then its leanSPHINCS key. */
const ownerKey = testOwnerKey(publicKey)
const createGrant = (sessionPublicKey = publicKey) => {
  const policy = {
    account,
    calls: [
      {
        parameterRules: [],
        selector: "0x00000000",
        target,
        valueLimit: maxUint256
      }
    ],
    chainId: 8453,
    feeLimit: { allowance: 10n ** 15n, periodSec: 604_800 },
    grantKind: "generic",
    rateLimit: { count: 1, intervalSec: 3600 },
    spendingLimits: [
      { allowance: 10n ** 16n, periodSec: 86_400, token: zeroAddress }
    ],
    validAfter: 1_800_000_000,
    validUntil: 1_800_003_600,
    version: 1
  } as const
  const signerId = getSliceWalletP256SignerId(sessionPublicKey)
  return {
    account,
    chainId: 8453,
    createdAt: 1_800_000_000,
    enableNonce: "0",
    enableSignature: "0x1234" as Hex,
    expiresAt: 1_800_003_600,
    permissionId: getWalletPermissionId(policy, signerId),
    permissions: [
      {
        data: {
          recipient: target,
          template: "native-transfer" as const
        },
        type: "slice-call" as const
      }
    ],
    policy: serializeWalletPolicyDescriptor(policy),
    publicKey: sessionPublicKey,
    signerId
  }
}

const createRotation = () => ({
  phase: "predecessor-disabled" as const,
  predecessor: createGrant(),
  replacement: createGrant(replacementPublicKey),
  version: 1 as const
})

describe("portable wallet provider storage", () => {
  test("persists indexed accounts with their name", () => {
    const storage = new MemoryStorage()
    const stored = {
      accountAddress: account,
      accountIndex: 7,
      createdAt: "2026-01-01T00:00:00.000Z",
      credentialIdHash: `0x${"33".repeat(32)}`,
      factoryVersion: "slice-kernel-v4-ep09-r1",
      name: "Work",
      publicKey: ownerKey,
      recoveryGuardians: null,
      recoveryPermissionId: null,
      registrationKind: "initial"
    } as const
    writeStoredSliceWalletAccount(storage, stored)
    expect(readStoredSliceWalletAccount(storage)).toMatchObject({
      accountAddress: account,
      accountIndex: 7,
      name: "Work"
    })
    writeStoredSliceWalletAccount(storage, { ...stored, name: null })
    expect(readStoredSliceWalletAccount(storage)?.name).toBeNull()
    // A stored name that a connection could not have carried is dropped
    // with the account, as any other corrupt field.
    for (const name of [" Work", "x".repeat(65), "Work\u202e", 7]) {
      storage.setItem(
        "slice.wallet.provider.v4.account",
        JSON.stringify({ ...stored, name })
      )
      expect(readStoredSliceWalletAccount(storage)).toBeNull()
    }
  })

  test("rejects an unknown persisted deployment selector", () => {
    const storage = new MemoryStorage()
    expect(() =>
      writeStoredSliceWalletAccount(storage, {
        accountAddress: account,
        accountIndex: 0,
        createdAt: "2026-01-01T00:00:00.000Z",
        credentialIdHash: `0x${"33".repeat(32)}`,
        factoryVersion: "4.0",
        name: null,
        publicKey: ownerKey,
        recoveryGuardians: null,
        recoveryPermissionId: null,
        registrationKind: "initial"
      })
    ).toThrow("Unknown Slice Wallet deployment profile")
  })

  test("persists public grant metadata without private key material", () => {
    const storage = new MemoryStorage()
    expect(writeStoredSliceWalletGrant(storage, createGrant())).toBe(true)
    expect([...storage.values.values()][0]).not.toContain("privateKey")
    expect(
      readStoredSliceWalletGrant(storage, 8453, account, 1_800_000_001)
    ).not.toBeNull()
  })

  test("rejects a record containing private key material", () => {
    const storage = new MemoryStorage()
    writeStoredSliceWalletGrant(storage, createGrant())
    const [key, raw] = [...storage.values.entries()][0] ?? []
    if (key === undefined || raw === undefined)
      throw new Error("Missing fixture.")
    storage.setItem(
      key,
      JSON.stringify({ ...JSON.parse(raw), privateKey: "0xdeadbeef" })
    )
    expect(
      readStoredSliceWalletGrant(storage, 8453, account, 1_800_000_001)
    ).toBeNull()
    expect(storage.getItem(key)).toBeNull()
  })

  test("isolates grants by account", () => {
    const storage = new MemoryStorage()
    writeStoredSliceWalletGrant(storage, createGrant())
    expect(
      readStoredSliceWalletGrant(storage, 8453, account, 1_800_000_001)
    ).not.toBeNull()
    expect(
      readStoredSliceWalletGrant(storage, 10, account, 1_800_000_001)
    ).toBeNull()
    expect(
      readStoredSliceWalletGrant(storage, 8453, target, 1_800_000_001)
    ).toBeNull()
  })

  test("strictly persists and parses a recoverable rotation journal", () => {
    const storage = new MemoryStorage()
    const rotation = createRotation()

    expect(writeStoredSliceWalletGrantRotation(storage, rotation)).toBe(true)
    expect(
      readStoredSliceWalletGrantRotation(
        storage,
        rotation.replacement.chainId,
        rotation.replacement.account,
        1_800_000_001
      )
    ).toEqual(rotation)

    const [key, raw] =
      [...storage.values.entries()].find(([entryKey]) =>
        entryKey.includes("generic-rotation")
      ) ?? []
    if (key === undefined || raw === undefined)
      throw new Error("Missing rotation fixture.")
    const noncanonical = JSON.parse(raw)
    storage.setItem(key, JSON.stringify({ ...noncanonical, version: 2 }))
    expect(
      readStoredSliceWalletGrantRotation(
        storage,
        rotation.replacement.chainId,
        rotation.replacement.account,
        1_800_000_001
      )
    ).toBeNull()
    expect(storage.values.size).toBe(0)

    // A journal with a phase or a field this provider doesn't write is dropped.
    expect(writeStoredSliceWalletGrantRotation(storage, rotation)).toBe(true)
    const current = storage.getItem(key)
    if (current === null) throw new Error("Missing current rotation fixture.")
    storage.setItem(
      key,
      JSON.stringify({ ...JSON.parse(current), phase: "unknown" })
    )
    expect(
      readStoredSliceWalletGrantRotation(
        storage,
        rotation.replacement.chainId,
        rotation.replacement.account,
        1_800_000_001
      )
    ).toBeNull()
    expect(storage.getItem(key)).toBeNull()

    expect(writeStoredSliceWalletGrantRotation(storage, rotation)).toBe(true)
    const rewritten = storage.getItem(key)
    if (rewritten === null) throw new Error("Missing rewritten fixture.")
    storage.setItem(
      key,
      JSON.stringify({
        ...JSON.parse(rewritten),
        untrustedPhaseData: true
      })
    )
    expect(
      readStoredSliceWalletGrantRotation(
        storage,
        rotation.replacement.chainId,
        rotation.replacement.account,
        1_800_000_001
      )
    ).toBeNull()
    expect(storage.getItem(key)).toBeNull()
  })

  test("accepts a replacement with different policy and permissions", () => {
    const storage = new MemoryStorage()
    const rotation = createRotation()
    const expiry = rotation.replacement.expiresAt + 600
    const currentPermission = rotation.replacement.permissions[0]
    if (currentPermission?.data.template !== "native-transfer") {
      throw new Error("Missing native-transfer rotation fixture.")
    }
    const parsed = parseSliceWalletGrantPermissions({
      account: rotation.replacement.account,
      chainId: rotation.replacement.chainId,
      now: rotation.replacement.createdAt,
      params: [
        {
          expiry,
          permissions: [currentPermission],
          rateLimit: { count: 1, intervalSec: 3600 },
          // A larger limit than the predecessor's.
          spendingLimits: [
            { amount: "0x470de4df820000", period: "week", token: "native" }
          ]
        }
      ]
    })
    const descriptor = {
      ...parsed.policy,
      validAfter: rotation.replacement.policy.validAfter
    }
    const policy = serializeWalletPolicyDescriptor(descriptor)
    const replacement = {
      ...rotation.replacement,
      expiresAt: expiry,
      permissionId: getWalletPermissionId(
        descriptor,
        rotation.replacement.signerId
      ),
      permissions: parsed.permissions,
      policy
    }
    const changedRotation = { ...rotation, replacement }

    expect(writeStoredSliceWalletGrantRotation(storage, changedRotation)).toBe(
      true
    )
    expect(
      readStoredSliceWalletGrantRotation(
        storage,
        replacement.chainId,
        replacement.account,
        1_800_000_001
      )
    ).toEqual(changedRotation)
  })

  test("reports rejected active-grant and journal writes", () => {
    const storage = new MemoryStorage()
    storage.setItem = () => {
      throw new Error("quota exceeded")
    }
    const predecessor = createGrant()
    expect(writeStoredSliceWalletGrant(storage, predecessor)).toBe(false)
    expect(
      writeStoredSliceWalletGrantRotation(storage, {
        phase: "prepared",
        predecessor,
        replacement: createGrant(replacementPublicKey),
        version: 1
      })
    ).toBe(false)
  })

  test("persists a tracked call by opaque id and expires it after retention", () => {
    const storage = new MemoryStorage()
    const call = {
      chainId: 8453,
      createdAt: 1_800_000_000_000,
      id: "checkout-call",
      userOperationHash: `0x${"22".repeat(32)}` as Hex
    }
    writeStoredSliceWalletCall(storage, call)

    expect(
      readStoredSliceWalletCall(storage, call.id, call.createdAt + 1)
    ).toEqual(call)
    expect(
      readStoredSliceWalletCall(
        storage,
        call.id,
        call.createdAt + 24 * 60 * 60 * 1000 + 1
      )
    ).toBeNull()
  })
})
