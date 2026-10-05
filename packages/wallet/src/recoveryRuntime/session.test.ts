import { describe, expect, it } from "bun:test"
import type {
  SliceWalletRecoverySession,
  SliceWalletRecoverySiblingPhase
} from "../types/recoveryRuntime"
import {
  loadSliceWalletRecoverySession,
  parseSliceWalletRecoverySession,
  retryExpiredRegistryChallenge,
  saveSliceWalletRecoverySession,
  sliceWalletRecoverySessionStorageKey
} from "./session"

const credentialIdHash = `0x${"11".repeat(32)}` as const
const credentialPublicKey = `0x04${"22".repeat(64)}` as const
const recoverySignerAddress =
  "0x2222222222222222222222222222222222222222" as const
const phases: readonly SliceWalletRecoverySiblingPhase[] = [
  "rotation_proposed",
  "rotation_executed",
  "id_credential_registered",
  "id_rotation_proposed",
  "verified"
]

const createStorage = (initial?: string) => {
  const values = new Map<string, string>()
  if (initial !== undefined) {
    values.set(sliceWalletRecoverySessionStorageKey, initial)
  }
  return {
    clear: () => values.clear(),
    getItem: (key: string) => values.get(key) ?? null,
    get length() {
      return values.size
    },
    key: (index: number) => [...values.keys()][index] ?? null,
    removeItem: (key: string) => values.delete(key),
    setItem: (key: string, value: string) => {
      values.set(key, value)
    }
  } satisfies Storage
}

const createSession = (phase = phases[0]): SliceWalletRecoverySession => ({
  accounts: [
    {
      account: "0x1111111111111111111111111111111111111111",
      accountIndex: 0,
      phase,
      proposal: {
        callData: "0x1234",
        nonce: "1",
        permissionId: "0x12345678",
        submissionHash: `0x${"33".repeat(32)}`
      }
    }
  ],
  chainId: 8453,
  credentialIdHash,
  credentialPublicKey,
  recoverySignerAddress,
  idCredential: null,
  temporaryCredential: {
    credentialId: "temporary-recovery-credential",
    credentialIdHash: `0x${"44".repeat(32)}`,
    credentialPublicKey: `0x04${"55".repeat(64)}`
  }
})

describe("recovery session checkpoints", () => {
  it("round-trips every sibling phase boundary without persisting a secret", () => {
    for (const phase of phases) {
      const storage = createStorage()
      const session = createSession(phase)
      saveSliceWalletRecoverySession(storage, session)
      expect(
        storage.getItem(sliceWalletRecoverySessionStorageKey)
      ).not.toContain("recoveryPrivateKey")
      expect(
        loadSliceWalletRecoverySession({
          chainId: session.chainId,
          credentialIdHash,
          credentialPublicKey,
          recoverySignerAddress,
          storage
        })
      ).toEqual(session)
    }
  })

  it("refuses a session from another recovery bundle", () => {
    const serialized = JSON.stringify(createSession())
    const storage = createStorage(serialized)
    expect(() =>
      loadSliceWalletRecoverySession({
        chainId: 8453,
        credentialIdHash: `0x${"99".repeat(32)}`,
        credentialPublicKey,
        recoverySignerAddress,
        storage
      })
    ).toThrow("another bundle")
  })

  it("refuses a session re-unlocked with a different recovery signer", () => {
    const session = createSession()
    const storage = createStorage(JSON.stringify(session))
    expect(() =>
      loadSliceWalletRecoverySession({
        chainId: session.chainId,
        credentialIdHash,
        credentialPublicKey,
        recoverySignerAddress: "0x3333333333333333333333333333333333333333",
        storage
      })
    ).toThrow("another bundle")
  })

  it("reissues an expired registry challenge once while resuming registration", async () => {
    const session = createSession("rotation_executed")
    const storage = createStorage(JSON.stringify(session))
    expect(
      loadSliceWalletRecoverySession({
        chainId: session.chainId,
        credentialIdHash,
        credentialPublicKey,
        recoverySignerAddress,
        storage
      })?.accounts[0]?.phase
    ).toBe("rotation_executed")
    let attempts = 0
    const result = await retryExpiredRegistryChallenge(async () => {
      attempts += 1
      if (attempts === 1) throw new Error("Registry challenge expired.")
      return "registered"
    })

    expect(result).toBe("registered")
    expect(attempts).toBe(2)
  })

  it("rejects malformed persisted proposal fields", () => {
    const malformed = {
      ...createSession(),
      accounts: [
        {
          ...createSession().accounts[0],
          proposal: {
            ...createSession().accounts[0]?.proposal,
            submissionHash: "0x12"
          }
        }
      ]
    }
    expect(
      parseSliceWalletRecoverySession(JSON.stringify(malformed))
    ).toBeNull()
  })

  it("rejects fields outside the current session shape", () => {
    expect(
      parseSliceWalletRecoverySession(
        JSON.stringify({ ...createSession(), version: 1 })
      )
    ).toBeNull()
  })
})
