import { describe, expect, it } from "bun:test"
import { parseSliceWalletUncompressedPublicKey } from "../rootValidator"
import type { SliceWalletRecoverySession } from "../types/recoveryRuntime"
import {
  readSliceWalletRecoveryCompletion,
  recordSliceWalletRecoveryCompletion
} from "./completion"
import { restoreSliceWalletPendingRecovery } from "./runtime"
import {
  checkpointSliceWalletRecoveryProposal,
  loadSliceWalletRecoverySession,
  parseSliceWalletRecoverySession,
  sliceWalletRecoverySessionStorageKey
} from "./session"

const account = "0x1111111111111111111111111111111111111111" as const
const sibling = "0x2222222222222222222222222222222222222222" as const
const originalKey = `0x04${"11".repeat(64)}` as const
const idCredential = {
  credentialId: "id-root-passkey",
  credentialIdHash: `0x${"66".repeat(32)}` as const,
  credentialPublicKey: `0x04${"77".repeat(64)}` as const
}
const session: SliceWalletRecoverySession = {
  accounts: [
    {
      account,
      accountIndex: 0,
      invalidatedEpoch: 3,
      phase: "rotation_executed",
      proposal: {
        callData: "0x1234",
        nonce: "2",
        permissionId: "0x12345678",
        submissionHash: `0x${"88".repeat(32)}`
      }
    },
    {
      account: sibling,
      accountIndex: 1,
      phase: "rotation_proposed",
      proposal: null
    }
  ],
  chainId: 8453,
  credentialIdHash: `0x${"22".repeat(32)}`,
  credentialPublicKey: originalKey,
  recoverySignerAddress: "0x3333333333333333333333333333333333333333",
  idCredential: null,
  temporaryCredential: {
    credentialId: "local-root-passkey",
    credentialIdHash: `0x${"44".repeat(32)}`,
    credentialPublicKey: `0x04${"55".repeat(64)}`
  }
}

const createStorage = () => {
  const values = new Map<string, string>()
  return {
    clear: () => values.clear(),
    getItem: (key: string) => values.get(key) ?? null,
    get length() {
      return values.size
    },
    key: (index: number) => [...values.keys()][index] ?? null,
    removeItem: (key: string) => {
      values.delete(key)
    },
    setItem: (key: string, value: string) => {
      values.set(key, value)
    }
  } satisfies Storage
}
const savedCompletion = () => {
  const storage = createStorage()
  recordSliceWalletRecoveryCompletion({
    account,
    accountIndex: 0,
    credential: idCredential,
    session,
    storage
  })
  const restored = loadSliceWalletRecoverySession({
    chainId: session.chainId,
    credentialIdHash: session.credentialIdHash,
    credentialPublicKey: session.credentialPublicKey,
    recoverySignerAddress: session.recoverySignerAddress,
    storage
  })
  if (restored === null) throw new Error("Checkpoint must survive reload.")
  return { storage, restored }
}
const status = (restored: SliceWalletRecoverySession) =>
  readSliceWalletRecoveryCompletion({
    account,
    accountIndex: 0,
    readAuthorizationEpoch: async () => 3,
    readRootPublicKey: async () =>
      parseSliceWalletUncompressedPublicKey(idCredential.credentialPublicKey),
    session: restored
  })

describe("verified recovery completion", () => {
  it("starts another recovery with its new passkey while preserving a sibling proposal's key", async () => {
    const { storage, restored } = savedCompletion()
    const proposal = session.accounts[0]?.proposal
    if (proposal == null) throw new Error("Missing fixture proposal")
    const credential = {
      credentialId: "new-local-root-passkey",
      credentialIdHash: `0x${"99".repeat(32)}` as const,
      credentialPublicKey: `0x04${"aa".repeat(64)}` as const
    }
    const next = checkpointSliceWalletRecoveryProposal({
      account,
      accountIndex: 0,
      credential,
      proposal: { ...proposal, nonce: "3" },
      session: {
        ...restored,
        accounts: restored.accounts.map((candidate) =>
          candidate.accountIndex === 1 ? { ...candidate, proposal } : candidate
        )
      },
      storage
    })
    expect(next.accounts[0]).toEqual({
      account,
      accountIndex: 0,
      phase: "rotation_proposed",
      proposal: { ...proposal, nonce: "3" },
      temporaryCredential: credential
    })
    expect(
      restoreSliceWalletPendingRecovery({
        account,
        accountIndex: 0,
        session: next
      })?.credentialPublicKey
    ).toBe(credential.credentialPublicKey)
    expect(
      restoreSliceWalletPendingRecovery({
        account: sibling,
        accountIndex: 1,
        session: next
      })?.credentialPublicKey
    ).toBe(session.temporaryCredential.credentialPublicKey)
    expect(
      parseSliceWalletRecoverySession(
        storage.getItem(sliceWalletRecoverySessionStorageKey)
      )
    ).toEqual(next)
    expect(
      await readSliceWalletRecoveryCompletion({
        account,
        accountIndex: 0,
        session: next,
        readRootPublicKey: async () => {
          throw new Error("Unexpected root read")
        },
        readAuthorizationEpoch: async () => {
          throw new Error("Unexpected epoch read")
        }
      })
    ).toEqual({
      completed: false,
      authorizationInvalidationConfirmed: false
    })
  })

  it("retains the exact root and epoch after reload without reopening a proposal", async () => {
    const { storage, restored } = savedCompletion()
    expect(restored.accounts[0]).toEqual({
      account,
      accountIndex: 0,
      invalidatedEpoch: 3,
      phase: "verified",
      proposal: null,
      verifiedRootPublicKey: idCredential.credentialPublicKey
    })
    expect(restored.accounts[1]).toEqual(session.accounts[1])
    expect(storage.getItem(sliceWalletRecoverySessionStorageKey)).not.toContain(
      "recoveryPrivateKey"
    )
    expect(
      restoreSliceWalletPendingRecovery({
        account,
        accountIndex: 0,
        session: restored
      })
    ).toBeNull()
    expect(await status(restored)).toEqual({
      completed: true,
      authorizationInvalidationConfirmed: true
    })
  })

  it("does not confirm completion for a different live root or regressed epoch", async () => {
    const { restored } = savedCompletion()
    expect(
      await readSliceWalletRecoveryCompletion({
        account,
        accountIndex: 0,
        readAuthorizationEpoch: async () => 2,
        readRootPublicKey: async () =>
          parseSliceWalletUncompressedPublicKey(originalKey),
        session: restored
      })
    ).toEqual({
      completed: false,
      authorizationInvalidationConfirmed: false
    })
  })

  it("does not borrow another account checkpoint or a legacy verified phase", async () => {
    const { restored } = savedCompletion()
    const readRootPublicKey = async () => {
      throw new Error("Unexpected root read")
    }
    const readAuthorizationEpoch = async () => {
      throw new Error("Unexpected epoch read")
    }
    expect(
      await readSliceWalletRecoveryCompletion({
        account: sibling,
        accountIndex: 0,
        readRootPublicKey,
        readAuthorizationEpoch,
        session: restored
      })
    ).toEqual({
      completed: false,
      authorizationInvalidationConfirmed: false
    })
    expect(
      await readSliceWalletRecoveryCompletion({
        account,
        accountIndex: 0,
        readRootPublicKey,
        readAuthorizationEpoch,
        session: {
          ...session,
          accounts: [
            {
              account,
              accountIndex: 0,
              phase: "verified",
              proposal: session.accounts[0]?.proposal ?? null
            }
          ]
        }
      })
    ).toEqual({
      completed: false,
      authorizationInvalidationConfirmed: false
    })
    expect(
      restoreSliceWalletPendingRecovery({
        account: sibling,
        accountIndex: 0,
        session
      })
    ).toBeNull()
  })

  it("keeps confirmation unresolved when a live root read fails", async () => {
    const { restored } = savedCompletion()
    await expect(
      readSliceWalletRecoveryCompletion({
        account,
        accountIndex: 0,
        readAuthorizationEpoch: async () => 3,
        readRootPublicKey: async () => {
          throw new Error("RPC unavailable")
        },
        session: restored
      })
    ).rejects.toThrow("RPC unavailable")
    expect(restored.accounts[0]?.phase).toBe("verified")
  })

  it("binds the checkpoint to its original chain and validates persisted evidence", () => {
    const { storage, restored } = savedCompletion()
    expect(() =>
      loadSliceWalletRecoverySession({
        chainId: 1,
        credentialIdHash: session.credentialIdHash,
        credentialPublicKey: session.credentialPublicKey,
        recoverySignerAddress: session.recoverySignerAddress,
        storage
      })
    ).toThrow("another bundle")
    for (const invalidatedEpoch of [-1, 0, 1.5]) {
      expect(
        parseSliceWalletRecoverySession(
          JSON.stringify({
            ...restored,
            accounts: [{ ...restored.accounts[0], invalidatedEpoch }]
          })
        )
      ).toBeNull()
    }
    expect(
      parseSliceWalletRecoverySession(
        JSON.stringify({
          ...restored,
          accounts: [{ ...restored.accounts[0], verifiedRootPublicKey: "0x04" }]
        })
      )
    ).toBeNull()
    expect(() =>
      recordSliceWalletRecoveryCompletion({
        account: sibling,
        accountIndex: 0,
        credential: idCredential,
        session,
        storage
      })
    ).toThrow("does not match")
  })
})
