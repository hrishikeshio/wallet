import { describe, expect, it } from "bun:test"
import type {
  SliceWalletRecoverySession,
  SliceWalletRecoverySiblingPhase
} from "../types/recoveryRuntime"
import {
  checkpointSliceWalletRecoveryProposal,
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

const temporaryCredential = {
  credentialId: "temporary-recovery-credential",
  credentialIdHash: `0x${"44".repeat(32)}`,
  credentialPublicKey: `0x04${"55".repeat(64)}`
} as const

const createSession = (phase = phases[0]): SliceWalletRecoverySession => ({
  accounts: [
    {
      account: "0x1111111111111111111111111111111111111111",
      accountIndex: 0,
      phase,
      proposals:
        phase === "verified"
          ? []
          : [1, 8453].map((chainId) => ({
              callData: "0x1234",
              chainId,
              nonce: "1",
              permissionId: "0x12345678",
              submissionHash: `0x${"33".repeat(32)}`
            })),
      temporaryCredential,
      ...(phase === "verified"
        ? { verifiedRootPublicKey: temporaryCredential.credentialPublicKey }
        : {})
    }
  ],
  // Ethereum, where sign-ins are recorded, then Base.
  chainIds: [1, 8453],
  credentialIdHash,
  credentialPublicKey,
  recoverySignerAddress,
  idCredential: null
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
          chainIds: session.chainIds,
          credentialIdHash,
          credentialPublicKey,
          recoverySignerAddress,
          storage
        })
      ).toEqual(session)
    }
  })

  it("refuses a session from another recovery key", () => {
    const serialized = JSON.stringify(createSession())
    const storage = createStorage(serialized)
    expect(() =>
      loadSliceWalletRecoverySession({
        chainIds: [1, 8453],
        credentialIdHash: `0x${"99".repeat(32)}`,
        credentialPublicKey,
        recoverySignerAddress,
        storage
      })
    ).toThrow("another recovery")
  })

  it("refuses a session re-unlocked with a different recovery signer", () => {
    const session = createSession()
    const storage = createStorage(JSON.stringify(session))
    expect(() =>
      loadSliceWalletRecoverySession({
        chainIds: session.chainIds,
        credentialIdHash,
        credentialPublicKey,
        recoverySignerAddress: "0x3333333333333333333333333333333333333333",
        storage
      })
    ).toThrow("another recovery")
  })

  it("reissues an expired registry challenge once while resuming registration", async () => {
    const session = createSession("rotation_executed")
    const storage = createStorage(JSON.stringify(session))
    expect(
      loadSliceWalletRecoverySession({
        chainIds: session.chainIds,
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
          proposals: [
            {
              ...createSession().accounts[0]?.proposals[0],
              submissionHash: "0x12"
            }
          ]
        }
      ]
    }
    expect(
      parseSliceWalletRecoverySession(JSON.stringify(malformed))
    ).toBeNull()
  })

  it("refuses proposals on chains outside the recovery, twice on one chain, or on a verified account", () => {
    const [account] = createSession().accounts
    const [verified] = createSession("verified").accounts
    const proposal = account?.proposals[0]
    for (const accounts of [
      [{ ...account, proposals: [{ ...proposal, chainId: 10 }] }],
      [{ ...account, proposals: [proposal, proposal] }],
      [{ ...verified, proposals: [proposal] }]
    ])
      expect(
        parseSliceWalletRecoverySession(
          JSON.stringify({ ...createSession(), accounts })
        )
      ).toBeNull()
    for (const chainIds of [[], [1, 1], [1, 8453, 10], [0]])
      expect(
        parseSliceWalletRecoverySession(
          JSON.stringify({ ...createSession("verified"), chainIds })
        )
      ).toBeNull()
  })

  it("joins one chain's proposal to the others sent for the same passkey", () => {
    const storage = createStorage()
    const [account] = createSession().accounts
    if (account === undefined) throw new Error("Missing fixture account.")
    const proposal = (chainId: number, nonce: string) => ({
      callData: "0x1234" as const,
      chainId,
      nonce,
      permissionId: "0x12345678" as const,
      submissionHash: `0x${"33".repeat(32)}` as const
    })
    const first = checkpointSliceWalletRecoveryProposal({
      account: account.account,
      accountIndex: 0,
      credential: temporaryCredential,
      proposal: proposal(8453, "1"),
      session: { ...createSession(), accounts: [] },
      storage
    })
    const both = checkpointSliceWalletRecoveryProposal({
      account: account.account,
      accountIndex: 0,
      credential: temporaryCredential,
      proposal: proposal(1, "2"),
      session: first,
      storage
    })
    // Ordered as the recovery runs: Ethereum first.
    expect(both.accounts[0]?.proposals).toEqual([
      proposal(1, "2"),
      proposal(8453, "1")
    ])
    // Another passkey starts over.
    const other = checkpointSliceWalletRecoveryProposal({
      account: account.account,
      accountIndex: 0,
      credential: {
        ...temporaryCredential,
        credentialIdHash: `0x${"77".repeat(32)}`
      },
      proposal: proposal(1, "3"),
      session: both,
      storage
    })
    expect(other.accounts[0]?.proposals).toEqual([proposal(1, "3")])
  })

  it("rejects fields outside the current session shape", () => {
    expect(
      parseSliceWalletRecoverySession(
        JSON.stringify({ ...createSession(), version: 1 })
      )
    ).toBeNull()
  })

  it("requires each account's replacement passkey and a verified root's key", () => {
    const [account] = createSession().accounts
    const [verified] = createSession("verified").accounts
    for (const accounts of [
      [{ ...account, temporaryCredential: undefined }],
      [{ ...verified, verifiedRootPublicKey: undefined }],
      [{ ...account, verifiedRootPublicKey: credentialPublicKey }]
    ]) {
      expect(
        parseSliceWalletRecoverySession(
          JSON.stringify({ ...createSession(), accounts })
        )
      ).toBeNull()
    }
  })
})
