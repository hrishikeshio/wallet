import { describe, expect, it } from "bun:test"
import { toHex } from "viem"
import type { SliceWalletRecoveryGuardians } from "../protocol/index"
import {
  getKernelPermissionNonceKey,
  sliceWalletKernelV4Ep09R1DeploymentProfileId
} from "../protocol/kernel"
import { testOwnerKey } from "../protocol/test/testOwnerKey"
import { getSliceWalletRecoveryNonceKey } from "../recovery"
import { getSliceWalletRecoveryRequestOperations } from "../recoveryRequest"
import { serializeSliceWalletReplayableUserOperation } from "../rotation/serialization"
import type {
  SliceWalletRecoverySession,
  SliceWalletRecoverySessionRequest,
  SliceWalletRecoverySiblingPhase
} from "../types/recoveryRuntime"
import {
  checkpointSliceWalletRecoveryRequest,
  loadSliceWalletRecoverySession,
  parseSliceWalletRecoverySession,
  retryExpiredRegistryChallenge,
  saveSliceWalletRecoverySession,
  sliceWalletRecoverySessionStorageKey
} from "./session"

const credentialIdHash = `0x${"11".repeat(32)}` as const
const credentialPublicKey = testOwnerKey(`0x04${"22".repeat(64)}`)
const guardianAddress = "0x2222222222222222222222222222222222222222" as const
const account = "0x1111111111111111111111111111111111111111" as const
const permissionId = "0x12345678" as const
const phases: readonly SliceWalletRecoverySiblingPhase[] = [
  "requested",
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
  credentialPublicKey: testOwnerKey(`0x04${"55".repeat(64)}`),
  rootSalt: `0x${"5a".repeat(32)}`
} as const

/** A request as the runtime journals it: both operations, unsigned. */
const createRequest = (
  replacement: {
    credentialIdHash: `0x${string}`
    publicKey: `0x${string}`
    salt: `0x${string}`
  } = {
    credentialIdHash: temporaryCredential.credentialIdHash,
    publicKey: temporaryCredential.credentialPublicKey,
    salt: temporaryCredential.rootSalt
  },
  {
    chainIds = [1, 8453],
    permissionId: id = permissionId,
    requestKey = 0x51c3n
  }: {
    chainIds?: readonly number[]
    permissionId?: `0x${string}`
    requestKey?: bigint
  } = {}
): SliceWalletRecoverySessionRequest => {
  // Built as the runtime builds them, from the request alone.
  const { creation, execution, proposal } =
    getSliceWalletRecoveryRequestOperations({
      account,
      accountIndex: 0,
      chainIds,
      configuration: `0x${"c0".repeat(32)}`,
      factoryVersion: sliceWalletKernelV4Ep09R1DeploymentProfileId,
      finalizer: guardianAddress,
      nonce:
        getSliceWalletRecoveryNonceKey({ permissionId: id, requestKey }) << 64n,
      permissionId: id,
      replacement
    })
  return {
    chainIds: creation.chainIds,
    creation: serializeSliceWalletReplayableUserOperation(
      creation.userOperation
    ),
    execution: serializeSliceWalletReplayableUserOperation(
      execution.userOperation
    ),
    proposal: {
      callData: proposal.callData,
      nonce: proposal.nonce.toString(),
      permissionId: id
    }
  }
}

const createSession = (phase = phases[0]): SliceWalletRecoverySession => ({
  accounts: [
    {
      account,
      accountIndex: 0,
      phase,
      ...(phase === "verified" ? {} : { requests: [createRequest()] }),
      temporaryCredential,
      ...(phase === "verified"
        ? {
            verifiedChainIds: [1, 8453],
            verifiedRootPublicKey: temporaryCredential.credentialPublicKey
          }
        : {})
    }
  ],
  // Ethereum, where sign-ins are recorded, then Base.
  chainIds: [1, 8453],
  credentialIdHash,
  credentialPublicKey,
  guardianAddress,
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
      ).not.toContain("recoverySeed")
      expect(
        loadSliceWalletRecoverySession({
          account,
          chainIds: session.chainIds,
          credential: { credentialIdHash, publicKey: credentialPublicKey },
          guardianAddress,
          storage
        })
      ).toEqual(session)
    }
  })

  it("refuses a session whose recovery passkey has no whole root salt", () => {
    const [entry] = createSession().accounts
    if (entry === undefined) throw new Error("Expected an account.")
    const { rootSalt: _rootSalt, ...unsalted } = temporaryCredential
    for (const credential of [
      unsalted,
      { ...temporaryCredential, rootSalt: `0x${"5a".repeat(31)}` }
    ])
      expect(
        parseSliceWalletRecoverySession(
          JSON.stringify({
            ...createSession(),
            accounts: [{ ...entry, temporaryCredential: credential }]
          })
        )
      ).toBeNull()
  })

  it("refuses a session from another recovery key", () => {
    const serialized = JSON.stringify(createSession())
    const storage = createStorage(serialized)
    expect(() =>
      loadSliceWalletRecoverySession({
        account,
        chainIds: [1, 8453],
        credential: {
          credentialIdHash: `0x${"99".repeat(32)}`,
          publicKey: credentialPublicKey
        },
        guardianAddress,
        storage
      })
    ).toThrow("another recovery")
  })

  it("refuses a session re-unlocked with a different recovery signer", () => {
    const session = createSession()
    const storage = createStorage(JSON.stringify(session))
    expect(() =>
      loadSliceWalletRecoverySession({
        account,
        chainIds: session.chainIds,
        credential: { credentialIdHash, publicKey: credentialPublicKey },
        guardianAddress: "0x3333333333333333333333333333333333333333",
        storage
      })
    ).toThrow("another recovery")
  })

  it("reissues an expired registry challenge once while resuming registration", async () => {
    const session = createSession("rotation_executed")
    const storage = createStorage(JSON.stringify(session))
    expect(
      loadSliceWalletRecoverySession({
        account,
        chainIds: session.chainIds,
        credential: { credentialIdHash, publicKey: credentialPublicKey },
        guardianAddress,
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

  it("rejects a request whose operations aren't the recovery's", () => {
    const [entry] = createSession().accounts
    const request = createRequest()
    const otherAccount = "0x3333333333333333333333333333333333333333"
    const request0 = BigInt(request.creation.nonce ?? "0x0")
    /** The same operations moved to `nonce` and the one after it. */
    const onKey = (nonce: bigint) => ({
      ...request,
      creation: { ...request.creation, nonce: toHex(nonce) },
      execution: { ...request.execution, nonce: toHex(nonce + 1n) },
      proposal: { ...request.proposal, nonce: (nonce + 1n).toString() }
    })
    for (const broken of [
      // The execution isn't the proposal the creation records.
      { ...request, proposal: { ...request.proposal, callData: "0x1234" } },
      { ...request, proposal: { ...request.proposal, nonce: "7" } },
      // Another account's operation.
      { ...request, execution: { ...request.execution, sender: otherAccount } },
      // The creation isn't just before the execution.
      { ...request, creation: request.execution },
      // Not on a key of the request's own: the permission's change key.
      onKey(
        getKernelPermissionNonceKey({ permissionId, replayable: true }) << 64n
      ),
      // Its key isn't new: the proposal would start past sequence 0.
      onKey(request0 + 1n),
      // Another permission's key.
      onKey(
        getSliceWalletRecoveryNonceKey({
          permissionId: "0x12345679",
          requestKey: 0x51c3n
        }) << 64n
      ),
      // Not an operation at all.
      { ...request, creation: { callData: "0x" } }
    ])
      expect(
        parseSliceWalletRecoverySession(
          JSON.stringify({
            ...createSession(),
            accounts: [{ ...entry, requests: [broken] }]
          })
        )
      ).toBeNull()
  })

  it("keeps one request per permission id", () => {
    const [entry] = createSession().accounts
    const parse = (requests: readonly SliceWalletRecoverySessionRequest[]) =>
      parseSliceWalletRecoverySession(
        JSON.stringify({
          ...createSession(),
          accounts: [{ ...entry, requests }]
        })
      )
    // Every chain holding the id takes the same approvals: one entry.
    expect(
      parse([createRequest(undefined, { chainIds: [1, 8453] })])
    ).not.toBeNull()
    expect(
      parse([
        createRequest(undefined, { chainIds: [1] }),
        createRequest(undefined, { chainIds: [8453] })
      ])
    ).toBeNull()
    // Never two requests: another key, or another passkey.
    expect(
      parse([
        createRequest(undefined, { chainIds: [1] }),
        createRequest(undefined, { chainIds: [8453], requestKey: 0x51c4n })
      ])
    ).toBeNull()
    expect(
      parse([
        createRequest(undefined, { chainIds: [1] }),
        createRequest(
          {
            credentialIdHash: `0x${"66".repeat(32)}`,
            publicKey: testOwnerKey(`0x04${"77".repeat(64)}`),
            salt: temporaryCredential.rootSalt
          },
          { chainIds: [8453] }
        )
      ])
    ).toBeNull()
  })

  it("keeps a request exactly while the account isn't verified, on any number of chains", () => {
    const [entry] = createSession().accounts
    const [verified] = createSession("verified").accounts
    for (const accounts of [
      // Serialized without the field: an unverified account with no request.
      [{ ...entry, requests: undefined }],
      [{ ...entry, requests: [] }],
      [{ ...verified, requests: [createRequest()] }]
    ])
      expect(
        parseSliceWalletRecoverySession(
          JSON.stringify({ ...createSession(), accounts })
        )
      ).toBeNull()
    for (const chainIds of [
      [],
      [1, 1],
      [0],
      Array.from({ length: 17 }, (_, index) => index + 1)
    ])
      expect(
        parseSliceWalletRecoverySession(
          JSON.stringify({ ...createSession("verified"), chainIds })
        )
      ).toBeNull()
    expect(
      parseSliceWalletRecoverySession(
        JSON.stringify({
          ...createSession("verified"),
          chainIds: [1, 10, 8453, 42161]
        })
      )
    ).not.toBeNull()
  })

  it("takes a request for each chain the recovery runs on, and one proposal per permission id", () => {
    const withRequests = (
      requests: readonly SliceWalletRecoverySessionRequest[]
    ) =>
      parseSliceWalletRecoverySession(
        JSON.stringify({
          ...createSession(),
          accounts: [{ ...createSession().accounts[0], requests }]
        })
      )
    // A chain the recovery was left out of has no request.
    expect(
      withRequests([createRequest(undefined, { chainIds: [8453] })])
    ).not.toBeNull()
    // Chains that hold the guardians under another id of their permission
    // run a request of their own: another key, another proposal.
    expect(
      withRequests([
        createRequest(undefined, { chainIds: [1] }),
        createRequest(undefined, {
          chainIds: [8453],
          permissionId: "0x9abcdef0",
          requestKey: 0x77n
        })
      ])
    ).not.toBeNull()
    // The same id on another key is another recovery, not this one's.
    expect(
      withRequests([
        createRequest(undefined, { chainIds: [1] }),
        createRequest(undefined, { chainIds: [8453], requestKey: 0x77n })
      ])
    ).toBeNull()
    // No chain twice, and none the session doesn't name.
    expect(
      withRequests([
        createRequest(undefined, { chainIds: [1] }),
        createRequest(undefined, { chainIds: [1] })
      ])
    ).toBeNull()
    expect(
      withRequests([createRequest(undefined, { chainIds: [10] })])
    ).toBeNull()
  })

  it("names a wallet's recovery by its guardians and its one account, never by a passkey", () => {
    const recoveryGuardians = {
      guardians: [
        { address: guardianAddress, weight: 1 },
        { address: "0x3333333333333333333333333333333333333333", weight: 1 }
      ],
      threshold: 2
    } as const
    const {
      credentialIdHash: _hash,
      credentialPublicKey: _key,
      ...rest
    } = createSession()
    const bare = { ...rest, recoveryGuardians, signer: "wallet" as const }
    const storage = createStorage(JSON.stringify(bare))
    const load = (
      target: `0x${string}`,
      guardians: SliceWalletRecoveryGuardians = recoveryGuardians
    ) =>
      loadSliceWalletRecoverySession({
        account: target,
        chainIds: bare.chainIds,
        credential: null,
        guardianAddress,
        recoveryGuardians: guardians,
        storage
      })
    expect(load(account)).toEqual(bare)
    // Another account, or the same one with other guardians, is another
    // recovery.
    expect(() => load("0x4444444444444444444444444444444444444444")).toThrow(
      "another recovery"
    )
    expect(() => load(account, { ...recoveryGuardians, threshold: 1 })).toThrow(
      "another recovery"
    )
    // A wallet's session carries its guardians and no passkey; a key's the
    // passkey and no guardians.
    for (const session of [
      { ...bare, credentialIdHash, credentialPublicKey },
      { ...rest, signer: "wallet" },
      { ...createSession(), recoveryGuardians }
    ])
      expect(
        parseSliceWalletRecoverySession(JSON.stringify(session))
      ).toBeNull()
  })

  it("journals one request per account, a new passkey's replacing the last", () => {
    const storage = createStorage()
    const first = checkpointSliceWalletRecoveryRequest({
      account,
      accountIndex: 0,
      credential: temporaryCredential,
      requests: [createRequest()],
      session: { ...createSession(), accounts: [] },
      storage
    })
    expect(first.accounts).toHaveLength(1)
    expect(first.accounts[0]?.phase).toBe("requested")
    const sibling = checkpointSliceWalletRecoveryRequest({
      account: "0x4444444444444444444444444444444444444444",
      accountIndex: 1,
      credential: temporaryCredential,
      requests: [
        {
          ...createRequest(),
          creation: {
            ...createRequest().creation,
            sender: "0x4444444444444444444444444444444444444444"
          },
          execution: {
            ...createRequest().execution,
            sender: "0x4444444444444444444444444444444444444444"
          }
        }
      ],
      session: first,
      storage
    })
    const replacement = {
      credentialIdHash: `0x${"77".repeat(32)}`,
      publicKey: testOwnerKey(`0x04${"88".repeat(64)}`),
      salt: `0x${"6b".repeat(32)}`
    } as const
    const replaced = checkpointSliceWalletRecoveryRequest({
      account,
      accountIndex: 0,
      credential: {
        credentialId: "another-passkey",
        credentialIdHash: replacement.credentialIdHash,
        credentialPublicKey: replacement.publicKey,
        rootSalt: replacement.salt
      },
      requests: [createRequest(replacement)],
      session: sibling,
      storage
    })
    expect(replaced.accounts.map(({ accountIndex }) => accountIndex)).toEqual([
      0, 1
    ])
    expect(replaced.accounts[0]?.temporaryCredential.credentialId).toBe(
      "another-passkey"
    )
    expect(replaced.accounts[0]?.requests?.[0]).toEqual(
      createRequest(replacement)
    )
    expect(
      parseSliceWalletRecoverySession(
        storage.getItem(sliceWalletRecoverySessionStorageKey)
      )
    ).toEqual(replaced)
    expect(() =>
      checkpointSliceWalletRecoveryRequest({
        account: "0x5555555555555555555555555555555555555555",
        accountIndex: 0,
        credential: temporaryCredential,
        requests: [createRequest()],
        session: replaced,
        storage
      })
    ).toThrow("belongs to another account")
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
      [{ ...account, verifiedRootPublicKey: credentialPublicKey }],
      // The chains a verified recovery ran on, among the session's.
      [{ ...verified, verifiedChainIds: undefined }],
      [{ ...verified, verifiedChainIds: [] }],
      [{ ...verified, verifiedChainIds: [10] }],
      [{ ...account, verifiedChainIds: [1] }]
    ]) {
      expect(
        parseSliceWalletRecoverySession(
          JSON.stringify({ ...createSession(), accounts })
        )
      ).toBeNull()
    }
  })
})
