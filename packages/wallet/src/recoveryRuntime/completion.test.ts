import { describe, expect, it } from "bun:test"
import type { Address, Hex } from "viem"
import { sliceWalletKernelV4Ep09R1DeploymentProfileId } from "../protocol/kernel"
import { getSliceWalletOwnerId } from "../protocol/ownerKey"
import { testOwnerKey } from "../protocol/test/testOwnerKey"
import { getSliceWalletRecoveryNonceKey } from "../recovery"
import { getSliceWalletRecoveryRequestOperations } from "../recoveryRequest"
import { serializeSliceWalletReplayableUserOperation } from "../rotation/serialization"
import type {
  SliceWalletRecoverySession,
  SliceWalletRecoverySessionRequest
} from "../types/recoveryRuntime"
import {
  readSliceWalletRecoveryCompletion,
  recordSliceWalletRecoveryCompletion
} from "./completion"
import { restoreSliceWalletPendingRecovery } from "./runtime"
import {
  checkpointSliceWalletRecoveryRequest,
  loadSliceWalletRecoverySession,
  parseSliceWalletRecoverySession,
  sliceWalletRecoverySessionStorageKey
} from "./session"

const account = "0x1111111111111111111111111111111111111111" as const
const sibling = "0x2222222222222222222222222222222222222222" as const
const originalKey = testOwnerKey(`0x04${"11".repeat(64)}`)
const idCredential = {
  credentialId: "id-root-passkey",
  credentialIdHash: `0x${"66".repeat(32)}` as const,
  credentialPublicKey: testOwnerKey(`0x04${"77".repeat(64)}`)
}
const localCredential = {
  credentialId: "local-root-passkey",
  credentialIdHash: `0x${"44".repeat(32)}`,
  credentialPublicKey: testOwnerKey(`0x04${"55".repeat(64)}`),
  rootSalt: `0x${"5a".repeat(32)}`
} as const
const siblingCredential = {
  credentialId: "sibling-root-passkey",
  credentialIdHash: `0x${"bb".repeat(32)}`,
  credentialPublicKey: testOwnerKey(`0x04${"cc".repeat(64)}`),
  rootSalt: `0x${"6b".repeat(32)}`
} as const
/** The root as a chain reads it, its owners `publicKeys`' ids. */
const rootOf = (...publicKeys: Hex[]) => ({
  owners: publicKeys.map(getSliceWalletOwnerId)
})
/** A request as the runtime journals it, for `owner`'s replacement. */
const createRequest = (
  owner: Address,
  replacement: {
    credentialIdHash: Hex
    credentialPublicKey: Hex
    rootSalt: Hex
  }
): SliceWalletRecoverySessionRequest => {
  // Built as the runtime builds them, from the request alone.
  const { creation, execution, proposal } =
    getSliceWalletRecoveryRequestOperations({
      account: owner,
      accountIndex: 0,
      chainIds: [1, 8453],
      configuration: `0x${"c0".repeat(32)}`,
      factoryVersion: sliceWalletKernelV4Ep09R1DeploymentProfileId,
      finalizer: sibling,
      nonce:
        getSliceWalletRecoveryNonceKey({
          permissionId: "0x12345678",
          requestKey: 0x51c3n
        }) << 64n,
      permissionId: "0x12345678",
      replacement: {
        credentialIdHash: replacement.credentialIdHash,
        publicKey: replacement.credentialPublicKey,
        salt: replacement.rootSalt
      }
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
      permissionId: "0x12345678"
    }
  }
}
const session: SliceWalletRecoverySession = {
  accounts: [
    {
      account,
      accountIndex: 0,
      invalidatedEpoch: 3,
      phase: "rotation_executed",
      requests: [createRequest(account, localCredential)],
      temporaryCredential: localCredential
    },
    {
      account: sibling,
      accountIndex: 1,
      phase: "rotation_proposed",
      requests: [createRequest(sibling, siblingCredential)],
      temporaryCredential: siblingCredential
    }
  ],
  // Ethereum, where sign-ins are recorded, then Base for the wallet.
  chainIds: [1, 8453],
  credentialIdHash: `0x${"22".repeat(32)}`,
  credentialPublicKey: originalKey,
  guardianAddress: "0x3333333333333333333333333333333333333333",
  idCredential: null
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
    chainIds: session.chainIds,
    credential: idCredential,
    session,
    storage
  })
  const restored = loadSliceWalletRecoverySession({
    account,
    chainIds: session.chainIds,
    credential: {
      credentialIdHash: session.credentialIdHash as Hex,
      publicKey: session.credentialPublicKey as Hex
    },
    guardianAddress: session.guardianAddress,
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
    readRoots: async () =>
      session.chainIds.map(() => rootOf(idCredential.credentialPublicKey)),
    session: restored
  })

describe("verified recovery completion", () => {
  it("starts another recovery with its new passkey while preserving a sibling request's key", async () => {
    const { storage, restored } = savedCompletion()
    const credential = {
      credentialId: "new-local-root-passkey",
      credentialIdHash: `0x${"99".repeat(32)}` as const,
      credentialPublicKey: testOwnerKey(`0x04${"aa".repeat(64)}`),
      rootSalt: `0x${"7c".repeat(32)}` as const
    }
    const request = createRequest(account, credential)
    const next = checkpointSliceWalletRecoveryRequest({
      account,
      accountIndex: 0,
      credential,
      requests: [request],
      session: restored,
      storage
    })
    expect(next.accounts[0]).toEqual({
      account,
      accountIndex: 0,
      // Another passkey starts the account's recovery over.
      phase: "requested",
      requests: [request],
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
    ).toBe(siblingCredential.credentialPublicKey)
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
        readRoots: async () => {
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
      temporaryCredential: localCredential,
      verifiedChainIds: session.chainIds,
      verifiedRootPublicKey: idCredential.credentialPublicKey
    })
    expect(restored.accounts[1]).toEqual(session.accounts[1])
    expect(storage.getItem(sliceWalletRecoverySessionStorageKey)).not.toContain(
      "recoverySeed"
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

  it("asks each chain about the verified passkey, and completes beside other owners", async () => {
    const { restored } = savedCompletion()
    const asked: (readonly Address[])[] = []
    expect(
      await readSliceWalletRecoveryCompletion({
        account,
        accountIndex: 0,
        readAuthorizationEpoch: async () => 3,
        // A passkey added since is an owner too: the recovery still holds.
        readRoots: async (owners) => {
          asked.push(owners)
          return [
            rootOf(idCredential.credentialPublicKey, originalKey),
            rootOf(idCredential.credentialPublicKey)
          ]
        },
        session: restored
      })
    ).toEqual({
      completed: true,
      authorizationInvalidationConfirmed: true
    })
    expect(asked).toEqual([
      [getSliceWalletOwnerId(idCredential.credentialPublicKey)]
    ])
  })

  it("completes only once the root moved on every chain", async () => {
    const { restored } = savedCompletion()
    expect(
      await readSliceWalletRecoveryCompletion({
        account,
        accountIndex: 0,
        readAuthorizationEpoch: async () => 3,
        // Base rotated; Ethereum, where sign-ins verify, still has the old root.
        readRoots: async () => [
          rootOf(originalKey),
          rootOf(idCredential.credentialPublicKey)
        ],
        session: restored
      })
    ).toEqual({
      completed: false,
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
        readRoots: async () => [rootOf(originalKey), rootOf(originalKey)],
        session: restored
      })
    ).toEqual({
      completed: false,
      authorizationInvalidationConfirmed: false
    })
  })

  it("does not borrow another account checkpoint", async () => {
    const { restored } = savedCompletion()
    const readRoots = async () => {
      throw new Error("Unexpected root read")
    }
    const readAuthorizationEpoch = async () => {
      throw new Error("Unexpected epoch read")
    }
    expect(
      await readSliceWalletRecoveryCompletion({
        account: sibling,
        accountIndex: 0,
        readRoots,
        readAuthorizationEpoch,
        session: restored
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
        readRoots: async () => {
          throw new Error("RPC unavailable")
        },
        session: restored
      })
    ).rejects.toThrow("RPC unavailable")
    expect(restored.accounts[0]?.phase).toBe("verified")
  })

  it("binds the checkpoint to its original chains and validates persisted evidence", () => {
    const { storage, restored } = savedCompletion()
    expect(() =>
      loadSliceWalletRecoverySession({
        account,
        chainIds: [8453],
        credential: {
          credentialIdHash: session.credentialIdHash as Hex,
          publicKey: session.credentialPublicKey as Hex
        },
        guardianAddress: session.guardianAddress,
        storage
      })
    ).toThrow("another recovery")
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
        chainIds: session.chainIds,
        credential: idCredential,
        session,
        storage
      })
    ).toThrow("does not match")
  })
})
