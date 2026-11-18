import { describe, expect, it } from "bun:test"
import { getAddress, toHex } from "viem"
import { privateKeyToAccount } from "viem/accounts"
import { getSliceWalletRecoveryNonceKey } from "./recovery"
import { openSliceWalletRecoveryCollection } from "./recoveryCollection"
import { signSliceWalletRecoveryApproval } from "./recoveryRequest"
import type { SliceWalletRecoveryRequest } from "./types/recoveryRequest"

const alice = privateKeyToAccount(toHex(0xa11cen, { size: 32 }))
const bob = privateKeyToAccount(toHex(0xb0bn, { size: 32 }))
const carol = privateKeyToAccount(toHex(0xc0cn, { size: 32 }))
const permissionId = "0x5ec0e7ed" as const
const threeOfThree = {
  guardians: [alice, bob, carol].map(({ address }) => ({ address, weight: 1 })),
  threshold: 3
}
const request: SliceWalletRecoveryRequest = {
  account: getAddress("0x000000000000000000000000000000000000acc0"),
  accountIndex: 0,
  chainIds: [1, 8453],
  configuration: `0x${"c0".repeat(32)}`,
  factoryVersion: "slice-kernel-v4-ep09-r1",
  finalizer: alice.address,
  nonce:
    getSliceWalletRecoveryNonceKey({ permissionId, requestKey: 0x51c3n }) <<
    64n,
  permissionId,
  replacement: {
    credentialIdHash: `0x${"11".repeat(32)}`,
    publicKey: `0x04${"22".repeat(64)}`,
    salt: `0x${"5a".repeat(32)}`
  }
}
const approve = (signer: typeof bob) =>
  signSliceWalletRecoveryApproval({
    guardian: signer.address,
    request,
    signTypedData: (typedData) => signer.signTypedData(typedData)
  })

const memoryStorage = () => {
  const values = new Map<string, string>()
  return {
    getItem: (key: string) => values.get(key) ?? null,
    removeItem: (key: string) => values.delete(key),
    setItem: (key: string, value: string) => values.set(key, value),
    values
  }
}

describe("collecting approvals", () => {
  it("keeps each guardian's code across reloads, once", async () => {
    const storage = memoryStorage()
    const open = () =>
      openSliceWalletRecoveryCollection({
        recoveryGuardians: threeOfThree,
        request,
        storage: storage
      })
    const collection = await open()
    expect(collection.tally()).toMatchObject({ complete: false, missing: 2 })
    const bobs = await approve(bob)
    await collection.add(bobs)
    await expect(collection.add(bobs)).rejects.toThrow("already here")
    // A reload: the code is still there, checked again.
    const reloaded = await open()
    expect(reloaded.approvals().map(({ guardian }) => guardian)).toEqual([
      bob.address
    ])
    await reloaded.add(await approve(carol))
    expect(reloaded.tally()).toMatchObject({ complete: true, missing: 0 })
    reloaded.remove(carol.address)
    expect((await open()).tally().missing).toBe(1)
    reloaded.clear()
    expect(storage.values.size).toBe(0)
  })

  it("drops a saved code that no longer checks out", async () => {
    const storage = memoryStorage()
    const first = await openSliceWalletRecoveryCollection({
      recoveryGuardians: threeOfThree,
      request,
      storage: storage
    })
    await first.add(await approve(bob))
    // Bob is no longer a guardian: his code is dropped when read.
    const later = await openSliceWalletRecoveryCollection({
      recoveryGuardians: {
        guardians: [alice, carol].map(({ address }) => ({
          address,
          weight: 1
        })),
        threshold: 2
      },
      request,
      storage: storage
    })
    expect(later.approvals()).toEqual([])
  })
})
