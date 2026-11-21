import { describe, expect, test } from "bun:test"
import { type Address, type Hex, zeroAddress } from "viem"
import { sliceWalletGrantLatestEndSec } from "../constants"
import { getSliceWalletP256SignerId } from "../p256Server"
import { getWalletPermissionId, getWalletPolicyHash } from "../policy"
import type { SliceWalletFrameSession } from "../types/frame"
import { createSliceStoreManagementPolicyDescriptor } from "./commerce"
import {
  isSliceWalletManagementEndUpdate,
  parseSliceWalletExecutionSessionDescriptor,
  serializeSliceWalletExecutionSessionDescriptor,
  sliceWalletStoreManagementDefaultLifetimeSec,
  withSliceWalletManagementEnd
} from "./session"

const account = "0x1000000000000000000000000000000000000001" as Address
const coSignerAddress = "0x2000000000000000000000000000000000000002" as Address
const day = 86_400
const startsAt = 1_800_000_000

/** A pending store-management key on Base, as the app's frame makes it. */
const managementKey = (
  publicKey: Hex = `0x04${"44".repeat(64)}`
): SliceWalletFrameSession => {
  const expiresAt = startsAt + sliceWalletStoreManagementDefaultLifetimeSec
  const policy = createSliceStoreManagementPolicyDescriptor({
    account,
    chainId: 8453,
    expiresAt,
    startsAt
  })
  const signerId = getSliceWalletP256SignerId(publicKey)
  return {
    account,
    chainId: 8453,
    coSignerAddress,
    expiresAt,
    grantKind: "management",
    permissionId: getWalletPermissionId(policy, signerId),
    policy,
    publicKey,
    signerId
  }
}

describe("a store-management key's end", () => {
  test("lasts 30 days by default", () => {
    expect(sliceWalletStoreManagementDefaultLifetimeSec).toBe(30 * day)
  })

  test.each([7, 90, 12])(
    "moves to %i days: the same key under the policy that ends then",
    (days) => {
      const key = managementKey()
      const expiresAt = startsAt + days * day
      const ended = withSliceWalletManagementEnd(key, expiresAt)
      const policy = createSliceStoreManagementPolicyDescriptor({
        account,
        chainId: 8453,
        expiresAt,
        startsAt
      })
      expect(ended).toEqual({
        ...key,
        expiresAt,
        permissionId: getWalletPermissionId(policy, key.signerId),
        policy
      })
      expect(getWalletPolicyHash(ended.policy)).toBe(
        getWalletPolicyHash(policy)
      )
      expect(ended.permissionId).not.toBe(key.permissionId)
      expect(isSliceWalletManagementEndUpdate(ended, key)).toBe(true)
    }
  )

  test("may end as late as year 9999, and no later", () => {
    const key = managementKey()
    expect(
      withSliceWalletManagementEnd(key, sliceWalletGrantLatestEndSec).expiresAt
    ).toBe(sliceWalletGrantLatestEndSec)
    expect(() =>
      withSliceWalletManagementEnd(key, sliceWalletGrantLatestEndSec + 1)
    ).toThrow("no later than year 9999")
  })

  test.each([
    ["at its start", startsAt],
    ["before its start", startsAt - 1],
    ["at a fraction of a second", startsAt + 1.5]
  ])("can't end %s", (_case, expiresAt) => {
    expect(() =>
      withSliceWalletManagementEnd(managementKey(), expiresAt)
    ).toThrow("ends after it starts")
  })

  test("is a store-management key's only", () => {
    const generic = { ...managementKey(), grantKind: "generic" as const }
    expect(() =>
      withSliceWalletManagementEnd(generic, startsAt + 7 * day)
    ).toThrow("Only a store-management key's end can be set.")
  })

  test("doesn't make another key, policy or account the offered one", () => {
    const key = managementKey()
    const ended = withSliceWalletManagementEnd(key, startsAt + 7 * day)
    // Unchanged is an update too.
    expect(isSliceWalletManagementEndUpdate(key, key)).toBe(true)
    expect(
      isSliceWalletManagementEndUpdate(
        withSliceWalletManagementEnd(
          managementKey(`0x04${"45".repeat(64)}`),
          startsAt + 7 * day
        ),
        key
      )
    ).toBe(false)
    // Nor another co-signer, which could act for the app with the key.
    expect(
      isSliceWalletManagementEndUpdate(
        {
          ...ended,
          coSignerAddress: "0x9999999999999999999999999999999999999999"
        },
        key
      )
    ).toBe(false)
    const { coSignerAddress: _omitted, ...withoutCoSigner } = ended
    expect(isSliceWalletManagementEndUpdate(withoutCoSigner, key)).toBe(false)
    // The end alone moved, never the policy's calls or start.
    const narrowed = createSliceStoreManagementPolicyDescriptor({
      account,
      chainId: 8453,
      expiresAt: ended.expiresAt,
      operations: ["removeProduct"],
      startsAt
    })
    expect(
      isSliceWalletManagementEndUpdate(
        {
          ...ended,
          permissionId: getWalletPermissionId(narrowed, key.signerId),
          policy: narrowed
        },
        key
      )
    ).toBe(false)
    expect(
      isSliceWalletManagementEndUpdate(
        { ...ended, permissionId: key.permissionId },
        key
      )
    ).toBe(false)
    expect(
      isSliceWalletManagementEndUpdate({ ...ended, chainId: 1 }, key)
    ).toBe(false)
  })
})

describe("an execution key's descriptor", () => {
  test("carries a store-management key's co-signer both ways", () => {
    const key = managementKey()
    const descriptor = serializeSliceWalletExecutionSessionDescriptor(key, "3")
    expect(descriptor).toMatchObject({
      coSignerAddress,
      enableNonce: "3",
      grantKind: "management"
    })
    expect(descriptor.checkout).toBeUndefined()
    expect(parseSliceWalletExecutionSessionDescriptor(descriptor)).toEqual(key)
  })

  test("refuses a key without Slice's co-signer, or with the zero address", () => {
    const key = managementKey()
    const { coSignerAddress: _coSignerAddress, ...withoutCoSigner } = key
    expect(() =>
      serializeSliceWalletExecutionSessionDescriptor(withoutCoSigner, "0")
    ).toThrow("needs Slice's co-signer")
    const descriptor = serializeSliceWalletExecutionSessionDescriptor(key, "0")
    expect(() =>
      parseSliceWalletExecutionSessionDescriptor({
        ...descriptor,
        coSignerAddress: zeroAddress
      })
    ).toThrow("Slice wallet predecessor descriptor is invalid.")
  })
})
