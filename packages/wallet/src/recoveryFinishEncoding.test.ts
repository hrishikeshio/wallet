import { describe, expect, it } from "bun:test"
import {
  bytesToHex,
  concat,
  getAddress,
  hexToBytes,
  keccak256,
  slice
} from "viem"
import { encodeKernelPermissionSignature } from "./protocol/kernel"
import { getSliceWalletRecoveryNonceKey } from "./recovery"
import {
  decodeSliceWalletRecoveryFinishes,
  encodeSliceWalletRecoveryFinishes
} from "./recoveryFinishBundle"
import {
  encodeSliceWalletRecoveryFinish,
  readSliceWalletRecoveryFinish
} from "./recoveryFinishEncoding"
import {
  decodeSliceWalletRecoveryFinish,
  getSliceWalletRecoveryFinishOperation
} from "./recoveryRequest"
import type { SliceWalletRecoveryFinish } from "./types"

const finish: SliceWalletRecoveryFinish = {
  account: getAddress("0x000000000000000000000000000000000000acc0"),
  chainIds: [1, 10, 8453, 42161],
  factoryVersion: "slice-kernel-v4-ep09-r1",
  permissionId: "0x5ec0e7ed",
  nonce: (getSliceWalletRecoveryNonceKey("0x5ec0e7ed") << 64n) | 5n,
  replacement: {
    credentialIdHash: `0x${"11".repeat(32)}`,
    publicKey: `0x04${"22".repeat(64)}`
  },
  signature: encodeKernelPermissionSignature({
    policySignatures: ["0x", "0x"],
    signerSignature: `0x${"ab".repeat(65)}`
  })
}

const withCheck = (body: Uint8Array) => {
  const hex = bytesToHex(body)
  return `SLF2-${Buffer.from(hexToBytes(concat([hex, slice(keccak256(hex), 0, 4)]))).toString("base64url")}`
}

describe("compact recovery finishes", () => {
  it("carries independent nonces and signatures in one resumable finish", () => {
    const finishes = [
      { ...finish, chainIds: [1, 10] },
      {
        ...finish,
        chainIds: [8453, 42161],
        nonce: finish.nonce + 4n,
        signature: `0x${"cd".repeat(140)}` as const
      }
    ]
    const fragment = encodeSliceWalletRecoveryFinishes(finishes)
    expect(decodeSliceWalletRecoveryFinishes(fragment)).toEqual(finishes)
    expect(
      decodeSliceWalletRecoveryFinishes(fragment).map(
        getSliceWalletRecoveryFinishOperation
      )
    ).toEqual(finishes.map(getSliceWalletRecoveryFinishOperation))
    expect(
      decodeSliceWalletRecoveryFinishes(
        encodeSliceWalletRecoveryFinishes([finish])
      )
    ).toEqual([finish])
  })

  it("refuses overlapping networks, mixed roots and noncanonical bundles", () => {
    const left = { ...finish, chainIds: [1] }
    const right = { ...finish, chainIds: [8453], nonce: finish.nonce + 2n }
    for (const other of [
      left,
      {
        ...right,
        account: getAddress("0x000000000000000000000000000000000000baad")
      },
      {
        ...right,
        replacement: {
          ...finish.replacement,
          credentialIdHash: `0x${"33".repeat(32)}` as const
        }
      }
    ])
      expect(() => encodeSliceWalletRecoveryFinishes([left, other])).toThrow()
    const encoded = encodeSliceWalletRecoveryFinish(left)
    for (const text of [
      `SLFB-${encoded}`,
      `SLFB-${encoded}.${encoded}`,
      `SLFB-${encoded}.`,
      "x".repeat(150001)
    ])
      expect(() => decodeSliceWalletRecoveryFinishes(text)).toThrow()
    expect(() => encodeSliceWalletRecoveryFinishes([])).toThrow()
  })

  it("removes ABI padding overhead without changing the exact signed operation", () => {
    const fragment = encodeSliceWalletRecoveryFinish(finish)
    expect(fragment.startsWith("SLF2-")).toBe(true)
    expect(fragment.length).toBe(344)
    expect(decodeSliceWalletRecoveryFinish(`#${fragment}`)).toEqual(finish)
    expect(
      getSliceWalletRecoveryFinishOperation(
        decodeSliceWalletRecoveryFinish(fragment)
      )
    ).toEqual(getSliceWalletRecoveryFinishOperation(finish))
  })

  it("preserves arbitrary signature bytes at raw and zero-run boundaries", () => {
    for (const length of [1, 2, 127, 128, 129, 255, 4096]) {
      for (const bytes of [
        new Uint8Array(length),
        new Uint8Array(length).fill(0xab),
        Uint8Array.from({ length }, (_, index) => index % 251),
        Uint8Array.from({ length }, (_, index) => (index % 3 === 0 ? 0 : 0xab))
      ]) {
        const candidate = { ...finish, signature: bytesToHex(bytes) }
        expect(
          decodeSliceWalletRecoveryFinish(
            encodeSliceWalletRecoveryFinish(candidate)
          )
        ).toEqual(candidate)
      }
    }
  })

  it("packs large chain identifiers and the full nonce sequence losslessly", () => {
    const candidate = {
      ...finish,
      chainIds: [1, Number.MAX_SAFE_INTEGER],
      nonce:
        (getSliceWalletRecoveryNonceKey(finish.permissionId) << 64n) |
        0xffffffffffffffffn
    }
    expect(
      readSliceWalletRecoveryFinish(encodeSliceWalletRecoveryFinish(candidate))
    ).toEqual(candidate)
    // The public decoder separately refuses chains without a deployment profile.
    expect(() =>
      decodeSliceWalletRecoveryFinish(
        encodeSliceWalletRecoveryFinish(candidate)
      )
    ).toThrow()
  })

  it("refuses damage, oversized input, trailing data and oversized decompression", () => {
    const fragment = encodeSliceWalletRecoveryFinish(finish)
    const body = Buffer.from(fragment.slice(5), "base64url").subarray(0, -4)
    const damaged = Uint8Array.from(body)
    damaged[30] = (damaged[30] ?? 0) ^ 1
    const bytes = Buffer.from(fragment.slice(5), "base64url")
    const sparse = encodeSliceWalletRecoveryFinish({
      ...finish,
      signature: `0x${"00".repeat(4096)}`
    })
    const sparseBody = Uint8Array.from(
      Buffer.from(sparse.slice(5), "base64url").subarray(0, -4)
    )
    // Thirty-two 128-byte zero runs; the five-byte signature header precedes them.
    const header = sparseBody.length - 32 - 5
    sparseBody[header + 1] = 0x10
    sparseBody[header + 2] = 0x01 // 4097 decoded bytes, rejected before allocation.
    for (const input of [
      fragment.slice(0, -6),
      `SLF2-${Buffer.from(concat([bytesToHex(damaged), bytesToHex(bytes.subarray(-4))]).slice(2), "hex").toString("base64url")}`,
      withCheck(Uint8Array.from([...body, 0])),
      withCheck(sparseBody),
      "a".repeat(16_385)
    ])
      expect(() => decodeSliceWalletRecoveryFinish(input)).toThrow(
        "This finish link is damaged."
      )
  })
})
