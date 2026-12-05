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
  readSliceWalletRecoveryFinish,
  recoveryFinishLinkLimit
} from "./recoveryFinishEncoding"
import {
  decodeSliceWalletRecoveryFinish,
  getSliceWalletRecoveryFinishOperation
} from "./recoveryRequest"
import { recoveryFinishSignatureLimit } from "./recoverySignatureEncoding"
import type { SliceWalletRecoveryFinish } from "./types"

const finish: SliceWalletRecoveryFinish = {
  account: getAddress("0x000000000000000000000000000000000000acc0"),
  chainIds: [1, 10, 8453, 42161],
  factoryVersion: "slice-kernel-v4-ep09-r1",
  permissionId: "0x5ec0e7ed",
  nonce:
    (getSliceWalletRecoveryNonceKey({
      permissionId: "0x5ec0e7ed",
      requestKey: 0xbeefn
    }) <<
      64n) |
    1n,
  replacement: {
    credentialIdHash: `0x${"11".repeat(32)}`,
    // An owner's key: a passkey's, then a leanSPHINCS key.
    publicKey: `0x04${"22".repeat(64)}${"33".repeat(32)}`,
    salt: `0x${"5a".repeat(32)}`
  },
  signature: encodeKernelPermissionSignature({
    policySignatures: ["0x", "0x"],
    signerSignature: `0x${"ab".repeat(65)}`
  })
}

const withCheck = (body: Uint8Array) => {
  const hex = bytesToHex(body)
  return `SLF3-${Buffer.from(hexToBytes(concat([hex, slice(keccak256(hex), 0, 4)]))).toString("base64url")}`
}

describe("compact recovery finishes", () => {
  it("carries each guardian epoch's signature of the one execution in one resumable finish", () => {
    const finishes = [
      { ...finish, chainIds: [1, 10] },
      {
        ...finish,
        chainIds: [8453, 42161],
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

  it("carries a request for each permission id the chains hold, each rebuilt on its own", () => {
    // Base and Arbitrum hold the guardians under another generation of
    // their permission: another id, so a request, key and signature of its
    // own. Arbitrum's signer stands at another epoch too.
    const otherId = "0x5ec0e7ee" as const
    const otherNonce =
      (getSliceWalletRecoveryNonceKey({
        permissionId: otherId,
        requestKey: 0x1234n
      }) <<
        64n) |
      1n
    const finishes: SliceWalletRecoveryFinish[] = [
      { ...finish, chainIds: [1, 10] },
      {
        ...finish,
        chainIds: [8453],
        nonce: otherNonce,
        permissionId: otherId,
        signature: `0x${"cd".repeat(140)}`
      },
      {
        ...finish,
        chainIds: [42161],
        nonce: otherNonce,
        permissionId: otherId,
        signature: `0x${"ef".repeat(140)}`
      }
    ]
    const fragment = encodeSliceWalletRecoveryFinishes(finishes)
    expect(fragment.startsWith("SLFB-")).toBe(true)
    expect(fragment.split(".")).toHaveLength(3)
    const decoded = decodeSliceWalletRecoveryFinishes(`#${fragment}`)
    expect(decoded).toEqual(finishes)
    // Only the signature comes from the link: each operation is the one
    // rotation, at sequence 1 of its own request's key, at the fixed gas.
    const operations = decoded.map(getSliceWalletRecoveryFinishOperation)
    const [first] = operations
    expect(operations.map(({ nonce }) => nonce)).toEqual([
      finish.nonce,
      otherNonce,
      otherNonce
    ])
    expect(operations.map(({ signature }) => signature)).toEqual(
      finishes.map(({ signature }) => signature)
    )
    for (const operation of operations)
      expect({ ...operation, nonce: 0n, signature: "0x" }).toEqual({
        ...first,
        nonce: 0n,
        signature: "0x"
      })
    expect(first?.maxFeePerGas).toBe(0n)
    // A permission id has one request: a second key under it is another
    // recovery's.
    expect(() =>
      encodeSliceWalletRecoveryFinishes([
        ...finishes.slice(0, 2),
        { ...finishes[2], nonce: otherNonce + (1n << 64n) }
      ] as SliceWalletRecoveryFinish[])
    ).toThrow("one request for each permission")
    // The same bounds as one request's: 16 finishes, 16 networks.
    const many = Array.from({ length: 17 }, (_, index) => ({
      ...finish,
      chainIds: [index + 1]
    }))
    expect(() => encodeSliceWalletRecoveryFinishes(many)).toThrow(
      "Invalid recovery finish count."
    )
    expect(() =>
      encodeSliceWalletRecoveryFinishes([
        { ...finish, chainIds: Array.from({ length: 16 }, (_, at) => at + 1) },
        { ...finishes[1], chainIds: [8453] } as SliceWalletRecoveryFinish
      ])
    ).toThrow("A recovery finish repeats a network.")
    expect(() =>
      encodeSliceWalletRecoveryFinishes([
        { ...finish, chainIds: Array.from({ length: 16 }, (_, at) => at + 1) },
        { ...finishes[1], chainIds: [100] } as SliceWalletRecoveryFinish
      ])
    ).toThrow("A recovery finish repeats a network.")
  })

  it("refuses overlapping networks, mixed roots, two requests of one permission and noncanonical bundles", () => {
    const left = { ...finish, chainIds: [1] }
    const right = { ...finish, chainIds: [8453] }
    for (const other of [
      left,
      // Another request under the same permission id: its own key.
      {
        ...right,
        nonce:
          (getSliceWalletRecoveryNonceKey({
            permissionId: finish.permissionId,
            requestKey: 0xbef0n
          }) <<
            64n) |
          1n
      },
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
      // Longer than sixteen finishes of the longest link.
      "x".repeat("SLFB-".length + 16 * (recoveryFinishLinkLimit + 1) + 1)
    ])
      expect(() => decodeSliceWalletRecoveryFinishes(text)).toThrow()
    expect(() => encodeSliceWalletRecoveryFinishes([])).toThrow()
  })

  it("removes ABI padding overhead without changing the exact signed operation", () => {
    const fragment = encodeSliceWalletRecoveryFinish(finish)
    expect(fragment.startsWith("SLF3-")).toBe(true)
    // The owner's leanSPHINCS key adds 32 bytes: 312 in base64url, not 280.
    // The signature's two lengths take 3 bytes each, for leanSPHINCS
    // approvals past 64 KiB: 3 characters more.
    expect(fragment.length).toBe(424)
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

  it("carries leanSPHINCS approvals: a signature up to its limit, and not past it", () => {
    // Sixteen guardians' leanSPHINCS approvals are about 125 KB.
    for (const length of [2 * 7_797, recoveryFinishSignatureLimit]) {
      const candidate = {
        ...finish,
        signature: bytesToHex(
          Uint8Array.from({ length }, (_, index) => (index * 7) % 256)
        )
      }
      const fragment = encodeSliceWalletRecoveryFinish(candidate)
      expect(fragment.length).toBeLessThanOrEqual(recoveryFinishLinkLimit)
      expect(decodeSliceWalletRecoveryFinish(fragment)).toEqual(candidate)
    }
    expect(() =>
      encodeSliceWalletRecoveryFinish({
        ...finish,
        signature: bytesToHex(new Uint8Array(recoveryFinishSignatureLimit + 1))
      })
    ).toThrow()
  })

  it("carries the request's key alone of the nonce, and refuses any other nonce", () => {
    // Six bytes shorter than a sequence would be: the key is two.
    const other = {
      ...finish,
      nonce:
        (getSliceWalletRecoveryNonceKey({
          permissionId: finish.permissionId,
          requestKey: 1n
        }) <<
          64n) |
        1n
    }
    expect(encodeSliceWalletRecoveryFinish(other)).not.toBe(
      encodeSliceWalletRecoveryFinish(finish)
    )
    expect(
      decodeSliceWalletRecoveryFinish(encodeSliceWalletRecoveryFinish(other))
    ).toEqual(other)
    for (const nonce of [
      // The proposal's own nonce, and a sequence past the execution's.
      finish.nonce - 1n,
      finish.nonce + 1n,
      // The permission's change key: never a request's.
      finish.nonce & ~(0xffffn << 64n),
      // Another permission's request.
      (getSliceWalletRecoveryNonceKey({
        permissionId: "0x5ec0e7ee",
        requestKey: 0xbeefn
      }) <<
        64n) |
        1n
    ])
      expect(() =>
        encodeSliceWalletRecoveryFinish({ ...finish, nonce })
      ).toThrow()
  })

  it("packs large chain identifiers and the widest request key losslessly", () => {
    const candidate = {
      ...finish,
      chainIds: [1, Number.MAX_SAFE_INTEGER],
      nonce:
        (getSliceWalletRecoveryNonceKey({
          permissionId: finish.permissionId,
          requestKey: 0xffffn
        }) <<
          64n) |
        1n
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
    // Thirty-two 128-byte zero runs; the seven-byte signature header precedes them.
    const header = sparseBody.length - 32 - 7
    const declared = recoveryFinishSignatureLimit + 1
    sparseBody[header + 1] = declared >> 16
    sparseBody[header + 2] = (declared >> 8) & 0xff
    sparseBody[header + 3] = declared & 0xff // Rejected before allocation.
    for (const input of [
      fragment.slice(0, -6),
      `SLF3-${Buffer.from(concat([bytesToHex(damaged), bytesToHex(bytes.subarray(-4))]).slice(2), "hex").toString("base64url")}`,
      withCheck(Uint8Array.from([...body, 0])),
      withCheck(sparseBody),
      "a".repeat(recoveryFinishLinkLimit + 1)
    ])
      expect(() => decodeSliceWalletRecoveryFinish(input)).toThrow(
        "This finish link is damaged."
      )
  })
})
