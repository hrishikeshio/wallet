import { describe, expect, it } from "bun:test"
import { hkdfSync } from "node:crypto"
import {
  bytesToHex,
  concatBytes,
  getAddress,
  hashTypedData,
  hexToBytes,
  recoverAddress
} from "viem"
import { privateKeyToAccount } from "viem/accounts"
import {
  getSliceWalletCompositeKeyDigest,
  getSliceWalletCompositeKeySigner,
  getSliceWalletRecoveryApprovalTypedData,
  getSliceWalletRecoveryCodeCompositeKey,
  getSliceWalletRecoveryGuardianId,
  readSliceWalletCompositeSignature,
  readSliceWalletKeyApproval,
  recoverSliceWalletRecoveryApprovalSigner
} from "./protocol/index"
import { getTestLeanSphincsSigner } from "./protocol/test/testOwnerKey"
import {
  createSliceWalletRecoveryCodeSigner,
  createSliceWalletRecoverySeed,
  deriveSliceWalletRecoveryCodeKeys
} from "./recoveryCodeKeys"

const recoverySeed =
  "0x0000000000000000000000000000000000000000000000000000000000000001"

/** HKDF-SHA-256 of the seed under `info`, with a zero salt, by Node's own code. */
const hkdf = (info: Uint8Array) =>
  bytesToHex(
    new Uint8Array(
      hkdfSync("sha256", hexToBytes(recoverySeed), new Uint8Array(32), info, 32)
    )
  )

describe("a recovery code's keys", () => {
  it("derives both keys from the seed by HKDF-SHA-256, each under its own label", async () => {
    const keys = await deriveSliceWalletRecoveryCodeKeys(recoverySeed)
    const encoder = new TextEncoder()
    // The secp256k1 key: its label, then the counter 0.
    expect(keys.privateKey).toBe(
      hkdf(
        concatBytes([
          encoder.encode("Slice ID recovery code: standard key"),
          Uint8Array.of(0)
        ])
      )
    )
    expect(bytesToHex(keys.leanSphincsSeed)).toBe(
      hkdf(encoder.encode("Slice ID recovery code: quantum-safe key"))
    )
    // The vector the code's seed 1 gives, for other implementations.
    expect(keys.privateKey).toBe(
      "0xe3ffe1faf5b28c9fc58734f8c3654f97960fd666bab6a231571fe7b08e94f9ea"
    )
    expect(privateKeyToAccount(keys.privateKey).address).toBe(
      "0xB39F238e46257B064E177A007F0F343fE3e0d182"
    )
    expect(bytesToHex(keys.leanSphincsSeed)).toBe(
      "0xcedec10eaa11b4d039191d3e583260136f12b0e8d6b7b4969861105225c3dba3"
    )
  })

  it("refuses a seed that isn't 32 bytes", async () => {
    for (const seed of ["0x", "0x1234", `0x${"00".repeat(33)}`] as const)
      await expect(deriveSliceWalletRecoveryCodeKeys(seed)).rejects.toThrow(
        "seed"
      )
  })

  it("makes a fresh 32-byte seed each time", () => {
    const seeds = new Set(
      Array.from({ length: 8 }, () => createSliceWalletRecoverySeed())
    )
    expect(seeds.size).toBe(8)
    for (const seed of seeds) expect(hexToBytes(seed)).toHaveLength(32)
  })

  it("signs as one composite key of both, each signing the key's digest", async () => {
    const leanSphincs = getTestLeanSphincsSigner()
    const signer = await createSliceWalletRecoveryCodeSigner({
      leanSphincs,
      recoverySeed
    })
    const keys = await deriveSliceWalletRecoveryCodeKeys(recoverySeed)
    expect(signer.account.address).toBe(
      privateKeyToAccount(keys.privateKey).address
    )
    expect(signer.leanSphincsKey).toBe(
      bytesToHex(leanSphincs.publicKey(keys.leanSphincsSeed))
    )
    const guardian = getSliceWalletRecoveryGuardianId({
      address: signer.account.address,
      kind: "recovery-code",
      leanSphincs: signer.leanSphincsKey
    })
    const typedData = getSliceWalletRecoveryApprovalTypedData({
      configuration: `0x${"cc".repeat(32)}`,
      operation: {
        callData: "0xe9ae5c53",
        nonce: (0x40n << 248n) | 1n,
        sender: getAddress("0x000000000000000000000000000000000000acc0")
      },
      permissionId: "0x5ec0e7ed",
      signerModule: "0xD026c00C33c06a32b770d68e490cb295583e05Fb"
    })
    const approval = await signer.approve(typedData)
    // One key approval (kind 1): the code's composite key, then both
    // keys' signatures, the secp256k1 key's at index 0.
    const { signature, signer: signed } = readSliceWalletKeyApproval(approval)
    const key = getSliceWalletRecoveryCodeCompositeKey({
      address: signer.account.address,
      leanSphincs: signer.leanSphincsKey
    })
    expect(signed).toBe(getSliceWalletCompositeKeySigner(key))
    const [secp256k1, leanSphincsSignature, ...rest] =
      readSliceWalletCompositeSignature(signature)
    expect(rest).toEqual([])
    expect(secp256k1?.index).toBe(0)
    expect(leanSphincsSignature?.index).toBe(1)
    const digest = getSliceWalletCompositeKeyDigest({
      hash: hashTypedData(typedData)
    })
    expect(
      await recoverAddress({
        hash: digest,
        signature: secp256k1?.signature ?? "0x"
      })
    ).toBe(signer.account.address)
    expect(
      await recoverSliceWalletRecoveryApprovalSigner({ approval, typedData })
    ).toBe(guardian)
  })
})
