import {
  bytesToHex,
  concatBytes,
  type Hex,
  hashTypedData,
  hexToBytes,
  isHex,
  nonceManager,
  size
} from "viem"
import { privateKeyToAccount } from "viem/accounts"
import {
  encodeSliceWalletCompositeSignature,
  getSliceWalletCompositeKeyDigest,
  getSliceWalletCompositeKeySigner
} from "./protocol/compositeKey"
import { getSliceWalletRecoveryCodeCompositeKey } from "./protocol/recovery"
import type {
  getSliceWalletRecoveryApprovalTypedData,
  getSliceWalletRecoveryFinalizationTypedData
} from "./protocol/recoveryGuardians"
import type { SliceWalletLeanSphincsSigner } from "./protocol/types/leanSphincs"
import { encodeSliceWalletKeyApproval } from "./protocol/weightedApproval"

/*
 * A recovery code's keys. The code holds one random seed; its secp256k1 key
 * and its leanSPHINCS key each derive from it by HKDF-SHA-256 under a label
 * of their own, so neither key tells anything of the other.
 */
const secp256k1Order =
  0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n
const labels = {
  leanSphincs: new TextEncoder().encode(
    "Slice ID recovery code: quantum-safe key"
  ),
  secp256k1: new TextEncoder().encode("Slice ID recovery code: standard key")
}

const hkdf = async (seed: Uint8Array, info: Uint8Array) => {
  const material = await crypto.subtle.importKey(
    "raw",
    new Uint8Array(seed),
    "HKDF",
    false,
    ["deriveBits"]
  )
  return new Uint8Array(
    await crypto.subtle.deriveBits(
      {
        hash: "SHA-256",
        info: new Uint8Array(info),
        name: "HKDF",
        salt: new Uint8Array(32)
      },
      material,
      256
    )
  )
}

/** A new recovery code's seed: 32 random bytes. */
export const createSliceWalletRecoverySeed = (): Hex =>
  bytesToHex(crypto.getRandomValues(new Uint8Array(32)))

/**
 * The two secrets a recovery code's seed gives: its secp256k1 private key,
 * under its label and a counter byte from 0 (the next counter when the
 * output isn't a key, which happens about once in 2^128), and its
 * leanSPHINCS seed, under the other label.
 */
export const deriveSliceWalletRecoveryCodeKeys = async (recoverySeed: Hex) => {
  if (!isHex(recoverySeed, { strict: true }) || size(recoverySeed) !== 32)
    throw new Error("Recovery seed is invalid.")
  const seed = hexToBytes(recoverySeed)
  for (let counter = 0; counter < 256; counter += 1) {
    const candidate = await hkdf(
      seed,
      concatBytes([labels.secp256k1, Uint8Array.of(counter)])
    )
    const scalar = BigInt(bytesToHex(candidate))
    if (scalar > 0n && scalar < secp256k1Order)
      return {
        leanSphincsSeed: await hkdf(seed, labels.leanSphincs),
        privateKey: bytesToHex(candidate)
      }
  }
  throw new Error("Recovery seed gives no secp256k1 key.")
}

/**
 * A recovery code's guardian, ready to sign: one composite key
 * (`getSliceWalletRecoveryCodeCompositeKey`) of its secp256k1 key, which
 * also pays every transaction, and its leanSPHINCS key, signed with leanVM's
 * signer (`leanSphincs`). Its id is `getSliceWalletRecoveryGuardianId` of
 * `{ address: account.address, kind: "recovery-code", leanSphincs:
 * leanSphincsKey }`. The secrets stay in this closure.
 */
export const createSliceWalletRecoveryCodeSigner = async ({
  leanSphincs,
  recoverySeed
}: {
  leanSphincs: SliceWalletLeanSphincsSigner
  recoverySeed: Hex
}) => {
  const { leanSphincsSeed, privateKey } =
    await deriveSliceWalletRecoveryCodeKeys(recoverySeed)
  // Sends are sequential (a deployment, then each operation); the nonce
  // manager keeps them ordered even when the RPC answers from a cache.
  const account = privateKeyToAccount(privateKey, { nonceManager })
  const publicKey = leanSphincs.publicKey(leanSphincsSeed)
  const leanSphincsKey = bytesToHex(publicKey)
  const key = getSliceWalletRecoveryCodeCompositeKey({
    address: account.address,
    leanSphincs: leanSphincsKey
  })
  return {
    /** The secp256k1 key: it pays every transaction. */
    account,
    /**
     * The code's approval of `typedData`, a recovery's `Proposal` or its
     * `WeightedUserOperation`, in WeightedSigner's packed form: its
     * composite signature, the secp256k1 key's (index 0), then the
     * leanSPHINCS key's (index 1), both of the composite key's digest.
     */
    approve: async (
      typedData:
        | ReturnType<typeof getSliceWalletRecoveryApprovalTypedData>
        | ReturnType<typeof getSliceWalletRecoveryFinalizationTypedData>
    ): Promise<Hex> => {
      const digest = getSliceWalletCompositeKeyDigest({
        hash: hashTypedData(typedData as Parameters<typeof hashTypedData>[0])
      })
      return encodeSliceWalletKeyApproval({
        signature: encodeSliceWalletCompositeSignature([
          { index: 0, signature: await account.sign({ hash: digest }) },
          {
            index: 1,
            signature: bytesToHex(
              leanSphincs.sign({
                message: hexToBytes(digest),
                publicKey,
                seed: leanSphincsSeed
              })
            )
          }
        ]),
        signer: getSliceWalletCompositeKeySigner(key)
      })
    },
    /** The leanSPHINCS public key, 32 bytes. */
    leanSphincsKey
  }
}
