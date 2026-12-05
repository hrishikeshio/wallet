import { bytesToHex, keccak256 } from "viem"
import {
  sliceWalletLeanSphincsKeyBytes,
  verifySliceWalletLeanSphincs
} from "./leanSphincs"
import { createSliceWalletLeanSphincsSigner } from "./leanSphincsSigner"
import type { SliceWalletLeanSphincsSigner } from "./types/leanSphincs"

/*
 * leanSPHINCS for anyone: post-quantum, hash-based signatures that the
 * leanSPHINCS verifier contract checks on every chain. A signature covers the
 * keccak-256 hash of the data, the 32 bytes a contract passes the verifier.
 * A private key is its seed then its public key, 64 bytes, so signing never
 * derives the public key again.
 */

/**
 * leanVM's signer, compiled already, where WebAssembly can't be compiled at
 * run time (Cloudflare Workers): `@slicekit/wallet/lean-sphincs/signer.wasm`
 * imported as a module.
 */
type Options = { wasm?: WebAssembly.Module }

const seedBytes = 32

let embedded: Promise<SliceWalletLeanSphincsSigner> | undefined
const compiled = new WeakMap<
  WebAssembly.Module,
  Promise<SliceWalletLeanSphincsSigner>
>()

const loadSigner = (wasm?: WebAssembly.Module) => {
  if (wasm !== undefined) {
    let signer = compiled.get(wasm)
    if (signer === undefined) {
      signer = createSliceWalletLeanSphincsSigner(wasm)
      compiled.set(wasm, signer)
    }
    return signer
  }
  // The embedded signer loads on first use, so verifying alone never does.
  embedded ??= import("./leanSphincsWasm")
    .then(({ leanSphincsSignerWasm }) =>
      createSliceWalletLeanSphincsSigner(
        Uint8Array.from(atob(leanSphincsSignerWasm), (character) =>
          character.charCodeAt(0)
        )
      )
    )
    .catch((error: Error) => {
      embedded = undefined
      throw error
    })
  return embedded
}

const digest = (data: string | Uint8Array) =>
  keccak256(
    typeof data === "string" ? new TextEncoder().encode(data) : data,
    "bytes"
  )

export const leanSphincs = {
  /** A new key pair from 32 random bytes. */
  generateKey: async (options?: Options) => {
    const signer = await loadSigner(options?.wasm)
    const seed = crypto.getRandomValues(new Uint8Array(seedBytes))
    const publicKey = signer.publicKey(seed)
    const privateKey = new Uint8Array(
      seedBytes + sliceWalletLeanSphincsKeyBytes
    )
    privateKey.set(seed)
    privateKey.set(publicKey, seedBytes)
    seed.fill(0)
    return { privateKey, publicKey }
  },

  /**
   * The signature of `data` (text is UTF-8), 7,740 bytes. It is checked
   * under the private key's public key before it is returned.
   */
  sign: async (
    privateKey: Uint8Array,
    data: string | Uint8Array,
    options?: Options
  ) => {
    if (privateKey.length !== seedBytes + sliceWalletLeanSphincsKeyBytes)
      throw new Error("A leanSPHINCS private key is 64 bytes.")
    const signer = await loadSigner(options?.wasm)
    return signer.sign({
      message: digest(data),
      publicKey: privateKey.subarray(seedBytes),
      seed: privateKey.subarray(0, seedBytes)
    })
  },

  /**
   * Whether `signature` is `publicKey`'s signature of `data`, as the verifier
   * contract answers for its keccak-256 hash. Anything malformed is false.
   */
  verify: (
    publicKey: Uint8Array,
    { data, signature }: { data: string | Uint8Array; signature: Uint8Array }
  ) =>
    verifySliceWalletLeanSphincs({
      message: bytesToHex(digest(data)),
      publicKey: bytesToHex(publicKey),
      signature: bytesToHex(signature)
    })
}
