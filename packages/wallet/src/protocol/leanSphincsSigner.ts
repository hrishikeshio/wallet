import {
  sliceWalletLeanSphincsKeyBytes,
  sliceWalletLeanSphincsSignatureBytes
} from "./leanSphincs"
import type { SliceWalletLeanSphincsSigner } from "./types/leanSphincs"

/*
 * leanSPHINCS signing with leanVM's own signer (`lean-sphincs/signer.wasm`,
 * unmodified), and the key a passkey's secret gives. Each owner's
 * leanSPHINCS key comes from its passkey's PRF output, asked for with
 * `sliceWalletLeanSphincsPrfInput`, the same on every device: it is derived
 * when it signs, and never stored.
 */

/** The PRF input every owner's passkey is asked for, the same on every device. */
export const sliceWalletLeanSphincsPrfInput = new TextEncoder().encode(
  "Slice ID leanSPHINCS v1"
)

/**
 * The PRF input a recovery guardian's passkey is asked for: another input
 * than an owner's, so a passkey that is both an owner and a guardian holds
 * a different leanSPHINCS key in each role.
 */
export const sliceWalletRecoveryGuardianPrfInput = new TextEncoder().encode(
  "Slice ID recovery contact: quantum-safe key"
)

/**
 * The label of the key derived for one leanSPHINCS parameter set: another set
 * takes another label, so no seed ever serves two.
 */
const seedLabel = new TextEncoder().encode(
  "Slice ID leanSPHINCS: keccak-256, h 8+8+10, k 24, a 10, w 4"
)

/** The leanSPHINCS seed of a passkey's PRF output: HKDF-SHA-256 under the parameter set's label. */
export const deriveSliceWalletLeanSphincsSeed = async (
  output: BufferSource
): Promise<Uint8Array<ArrayBuffer>> => {
  const material = await crypto.subtle.importKey("raw", output, "HKDF", false, [
    "deriveBits"
  ])
  return new Uint8Array(
    await crypto.subtle.deriveBits(
      {
        hash: "SHA-256",
        info: seedLabel,
        name: "HKDF",
        salt: new Uint8Array(32)
      },
      material,
      256
    )
  )
}

/** The functions `lean-sphincs/signer.wasm` exports. */
type SignerExports = {
  buffer: () => number
  buffer_len: () => number
  clear: () => void
  ls_keygen: () => void
  ls_sign: () => void
  ls_verify: () => number
  memory: WebAssembly.Memory
}

// The signer's one buffer: seed (32), message (32), public key (32), signature.
const messageAt = 32
const publicKeyAt = 64
const signatureAt = 96

/**
 * leanVM's signer, from `lean-sphincs/signer.wasm`: its bytes, or the module
 * already compiled, as Cloudflare Workers require (they compile no
 * WebAssembly at run time). Each call takes a seed, uses it and zeroes the
 * signer's buffer, where the seed was written. A signature is checked under
 * the key it must verify under before it is answered, so a seed that gives
 * another key signs nothing.
 */
export const createSliceWalletLeanSphincsSigner = async (
  wasm: ArrayBuffer | Uint8Array<ArrayBuffer> | WebAssembly.Module
): Promise<SliceWalletLeanSphincsSigner> => {
  const instance = await WebAssembly.instantiate(
    wasm instanceof WebAssembly.Module ? wasm : await WebAssembly.compile(wasm),
    {}
  )
  const signer = instance.exports as SignerExports
  const memory = () =>
    new Uint8Array(signer.memory.buffer, signer.buffer(), signer.buffer_len())
  const run = <Value>(seed: Uint8Array, work: () => Value) => {
    if (seed.length !== 32) throw new Error("A leanSPHINCS seed is 32 bytes.")
    try {
      memory().set(seed)
      return work()
    } finally {
      signer.clear()
    }
  }
  return {
    /** The seed's public key, 32 bytes. */
    publicKey: (seed: Uint8Array) =>
      run(seed, () => {
        signer.ls_keygen()
        return memory().slice(
          publicKeyAt,
          publicKeyAt + sliceWalletLeanSphincsKeyBytes
        )
      }),
    /** The seed's signature of a 32-byte `message`, which `publicKey` verifies. */
    sign: ({
      message,
      publicKey,
      seed
    }: {
      message: Uint8Array
      publicKey: Uint8Array
      seed: Uint8Array
    }) =>
      run(seed, () => {
        if (
          message.length !== 32 ||
          publicKey.length !== sliceWalletLeanSphincsKeyBytes
        )
          throw new Error("A leanSPHINCS message and key are 32 bytes.")
        memory().set(message, messageAt)
        signer.ls_sign()
        memory().set(publicKey, publicKeyAt)
        if (signer.ls_verify() !== 1)
          throw new Error("The leanSPHINCS signature isn't the owner's.")
        return memory().slice(
          signatureAt,
          signatureAt + sliceWalletLeanSphincsSignatureBytes
        )
      })
  }
}
