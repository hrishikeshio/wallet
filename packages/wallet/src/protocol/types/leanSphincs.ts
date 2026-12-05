/**
 * leanVM's leanSPHINCS signer (`createSliceWalletLeanSphincsSigner`), which
 * the host loads from `lean-sphincs/signer.wasm` and hands to what signs
 * with a leanSPHINCS key: a seed's public key, and the seed's signature of a
 * 32-byte message, checked under `publicKey` before it is answered.
 */
export type SliceWalletLeanSphincsSigner = {
  publicKey: (seed: Uint8Array) => Uint8Array
  sign: (input: {
    message: Uint8Array
    publicKey: Uint8Array
    seed: Uint8Array
  }) => Uint8Array
}
