import { bytesToHex, concat, type Hex, hexToBytes, keccak256 } from "viem"
import { createSliceWalletLeanSphincsSigner } from "../leanSphincsSigner"

type LeanSphincsSigner = Awaited<
  ReturnType<typeof createSliceWalletLeanSphincsSigner>
>

// leanVM's signer: Bun loads the one this package exports, from its sources
// or its build alike. A runtime without Bun (a Worker, which compiles no
// WebAssembly from bytes) hands over its own with `useTestLeanSphincsSigner`
// before making owners. Read through `globalThis`, so packages without Bun's
// types compile it.
const bun = (
  globalThis as {
    Bun?: { file: (url: URL) => { arrayBuffer: () => Promise<ArrayBuffer> } }
  }
).Bun
let leanSphincsSigner: LeanSphincsSigner | undefined =
  bun === undefined
    ? undefined
    : await createSliceWalletLeanSphincsSigner(
        await bun
          .file(
            new URL(
              import.meta.resolve("@slicekit/wallet/lean-sphincs/signer.wasm")
            )
          )
          .arrayBuffer()
      )

/** The leanSPHINCS signer test owners use, where Bun can't load it. */
export const useTestLeanSphincsSigner = (signer: LeanSphincsSigner) => {
  leanSphincsSigner = signer
}

/** The leanSPHINCS signer test owners sign with. */
export const getTestLeanSphincsSigner = () => {
  if (leanSphincsSigner === undefined)
    throw new Error("Test owners need a leanSPHINCS signer.")
  return leanSphincsSigner
}

/** The leanSPHINCS seed a test passkey named by `secret` gives. */
export const getTestLeanSphincsSeed = (secret: string) =>
  hexToBytes(keccak256(new TextEncoder().encode(secret)))

/** An owner's key from a passkey's key alone, with a leanSPHINCS key named by `secret`. */
export const testOwnerKey = (passkey: Hex, secret = "test owner"): Hex =>
  concat([
    passkey,
    bytesToHex(
      getTestLeanSphincsSigner().publicKey(getTestLeanSphincsSeed(secret))
    )
  ])
