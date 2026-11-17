import {
  bytesToBigInt,
  bytesToHex,
  concat,
  type Hex,
  hexToBytes,
  sha256,
  stringToBytes
} from "viem"
import { signSliceWalletP256 } from "../p256"
import { encodeSliceWalletPasskeyApproval } from "../protocol/weightedRoot"
import type { SliceWalletPasskeyAssertion } from "../types/account"

const toBase64Url = (bytes: Uint8Array) => {
  let binary = ""
  for (const byte of bytes) binary += String.fromCharCode(byte)
  return btoa(binary)
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replace(/=+$/, "")
}

/**
 * A passkey's WebAuthn assertion of `challenge`, made at `origin` with user
 * verification, as a browser's passkey returns it.
 */
export const assertTestPasskey = async ({
  challenge,
  key,
  origin = "https://id.slice.so",
  topOrigin
}: {
  challenge: Hex
  key: CryptoKey
  origin?: string
  /** The page that embeds `origin`'s frame, for a cross-origin assertion. */
  topOrigin?: string
}): Promise<SliceWalletPasskeyAssertion> => {
  const rpIdHash = sha256(bytesToHex(stringToBytes(new URL(origin).hostname)))
  const authenticatorData = concat([rpIdHash, "0x05", "0x00000000"])
  const clientDataJSON = JSON.stringify({
    type: "webauthn.get",
    challenge: toBase64Url(hexToBytes(challenge)),
    origin,
    crossOrigin: topOrigin !== undefined,
    ...(topOrigin === undefined ? {} : { topOrigin })
  })
  const signature = hexToBytes(
    await signSliceWalletP256({
      key,
      message: hexToBytes(
        concat([
          authenticatorData,
          sha256(bytesToHex(stringToBytes(clientDataJSON)))
        ])
      )
    })
  )
  return {
    authenticatorData,
    clientDataJSON,
    r: bytesToBigInt(signature.slice(0, 32)),
    s: bytesToBigInt(signature.slice(32))
  }
}

/**
 * A passkey's packed approval of `challenge` (`encodeSliceWalletPasskeyApproval`),
 * from an assertion made at `origin` with user verification.
 */
export const signTestPasskeyApproval = async ({
  challenge,
  key,
  origin,
  publicKey,
  topOrigin
}: {
  challenge: Hex
  key: CryptoKey
  origin?: string
  publicKey: Hex
  topOrigin?: string
}) =>
  encodeSliceWalletPasskeyApproval({
    ...(await assertTestPasskey({
      challenge,
      key,
      ...(origin === undefined ? {} : { origin }),
      ...(topOrigin === undefined ? {} : { topOrigin })
    })),
    challenge,
    publicKey
  })
