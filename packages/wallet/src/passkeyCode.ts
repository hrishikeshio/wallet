import { bytesToHex, type Hex, hexToBytes, sha256 } from "viem"
import { sliceWalletOwnerKeyPattern } from "./protocol/ownerKey"

const alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

/** A code to compare the same passkey's public key on two devices. */
export const getSliceWalletPasskeyCode = (publicKey: Hex): string => {
  const bytes = hexToBytes(publicKey)
  if (!sliceWalletOwnerKeyPattern.test(bytesToHex(bytes)))
    throw new Error("Expected an uncompressed P-256 passkey public key.")
  const digest = sha256(bytes)
  const prefix = BigInt(digest.slice(0, 22))
  let code = ""
  for (let shift = 75n; shift >= 0n; shift -= 5n)
    code += alphabet[Number((prefix >> shift) & 31n)]
  return [0, 4, 8, 12].map((start) => code.slice(start, start + 4)).join("-")
}
