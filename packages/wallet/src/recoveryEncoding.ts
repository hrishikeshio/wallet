import { Base64 } from "ox"
import {
  bytesToHex,
  concat,
  type Hex,
  hexToBigInt,
  keccak256,
  numberToHex,
  slice
} from "viem"

export const recoveryLinkCheckLength = 4

export const toBase64Url = (bytes: Uint8Array) =>
  Base64.fromBytes(bytes, { pad: false, url: true })

export const fromBase64Url = (value: string) => {
  if (!/^[A-Za-z0-9_-]+$/.test(value)) throw new Error("Not base64url.")
  return Base64.toBytes(value.replaceAll("-", "+").replaceAll("_", "/"))
}

/** Detects accidental damage; the account's signature supplies authorization. */
export const check = (...parts: Hex[]) =>
  slice(keccak256(concat(parts)), 0, recoveryLinkCheckLength)

export const uint = (value: bigint | number, bytes: number) =>
  numberToHex(value, { size: bytes })

/** A byte reader that refuses reading past the end. */
export const reader = (bytes: Uint8Array) => {
  let offset = 0
  const take = (length: number) => {
    if (offset + length > bytes.length) throw new Error("Too short.")
    const part = bytes.slice(offset, offset + length)
    offset += length
    return part
  }
  return {
    done: () => offset === bytes.length,
    hex: (length: number) => bytesToHex(take(length)),
    take,
    uint: (length: number) => hexToBigInt(bytesToHex(take(length)))
  }
}
