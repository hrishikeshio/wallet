import { type Address, type Hex, hexToBytes, isAddress, isHex } from "viem"
import type { SliceWalletProtocolValue } from "../protocol/index"

export const record = (value: SliceWalletProtocolValue, label: string) => {
  if (typeof value !== "object" || value === null || Array.isArray(value))
    throw new Error(`${label} must be an object.`)
  return value as { readonly [key: string]: SliceWalletProtocolValue }
}

export const assertKeys = (
  value: ReturnType<typeof record>,
  required: readonly string[],
  optional: readonly string[] = []
) => {
  const allowed = new Set([...required, ...optional])
  if (Object.keys(value).some((key) => !allowed.has(key)))
    throw new Error("Slice wallet ceremony protocol contains an unknown field.")
  if (required.some((key) => !(key in value)))
    throw new Error(
      "Slice wallet ceremony protocol is missing a required field."
    )
}

export const stringValue = (value: SliceWalletProtocolValue, label: string) => {
  if (typeof value !== "string") throw new Error(`${label} must be a string.`)
  return value
}

export const integerValue = (
  value: SliceWalletProtocolValue,
  label: string
) => {
  if (typeof value !== "number" || !Number.isSafeInteger(value))
    throw new Error(`${label} must be a safe integer.`)
  return value
}

export const hexValue = (
  value: SliceWalletProtocolValue,
  label: string,
  byteLength?: number
) => {
  const parsed = stringValue(value, label)
  if (!isHex(parsed, { strict: true })) throw new Error(`${label} must be hex.`)
  if (byteLength !== undefined && hexToBytes(parsed).length !== byteLength)
    throw new Error(`${label} has an invalid length.`)
  return parsed as Hex
}

export const addressValue = (
  value: SliceWalletProtocolValue,
  label: string
) => {
  const parsed = stringValue(value, label)
  if (!isAddress(parsed)) throw new Error(`${label} must be an address.`)
  return parsed as Address
}

/** As Slice ID stores account names: trimmed, at most 64 characters. */
const maximumAccountNameLength = 64
// Control and invisible formatting characters, but the joiners emoji and
// several writing systems need.
const disallowedNameCharacters = /(?![\u200c\u200d])[\p{Cc}\p{Cf}]/u

/** An account's name from Slice ID, or null when it has none. */
export const accountNameValue = (
  value: SliceWalletProtocolValue,
  label: string
): string | null => {
  if (value === null) return null
  const name = stringValue(value, label)
  if (
    name.length === 0 ||
    name.length > maximumAccountNameLength ||
    name.trim() !== name ||
    disallowedNameCharacters.test(name)
  )
    throw new Error(`${label} is invalid.`)
  return name
}
