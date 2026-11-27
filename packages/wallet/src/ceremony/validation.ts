import { type Address, type Hex, hexToBytes, isAddress, isHex } from "viem"
import { parseSliceWalletUnsignedUserOperation } from "../frame/protocol"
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

/**
 * Whether hex stands for whole bytes. An odd number of digits stands for
 * none: decoding pads it on the left, ABI encoding pads it on the right, and
 * joined to other hex it shifts every digit after it. The same string would
 * be shown as one value and signed as another, so nothing takes it.
 */
export const isWholeByteHex = (value: string): value is Hex =>
  isHex(value, { strict: true }) && value.length % 2 === 0

export const hexValue = (
  value: SliceWalletProtocolValue,
  label: string,
  byteLength?: number
) => {
  const parsed = stringValue(value, label)
  if (!isHex(parsed, { strict: true })) throw new Error(`${label} must be hex.`)
  if (!isWholeByteHex(parsed))
    throw new Error(`${label} must have an even number of hex digits.`)
  if (byteLength !== undefined && hexToBytes(parsed).length !== byteLength)
    throw new Error(`${label} has an invalid length.`)
  return parsed as Hex
}

const typedDataRecord = (value: SliceWalletProtocolValue | undefined) =>
  typeof value === "object" && value !== null && !Array.isArray(value)
    ? (value as { readonly [key: string]: SliceWalletProtocolValue })
    : null

const hasWholeTypedDataBytes = (
  type: string,
  value: SliceWalletProtocolValue | undefined,
  types: { readonly [key: string]: SliceWalletProtocolValue }
): boolean => {
  const item = /^(.+)\[\d*\]$/.exec(type)?.[1]
  if (item !== undefined)
    return (
      !Array.isArray(value) ||
      value.every((entry) => hasWholeTypedDataBytes(item, entry, types))
    )
  const fields = Object.hasOwn(types, type) ? types[type] : undefined
  if (Array.isArray(fields)) {
    const struct = typedDataRecord(value)
    return (
      struct === null ||
      fields.every((entry) => {
        const field = typedDataRecord(entry)
        return (
          field === null ||
          typeof field.name !== "string" ||
          typeof field.type !== "string" ||
          hasWholeTypedDataBytes(field.type, struct[field.name], types)
        )
      })
    )
  }
  return (
    !/^bytes\d*$/.test(type) ||
    typeof value !== "string" ||
    !isHex(value, { strict: true }) ||
    isWholeByteHex(value)
  )
}

/**
 * Whether every `bytes` and `bytesN` value of EIP-712 typed data, its domain
 * salt included, is hex of whole bytes (`isWholeByteHex`). Hashing pads an
 * odd number of digits, `bytes` on the left and `bytesN` on the right, so the
 * value signed would not be the one the request shows. Anything else that is
 * malformed is left to the hashing that rejects it.
 *
 *     isWholeByteTypedData({
 *       message: { data: "0xabc" },
 *       primaryType: "Note",
 *       types: { Note: [{ name: "data", type: "bytes" }] }
 *     })
 *     // false
 */
export const isWholeByteTypedData = (typedData: SliceWalletProtocolValue) => {
  const input = typedDataRecord(typedData)
  if (input === null) return true
  const types = typedDataRecord(input.types)
  return (
    hasWholeTypedDataBytes(
      "bytes32",
      typedDataRecord(input.domain)?.salt,
      {}
    ) &&
    (types === null ||
      typeof input.primaryType !== "string" ||
      hasWholeTypedDataBytes(input.primaryType, input.message, types))
  )
}

/**
 * A user operation whose calldata, factory data and paymaster data are whole
 * bytes: its hash pads an odd number of hex digits, so it would cover other
 * bytes than the ones a review decodes.
 */
export const userOperationValue = (value: SliceWalletProtocolValue) => {
  const userOperation = parseSliceWalletUnsignedUserOperation(value)
  hexValue(userOperation.callData, "User operation calldata")
  if (userOperation.factoryData !== undefined)
    hexValue(userOperation.factoryData, "User operation factory data")
  if (userOperation.paymasterData !== undefined)
    hexValue(userOperation.paymasterData, "User operation paymaster data")
  if (userOperation.paymasterSignature !== undefined)
    hexValue(
      userOperation.paymasterSignature,
      "User operation paymaster signature"
    )
  return userOperation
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
