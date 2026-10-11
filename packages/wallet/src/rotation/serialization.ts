import {
  getAddress,
  type Hex,
  hexToBigInt,
  isAddress,
  isHex,
  toHex
} from "viem"
import type { SliceWalletReplayableUserOperation } from "../types/rotation"

const quantityFields = [
  "callGasLimit",
  "maxFeePerGas",
  "maxPriorityFeePerGas",
  "nonce",
  "preVerificationGas",
  "verificationGasLimit"
] as const

type JsonRecord = { readonly [key: string]: unknown }

const isRecord = (value: unknown): value is JsonRecord =>
  typeof value === "object" && value !== null && !Array.isArray(value)

const readHex = (value: unknown, field: string): Hex => {
  if (typeof value !== "string" || !isHex(value, { strict: true }))
    throw new Error(`Replayable operation field ${field} is not hex.`)
  return value
}

const readAddress = (value: unknown, field: string) => {
  if (typeof value !== "string" || !isAddress(value))
    throw new Error(`Replayable operation field ${field} is not an address.`)
  return getAddress(value)
}

/** One replayable operation as JSON: quantities as hex strings. */
export const serializeSliceWalletReplayableUserOperation = (
  userOperation: SliceWalletReplayableUserOperation
) =>
  Object.fromEntries([
    ["callData", userOperation.callData],
    ["sender", userOperation.sender],
    ["signature", userOperation.signature],
    ...quantityFields.map((field) => [field, toHex(userOperation[field])])
  ]) as Record<string, string>

/** One replayable operation read back from JSON, its fields checked. */
export const parseSliceWalletReplayableUserOperation = (
  value: unknown
): SliceWalletReplayableUserOperation => {
  if (!isRecord(value))
    throw new Error("A rotation operation is not an object.")
  const quantities = Object.fromEntries(
    quantityFields.map((field) => [
      field,
      hexToBigInt(readHex(value[field], field))
    ])
  ) as Record<(typeof quantityFields)[number], bigint>
  return {
    ...quantities,
    callData: readHex(value.callData, "callData"),
    sender: readAddress(value.sender, "sender"),
    signature: readHex(value.signature, "signature")
  }
}
