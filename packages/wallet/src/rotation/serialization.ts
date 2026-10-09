import {
  getAddress,
  type Hex,
  hexToBigInt,
  isAddress,
  isHex,
  toHex
} from "viem"
import type {
  SliceWalletReplayableUserOperation,
  SliceWalletRotationEntry,
  SliceWalletRotationLog
} from "../types/rotation"
import { assertSliceWalletRotationLog } from "./log"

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
    throw new Error(`Rotation log field ${field} is not hex.`)
  return value
}

const readAddress = (value: unknown, field: string) => {
  if (typeof value !== "string" || !isAddress(value))
    throw new Error(`Rotation log field ${field} is not an address.`)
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

/** A log as JSON: quantities as hex strings. */
export const serializeSliceWalletRotationLog = (
  log: SliceWalletRotationLog
) => ({
  account: log.account,
  creation: log.creation,
  entries: log.entries.map((entry) => ({
    callData: entry.callData,
    nonce: toHex(entry.nonce),
    operations: entry.operations.map(({ group, userOperation }) => ({
      group,
      userOperation: serializeSliceWalletReplayableUserOperation(userOperation)
    }))
  }))
})

/** A log read back from JSON, checked as every chain relies on it. */
export const parseSliceWalletRotationLog = (
  value: unknown
): SliceWalletRotationLog => {
  if (
    !isRecord(value) ||
    !isRecord(value.creation) ||
    !Array.isArray(value.entries)
  )
    throw new Error("A rotation log is not an object.")
  const log: SliceWalletRotationLog = {
    account: readAddress(value.account, "account"),
    creation: {
      account: readAddress(value.creation.account, "creation.account"),
      factory: readAddress(value.creation.factory, "creation.factory"),
      factoryData: readHex(value.creation.factoryData, "creation.factoryData")
    },
    entries: value.entries.map((entry): SliceWalletRotationEntry => {
      if (!isRecord(entry) || !Array.isArray(entry.operations))
        throw new Error("A rotation entry is not an object.")
      return {
        callData: readHex(entry.callData, "callData"),
        nonce: hexToBigInt(readHex(entry.nonce, "nonce")),
        operations: entry.operations.map((operation) => {
          if (!isRecord(operation) || typeof operation.group !== "string")
            throw new Error("A rotation entry's operation is not an object.")
          return {
            group: operation.group,
            userOperation: parseSliceWalletReplayableUserOperation(
              operation.userOperation
            )
          }
        })
      }
    })
  }
  assertSliceWalletRotationLog(log)
  return log
}
