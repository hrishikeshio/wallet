import { type Address, type Hex, hexToBytes, isAddress, isHex } from "viem"
import { parseSliceWalletUnsignedUserOperation } from "../frame/protocol"
import type { SliceWalletProtocolValue } from "../protocol"
import type {
  SliceWalletCheckoutCeremonyApprovedMessage,
  SliceWalletCheckoutCeremonyRequest,
  SliceWalletCheckoutCeremonyStatusMessage
} from "../types"

type ProtocolRecord = { readonly [key: string]: SliceWalletProtocolValue }

const record = (
  value: SliceWalletProtocolValue,
  label: string
): ProtocolRecord => {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new Error(`${label} must be an object.`)
  }
  return value as ProtocolRecord
}

const assertKeys = (
  value: ProtocolRecord,
  required: readonly string[],
  optional: readonly string[] = []
) => {
  const allowed = new Set([...required, ...optional])
  if (
    required.some((key) => !(key in value)) ||
    Object.keys(value).some((key) => !allowed.has(key))
  ) {
    throw new Error("Checkout ceremony protocol fields are invalid.")
  }
}

const hexValue = (
  value: SliceWalletProtocolValue,
  label: string,
  bytes?: number
) => {
  if (!isHex(value, { strict: true })) throw new Error(`${label} is invalid.`)
  if (bytes !== undefined && hexToBytes(value).length !== bytes) {
    throw new Error(`${label} is invalid.`)
  }
  return value as Hex
}

const integerString = (value: SliceWalletProtocolValue, label: string) => {
  if (typeof value !== "string" || !/^\d+$/.test(value)) {
    throw new Error(`${label} is invalid.`)
  }
  return BigInt(value).toString()
}

export const parseSliceWalletCheckoutCeremonyRequest = (
  value: SliceWalletProtocolValue
): SliceWalletCheckoutCeremonyRequest => {
  const input = record(value, "Checkout request")
  assertKeys(
    input,
    [
      "account",
      "authorization",
      "chainId",
      "nonce",
      "type",
      "userOperation",
      "userOperationHash",
      "version"
    ],
    ["contextProof", "simulationSignature"]
  )
  if (
    input.type !== "slice-wallet:checkout-request" ||
    input.version !== 1 ||
    typeof input.account !== "string" ||
    !isAddress(input.account) ||
    typeof input.chainId !== "number" ||
    !Number.isSafeInteger(input.chainId) ||
    input.chainId <= 0
  ) {
    throw new Error("Checkout request is invalid.")
  }
  const authorization = record(input.authorization, "Checkout authorization")
  assertKeys(
    authorization,
    ["allowanceUsdMicros", "expiresAt", "remainingUsdMicros"],
    ["budgetPeriodSec"]
  )
  const budgetPeriodSec = authorization.budgetPeriodSec
  if (
    typeof authorization.expiresAt !== "number" ||
    !Number.isSafeInteger(authorization.expiresAt) ||
    authorization.expiresAt <= 0 ||
    (budgetPeriodSec !== undefined &&
      (typeof budgetPeriodSec !== "number" ||
        !Number.isSafeInteger(budgetPeriodSec) ||
        budgetPeriodSec <= 0))
  ) {
    throw new Error("Checkout authorization is invalid.")
  }
  let contextProof: SliceWalletCheckoutCeremonyRequest["contextProof"]
  if (input.contextProof !== undefined) {
    const proof = record(input.contextProof, "Checkout context proof")
    assertKeys(proof, [
      "challenge",
      "delegationId",
      "expiresAt",
      "proofSignature"
    ])
    if (
      typeof proof.delegationId !== "string" ||
      proof.delegationId.length === 0 ||
      proof.delegationId.length > 200 ||
      typeof proof.expiresAt !== "number" ||
      !Number.isSafeInteger(proof.expiresAt) ||
      proof.expiresAt <= 0
    ) {
      throw new Error("Checkout context proof is invalid.")
    }
    contextProof = {
      challenge: hexValue(proof.challenge, "Checkout context challenge", 32),
      delegationId: proof.delegationId,
      expiresAt: proof.expiresAt,
      proofSignature: hexValue(
        proof.proofSignature,
        "Checkout context signature"
      )
    }
  }
  return {
    account: input.account as Address,
    authorization: {
      allowanceUsdMicros: integerString(
        authorization.allowanceUsdMicros,
        "Checkout allowance"
      ),
      ...(typeof budgetPeriodSec === "number" ? { budgetPeriodSec } : {}),
      expiresAt: authorization.expiresAt,
      remainingUsdMicros: integerString(
        authorization.remainingUsdMicros,
        "Remaining checkout allowance"
      )
    },
    ...(contextProof === undefined ? {} : { contextProof }),
    chainId: input.chainId,
    nonce: hexValue(input.nonce, "Checkout nonce", 32),
    ...(input.simulationSignature === undefined
      ? {}
      : {
          simulationSignature: hexValue(
            input.simulationSignature,
            "Checkout simulation signature"
          )
        }),
    type: input.type,
    userOperation: parseSliceWalletUnsignedUserOperation(input.userOperation),
    userOperationHash: hexValue(
      input.userOperationHash,
      "User operation hash",
      32
    ),
    version: 1
  }
}

export const parseSliceWalletCheckoutCeremonyApprovedMessage = (
  value: SliceWalletProtocolValue
): SliceWalletCheckoutCeremonyApprovedMessage => {
  const input = record(value, "Checkout approval")
  assertKeys(input, ["nonce", "type", "userOperationHash", "version"])
  if (input.type !== "slice-wallet:checkout-approved" || input.version !== 1) {
    throw new Error("Checkout approval is invalid.")
  }
  return {
    nonce: hexValue(input.nonce, "Checkout nonce", 32),
    type: input.type,
    userOperationHash: hexValue(
      input.userOperationHash,
      "User operation hash",
      32
    ),
    version: 1
  }
}

export const parseSliceWalletCheckoutCeremonyStatusMessage = (
  value: SliceWalletProtocolValue
): SliceWalletCheckoutCeremonyStatusMessage => {
  const input = record(value, "Checkout status")
  assertKeys(
    input,
    ["nonce", "status", "type", "userOperationHash", "version"],
    ["message", "transactionHash"]
  )
  const statuses: SliceWalletCheckoutCeremonyStatusMessage["status"][] = [
    "signing",
    "co_signing",
    "submitting",
    "confirmed",
    "failed"
  ]
  if (
    input.type !== "slice-wallet:checkout-status" ||
    input.version !== 1 ||
    typeof input.status !== "string" ||
    !statuses.includes(
      input.status as SliceWalletCheckoutCeremonyStatusMessage["status"]
    ) ||
    (input.message !== undefined && typeof input.message !== "string")
  ) {
    throw new Error("Checkout status is invalid.")
  }
  return {
    ...(typeof input.message === "string" ? { message: input.message } : {}),
    nonce: hexValue(input.nonce, "Checkout nonce", 32),
    status: input.status as SliceWalletCheckoutCeremonyStatusMessage["status"],
    ...(input.transactionHash === undefined
      ? {}
      : {
          transactionHash: hexValue(
            input.transactionHash,
            "Checkout transaction hash",
            32
          )
        }),
    type: input.type,
    userOperationHash: hexValue(
      input.userOperationHash,
      "User operation hash",
      32
    ),
    version: 1
  }
}
