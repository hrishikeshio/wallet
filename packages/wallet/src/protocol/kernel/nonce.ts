import { type Address, concat, type Hex, pad, slice, toHex } from "viem"
import { readContract } from "viem/actions"
import type { SliceKernelClient } from "../types/kernel"
import { kernelEntryPointNonceAbi } from "./abi"
import {
  kernelEntryPoint,
  kernelValidationMode,
  kernelValidationType
} from "./constants"

export const getKernelRootNonceKey = (customKey = 0n) => {
  assertKernelCustomKey(customKey)
  return customKey
}

/**
 * The root's replayable key: Kernel hands the root validator the
 * chain-agnostic UserOperation hash (mode bit 0x40), so one signature covers
 * every chain whose operation is byte-identical. A key apart from the root's
 * ordinary key 0, so the two sequences never interleave.
 */
export const getKernelReplayableRootNonceKey = (customKey = 0n) => {
  assertKernelCustomKey(customKey)
  return toKernelNonceKey(
    concat([
      toHex(kernelValidationMode.replayable, { size: 1 }),
      toHex(kernelValidationType.root, { size: 1 }),
      pad("0x", { size: 20 }),
      toHex(customKey, { size: 2 })
    ])
  )
}

const getKernelValidationModeByte = ({
  enable,
  replayable
}: {
  enable: boolean
  replayable: boolean
}) =>
  (enable ? kernelValidationMode.enable : kernelValidationMode.normal) |
  (replayable ? kernelValidationMode.replayable : kernelValidationMode.normal)

export const getKernelValidatorNonceKey = ({
  customKey = 0n,
  enable = false,
  replayable = false,
  validator
}: {
  customKey?: bigint
  enable?: boolean
  /** The validator checks the chain-agnostic UserOperation hash. */
  replayable?: boolean
  validator: Address
}) => {
  assertKernelCustomKey(customKey)
  return toKernelNonceKey(
    concat([
      toHex(getKernelValidationModeByte({ enable, replayable }), { size: 1 }),
      toHex(kernelValidationType.validator, { size: 1 }),
      validator,
      toHex(customKey, { size: 2 })
    ])
  )
}

export const getKernelPermissionNonceKey = ({
  customKey = 0n,
  enable = false,
  permissionId,
  replayable = false
}: {
  customKey?: bigint
  enable?: boolean
  permissionId: Hex
  /** The permission's signer checks the chain-agnostic UserOperation hash. */
  replayable?: boolean
}) => {
  assertKernelCustomKey(customKey)
  if (sizePermissionId(permissionId) !== 4) {
    throw new Error("Kernel permission id must be four bytes.")
  }
  return toKernelNonceKey(
    concat([
      toHex(getKernelValidationModeByte({ enable, replayable }), { size: 1 }),
      toHex(kernelValidationType.permission, { size: 1 }),
      pad(permissionId, { dir: "right", size: 20 }),
      toHex(customKey, { size: 2 })
    ])
  )
}

const sizePermissionId = (value: Hex) => (value.length - 2) / 2

const assertKernelCustomKey = (customKey: bigint) => {
  if (customKey < 0n || customKey > 65_535n) {
    throw new Error("Kernel custom nonce key must fit in two bytes.")
  }
}

const toKernelNonceKey = (key: Hex) => BigInt(key)

export const decodeKernelNonce = (nonce: bigint) => {
  const encoded = toHex(nonce, { size: 32 })
  const validationMode = Number(BigInt(slice(encoded, 0, 1)))
  const validationType = Number(BigInt(slice(encoded, 1, 2)))
  return {
    customKey: BigInt(slice(encoded, 22, 24)),
    permissionId:
      validationType === kernelValidationType.permission
        ? slice(encoded, 2, 6)
        : undefined,
    sequence: BigInt(slice(encoded, 24, 32)),
    validationMode,
    validationType,
    validator:
      validationType === kernelValidationType.validator
        ? (slice(encoded, 2, 22) as Address)
        : undefined
  }
}

/**
 * A nonce on a permission's replayable key, in its one canonical form, or
 * null for any other. Kernel reads a permission nonce's mode byte and the
 * permission id alone: the sixteen bytes after the id and the 2-byte nonce
 * key (`customKey`) only tell EntryPoint sequences apart. Canonical is mode
 * 0x40 exactly and those sixteen bytes zero, so each permission has one key
 * per `customKey`, each a sequence of its own starting at 0.
 */
export const parseKernelReplayablePermissionNonce = (nonce: bigint) => {
  if (nonce < 0n || nonce >> 256n !== 0n) return null
  const { customKey, permissionId, sequence, validationMode, validationType } =
    decodeKernelNonce(nonce)
  if (
    validationMode !== kernelValidationMode.replayable ||
    validationType !== kernelValidationType.permission ||
    permissionId === undefined ||
    splitKernelNonce(nonce).key !==
      getKernelPermissionNonceKey({ customKey, permissionId, replayable: true })
  )
    return null
  return { customKey, permissionId, sequence }
}

/** Kernel's `isReplayable`: the operation is signed over the chain-agnostic hash. */
export const isKernelReplayableValidationMode = (validationMode: number) =>
  (validationMode & kernelValidationMode.replayable) !== 0

/** The 192-bit EntryPoint key and the 64-bit sequence of a full nonce. */
export const splitKernelNonce = (nonce: bigint) => ({
  key: nonce >> 64n,
  sequence: nonce & 0xffffffffffffffffn
})

export const getKernelEntryPointNonce = ({
  account,
  client,
  key
}: {
  account: Address
  client: SliceKernelClient
  key: bigint
}) =>
  readContract(client, {
    abi: kernelEntryPointNonceAbi,
    address: kernelEntryPoint.address,
    args: [account, key],
    functionName: "getNonce"
  })
