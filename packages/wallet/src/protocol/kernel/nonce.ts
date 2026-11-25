import { iEntryPointAbi } from "@slicekit/abi/wallet"
import { type Address, concat, type Hex, pad, slice, toHex } from "viem"
import { readContract } from "viem/actions"
import type { SliceKernelClient } from "../types/kernel"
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

/**
 * The nonce's mode byte: 0x00, 0x08 (`enable`), 0x0c (`enable` with
 * `enableReplayable`), and each with 0x40 (`replayable`).
 */
const getKernelValidationModeByte = ({
  enable,
  enableReplayable,
  replayable
}: {
  enable: boolean
  enableReplayable: boolean
  replayable: boolean
}) => {
  if (enableReplayable && !enable) {
    throw new Error("A replayable enable approval needs enable mode.")
  }
  return (
    (enableReplayable
      ? kernelValidationMode.enableReplayable
      : enable
        ? kernelValidationMode.enable
        : kernelValidationMode.normal) |
    (replayable ? kernelValidationMode.replayable : kernelValidationMode.normal)
  )
}

export const getKernelValidatorNonceKey = ({
  customKey = 0n,
  enable = false,
  enableReplayable = false,
  replayable = false,
  validator
}: {
  customKey?: bigint
  enable?: boolean
  /** With `enable`: Kernel checks the enable approval without the chain id. */
  enableReplayable?: boolean
  /** The validator checks the chain-agnostic UserOperation hash. */
  replayable?: boolean
  validator: Address
}) => {
  assertKernelCustomKey(customKey)
  return toKernelNonceKey(
    concat([
      toHex(
        getKernelValidationModeByte({ enable, enableReplayable, replayable }),
        { size: 1 }
      ),
      toHex(kernelValidationType.validator, { size: 1 }),
      validator,
      toHex(customKey, { size: 2 })
    ])
  )
}

export const getKernelPermissionNonceKey = ({
  customKey = 0n,
  enable = false,
  enableReplayable = false,
  feeWindow = 0n,
  permissionId,
  replayable = false
}: {
  customKey?: bigint
  enable?: boolean
  /**
   * With `enable`: Kernel checks the enable approval without the chain id
   * (mode 0x0c), so the one approval installs the permission on every chain.
   * The operation is still signed for its own chain unless `replayable`.
   */
  enableReplayable?: boolean
  /**
   * The fee period GasPolicy charges the operation to, in the six bytes
   * after the permission id (`getKernelPermissionFeeWindow`): Kernel reads
   * the id alone, so they key the operation's sequence, and the signer signs
   * them with the rest of the nonce. Zero where the grant has none.
   */
  feeWindow?: bigint
  permissionId: Hex
  /** The permission's signer checks the chain-agnostic UserOperation hash. */
  replayable?: boolean
}) => {
  assertKernelCustomKey(customKey)
  if (sizePermissionId(permissionId) !== 4) {
    throw new Error("Kernel permission id must be four bytes.")
  }
  if (feeWindow < 0n || feeWindow >= 1n << 48n) {
    throw new Error("Kernel fee window must fit in six bytes.")
  }
  return toKernelNonceKey(
    concat([
      toHex(
        getKernelValidationModeByte({ enable, enableReplayable, replayable }),
        { size: 1 }
      ),
      toHex(kernelValidationType.permission, { size: 1 }),
      permissionId,
      toHex(feeWindow, { size: 6 }),
      pad("0x", { size: 10 }),
      toHex(customKey, { size: 2 })
    ])
  )
}

/**
 * The fee period a permission nonce names, in the six bytes after the
 * permission id (`getKernelPermissionNonceKey`'s `feeWindow`).
 */
export const getKernelNonceFeeWindow = (nonce: bigint) =>
  (nonce >> 160n) & ((1n << 48n) - 1n)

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

/** Kernel's `isEnable`: the signature carries modules to install and their approval. */
export const isKernelEnableValidationMode = (validationMode: number) =>
  (validationMode & kernelValidationMode.enable) !== 0

/**
 * Kernel's `isEnableReplayable` in enable mode: the approval of the modules
 * is checked without the chain id.
 */
export const isKernelEnableReplayableValidationMode = (
  validationMode: number
) =>
  (validationMode & kernelValidationMode.enableReplayable) ===
  kernelValidationMode.enableReplayable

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
    abi: iEntryPointAbi,
    address: kernelEntryPoint.address,
    args: [account, key],
    functionName: "getNonce"
  })
