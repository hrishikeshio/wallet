import {
  bytesToHex,
  bytesToString,
  concat,
  getAddress,
  hexToBytes,
  slice,
  stringToBytes
} from "viem"
import { z } from "zod/mini"
import { sliceWalletOwnerKeyPattern } from "./protocol/ownerKey"
import {
  getSliceWalletRecoveryNonceKey,
  parseSliceWalletRecoveryNonce
} from "./recovery"
import {
  check,
  fromBase64Url,
  reader,
  recoveryLinkCheckLength,
  toBase64Url,
  uint
} from "./recoveryEncoding"
import {
  packRecoverySignature,
  recoveryFinishSignatureLimit,
  unpackRecoverySignature
} from "./recoverySignatureEncoding"
import type { SliceWalletRecoveryFinish } from "./types"

const compactPrefix = "SLF3-"
/**
 * The format's version: 5 carries an owner's two keys and 3-byte signature
 * lengths, which a finish with leanSPHINCS approvals needs.
 */
const compactVersion = 5
/** The longest finish link: its fields, its signature and its check, in base64url. */
export const recoveryFinishLinkLimit =
  compactPrefix.length +
  Math.ceil(((512 + recoveryFinishSignatureLimit) * 4) / 3)
const finishSchema = z.strictObject({
  account: z.string().check(z.regex(/^0x[0-9a-fA-F]{40}$/)),
  chainIds: z
    .array(
      z
        .number()
        .check(z.int(), z.minimum(1), z.maximum(Number.MAX_SAFE_INTEGER))
    )
    .check(z.minLength(1), z.maxLength(16)),
  factoryVersion: z.string().check(z.minLength(1), z.maxLength(64)),
  replacement: z.strictObject({
    credentialIdHash: z.string().check(z.regex(/^0x[0-9a-fA-F]{64}$/)),
    publicKey: z.string().check(z.regex(sliceWalletOwnerKeyPattern)),
    salt: z.string().check(z.regex(/^0x[0-9a-fA-F]{64}$/))
  }),
  nonce: z.bigint(),
  permissionId: z.string().check(z.regex(/^0x[0-9a-fA-F]{8}$/)),
  signature: z
    .string()
    .check(
      z.regex(/^0x(?:[0-9a-fA-F]{2})+$/),
      z.maxLength(2 + recoveryFinishSignatureLimit * 2)
    )
})

export const assertSliceWalletRecoveryFinish = (
  finish: SliceWalletRecoveryFinish
) => {
  finishSchema.parse(finish)
  if (new Set(finish.chainIds).size !== finish.chainIds.length)
    throw new Error("The recovery finish's chains are invalid.")
  // The execution of a request: sequence 1 of the request's own key.
  const key = parseSliceWalletRecoveryNonce(finish.nonce)
  if (
    key === null ||
    key.sequence !== 1n ||
    key.permissionId.toLowerCase() !== finish.permissionId.toLowerCase()
  )
    throw new Error("The recovery finish's nonce isn't a request's execution.")
  if (stringToBytes(finish.factoryVersion).length > 64)
    throw new Error("The recovery finish's account version is invalid.")
}

const chainBytes = (chainId: number) => {
  let value = BigInt(chainId)
  const bytes: number[] = []
  do {
    const byte = Number(value & 0x7fn)
    value >>= 7n
    bytes.push(value === 0n ? byte : byte | 0x80)
  } while (value !== 0n)
  return bytesToHex(Uint8Array.from(bytes))
}

const readChain = (read: ReturnType<typeof reader>) => {
  let value = 0n
  for (let index = 0; index < 8; index++) {
    const byte = read.uint(1)
    value |= (byte & 0x7fn) << BigInt(index * 7)
    if ((byte & 0x80n) === 0n) {
      if (value > BigInt(Number.MAX_SAFE_INTEGER) || (index > 0 && byte === 0n))
        throw new Error("Bad chain id.")
      return Number(value)
    }
  }
  throw new Error("Chain id too long.")
}

/**
 * A compact, self-contained v5 finish. Of the nonce it carries the request's
 * 2-byte nonce key alone: the rest of the key is the permission's, and an
 * execution's sequence is always 1. The public-key prefix is reconstructed
 * too; ABI zeroes are packed only when this saves bytes.
 */
export const encodeSliceWalletRecoveryFinish = (
  finish: SliceWalletRecoveryFinish
) => {
  assertSliceWalletRecoveryFinish(finish)
  const requestKey = parseSliceWalletRecoveryNonce(finish.nonce)?.requestKey
  if (requestKey === undefined)
    throw new Error("The recovery finish's nonce isn't a request's execution.")
  const signature = hexToBytes(finish.signature)
  const packed = packRecoverySignature(signature)
  const compressed = packed.length < signature.length
  const payload = compressed ? packed : signature
  const factory = stringToBytes(finish.factoryVersion)
  const body = concat([
    uint(compactVersion, 1),
    getAddress(finish.account),
    uint(finish.chainIds.length, 1),
    ...finish.chainIds.map(chainBytes),
    uint(factory.length, 1),
    bytesToHex(factory),
    finish.permissionId,
    uint(requestKey, 2),
    finish.replacement.credentialIdHash,
    slice(finish.replacement.publicKey, 1),
    finish.replacement.salt,
    uint(compressed ? 1 : 0, 1),
    uint(signature.length, 3),
    uint(payload.length, 3),
    bytesToHex(payload)
  ])
  return `${compactPrefix}${toBase64Url(hexToBytes(concat([body, check(body)])))}`
}

/** Decodes the compact finish; the caller also validates the rebuilt operation. */
export const readSliceWalletRecoveryFinish = (
  fragment: string
): SliceWalletRecoveryFinish => {
  const text = fragment.replace(/^#/, "").trim()
  if (!text.startsWith(compactPrefix)) throw new Error("Bad finish prefix.")
  if (text.length > recoveryFinishLinkLimit)
    throw new Error("Finish link too long.")
  const bytes = fromBase64Url(text.slice(compactPrefix.length))
  if (bytes.length <= recoveryLinkCheckLength) throw new Error("Too short.")
  const body = bytesToHex(bytes.slice(0, -recoveryLinkCheckLength))
  if (bytesToHex(bytes.slice(-recoveryLinkCheckLength)) !== check(body))
    throw new Error("Finish check mismatch.")
  const read = reader(hexToBytes(body))
  if (Number(read.uint(1)) !== compactVersion)
    throw new Error("Bad finish version.")
  const account = getAddress(read.hex(20))
  const chains = Number(read.uint(1))
  if (chains < 1 || chains > 16) throw new Error("Bad chain count.")
  const chainIds = Array.from({ length: chains }, () => readChain(read))
  const factoryLength = Number(read.uint(1))
  if (factoryLength < 1 || factoryLength > 64)
    throw new Error("Bad factory version.")
  const factoryVersion = bytesToString(read.take(factoryLength))
  const permissionId = read.hex(4)
  const nonce =
    (getSliceWalletRecoveryNonceKey({
      permissionId,
      requestKey: read.uint(2)
    }) <<
      64n) |
    1n
  const replacement = {
    credentialIdHash: read.hex(32),
    publicKey: concat(["0x04", read.hex(96)]),
    salt: read.hex(32)
  }
  const mode = read.uint(1)
  const length = Number(read.uint(3))
  const packedLength = Number(read.uint(3))
  if (
    mode > 1n ||
    length < 1 ||
    length > recoveryFinishSignatureLimit ||
    packedLength < 1 ||
    packedLength > length ||
    (mode === 0n && packedLength !== length) ||
    (mode === 1n && packedLength === length)
  )
    throw new Error("Bad signature encoding.")
  const packed = read.take(packedLength)
  const signature = bytesToHex(
    mode === 1n ? unpackRecoverySignature(packed, length) : packed
  )
  if (!read.done()) throw new Error("Trailing finish data.")
  const finish: SliceWalletRecoveryFinish = {
    account,
    chainIds,
    factoryVersion,
    nonce,
    permissionId,
    replacement,
    signature
  }
  // One canonical encoding prevents equivalent fragments with different wire identities.
  if (encodeSliceWalletRecoveryFinish(finish) !== text)
    throw new Error("Noncanonical finish.")
  assertSliceWalletRecoveryFinish(finish)
  return finish
}
