import {
  type Address,
  bytesToHex,
  concatBytes,
  decodeAbiParameters,
  encodeAbiParameters,
  getAddress,
  hexToBytes,
  isAddress,
  isHex,
  sha256,
  size,
  stringToBytes
} from "viem"
import { kernelInstallAbiParameter } from "./protocol/kernel/abi"
import {
  encodeSliceWalletOwnerKey,
  readSliceWalletOwnerKey,
  sliceWalletOwnerKeyPattern
} from "./protocol/ownerKey"
import {
  normalizeSliceWalletRecoveryGuardians,
  sliceWalletRecoveryGuardianLimit
} from "./protocol/recovery"
import type { SliceWalletRecoveryGuardians } from "./protocol/types/recovery"
import {
  packRecoverySignature,
  unpackRecoverySignature
} from "./recoverySignatureEncoding"
import type { SliceWalletRecoveryCodePayload } from "./types"

/*
 * A recovery code, in Crockford base32 after `SLW-`: its body, then the
 * first 4 bytes of the SHA-256 of `SLW` and the body. The body:
 *   0   chain id (4)          4  account (20)       24  recovery seed (32)
 *   56  account index (1)     57 credential id hash (32)
 *   89  the owner's passkey key (65)
 *   154 1 when genesis installs follow, else 0
 *   155 the format's version, 3: the account's guardians, where 2 held the
 *       code alone and 1 a secp256k1 key in place of the seed
 *   156 the owner's leanSPHINCS key (32)
 *   188 the account's guardians: the threshold (3), their count (1), then
 *       each one's id (20) and weight (3), in ascending id
 *   then the genesis installs, when byte 154 says so: packed (1), their
 *   length (2), their encoded length (2), then the encoded bytes
 *   then zero bytes, fewer than 5, so the code is whole base32 groups
 * Every number is big-endian.
 */
const recoveryCodePrefix = "SLW"
const recoveryCodeAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
/** The bytes before the owner's leanSPHINCS key, the version among them. */
const recoveryCodeVersionedBytes = 156
const recoveryCodeChecksumBytes = 4
/** Enough characters to read any version's version byte. */
const recoveryCodeEncodedCharacters = 256
const recoveryCodeVersion = 3
/** The body up to the guardians: the owner's leanSPHINCS key ends it. */
const recoveryCodeFixedBytes = recoveryCodeVersionedBytes + 32
/** The threshold and count before the guardians, and each guardian's bytes. */
const guardiansHeaderBytes = 4
const guardianBytes = 23
/** The most bytes of genesis installs a code carries, before packing. */
const genesisInstallsLimit = 4096
const maximumRecoveryCodeCharacters =
  Math.ceil(
    (recoveryCodeFixedBytes +
      guardiansHeaderBytes +
      sliceWalletRecoveryGuardianLimit * guardianBytes +
      5 +
      genesisInstallsLimit +
      4 +
      recoveryCodeChecksumBytes) /
      5
  ) * 8
const initConfigParameters = [
  { ...kernelInstallAbiParameter, name: "installs", type: "tuple[]" }
] as const

const encodeBase32 = (bytes: Uint8Array) => {
  let bits = 0
  let buffer = 0
  let encoded = ""
  for (const byte of bytes) {
    buffer = (buffer << 8) | byte
    bits += 8
    while (bits >= 5) {
      bits -= 5
      encoded += recoveryCodeAlphabet[(buffer >> bits) & 31]
      buffer &= (1 << bits) - 1
    }
  }
  if (bits !== 0) {
    encoded += recoveryCodeAlphabet[(buffer << (5 - bits)) & 31]
  }
  return encoded
}

const decodeBase32 = (encoded: string) => {
  const bytes = new Uint8Array((encoded.length * 5) / 8)
  let bits = 0
  let buffer = 0
  let offset = 0
  for (const character of encoded) {
    const value = recoveryCodeAlphabet.indexOf(character)
    if (value < 0)
      throw new Error("Recovery code contains an invalid character.")
    buffer = (buffer << 5) | value
    bits += 5
    if (bits >= 8) {
      bits -= 8
      bytes[offset] = (buffer >> bits) & 0xff
      offset += 1
      buffer &= (1 << bits) - 1
    }
  }
  if (bits !== 0 || offset !== bytes.length) {
    throw new Error("Recovery code has an invalid length.")
  }
  return bytes
}

const checksum = (prefix: string, body: Uint8Array) =>
  hexToBytes(sha256(concatBytes([stringToBytes(prefix), body]))).slice(
    0,
    recoveryCodeChecksumBytes
  )

const formatEncodedBody = (prefix: string, encoded: string) =>
  `${prefix}-${encoded.match(/.{1,6}/g)?.join("-") ?? ""}`

const parseEncodedBody = (code: string) => {
  if (code.length > maximumRecoveryCodeCharacters * 4)
    throw new Error("Recovery code has an invalid length.")
  const normalized = code.trim().toUpperCase()
  if (!normalized.startsWith(recoveryCodePrefix)) {
    throw new Error("Recovery code prefix is invalid.")
  }
  const suffix = normalized.slice(recoveryCodePrefix.length)
  const encoded = (suffix.startsWith("-") ? suffix.slice(1) : suffix)
    .replace(/[-\s]/g, "")
    .replaceAll("O", "0")
    .replace(/[IL]/g, "1")
  if (
    encoded.length < recoveryCodeEncodedCharacters ||
    encoded.length > maximumRecoveryCodeCharacters ||
    encoded.length % 8 !== 0
  ) {
    throw new Error("Recovery code has an invalid length.")
  }
  if (
    [...encoded].some((character) => !recoveryCodeAlphabet.includes(character))
  ) {
    throw new Error("Recovery code contains an invalid character.")
  }
  return encoded
}

const encodeInitConfig = (
  initConfig: NonNullable<SliceWalletRecoveryCodePayload["initConfig"]>
) => {
  if (
    initConfig.length > 16 ||
    initConfig.some(
      (install) =>
        !isAddress(install.module) ||
        install.moduleType < 0n ||
        install.moduleType >= 1n << 256n ||
        [install.moduleData, install.internalData].some(
          (data) =>
            !isHex(data, { strict: true }) ||
            data.length > 2 + genesisInstallsLimit * 2
        )
    )
  )
    throw new Error("Recovery genesis installs are invalid.")
  const raw = hexToBytes(
    encodeAbiParameters(initConfigParameters, [initConfig])
  )
  if (raw.length > genesisInstallsLimit)
    throw new Error("Recovery genesis installs are too large.")
  const packed = packRecoverySignature(raw)
  const compressed = packed.length < raw.length
  const data = compressed ? packed : raw
  const extension = new Uint8Array(5 + data.length)
  const view = new DataView(extension.buffer)
  extension[0] = compressed ? 1 : 0
  view.setUint16(1, raw.length, false)
  view.setUint16(3, data.length, false)
  extension.set(data, 5)
  return extension
}

/** The genesis installs at the start of `bytes`, and the bytes they take. */
const decodeInitConfig = (bytes: Uint8Array) => {
  if (bytes.length < 5)
    throw new Error("Recovery genesis installs are truncated.")
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength)
  const mode = bytes[0]
  const length = view.getUint16(1, false)
  const encodedLength = view.getUint16(3, false)
  if (
    (mode !== 0 && mode !== 1) ||
    length < 1 ||
    length > genesisInstallsLimit ||
    encodedLength < 1 ||
    encodedLength > length ||
    (mode === 0 && encodedLength !== length) ||
    (mode === 1 && encodedLength === length) ||
    bytes.length < 5 + encodedLength
  )
    throw new Error("Recovery genesis installs are invalid.")
  const data = bytes.slice(5, 5 + encodedLength)
  const raw = mode === 1 ? unpackRecoverySignature(data, length) : data
  const encoded = bytesToHex(raw)
  const [installs] = decodeAbiParameters(initConfigParameters, encoded)
  if (
    installs.length > 16 ||
    encodeAbiParameters(initConfigParameters, [installs]) !== encoded
  )
    throw new Error("Recovery genesis installs are not canonical.")
  return { installs, length: 5 + encodedLength }
}

/** The account's guardians as the code carries them. */
const encodeGuardians = (recoveryGuardians: SliceWalletRecoveryGuardians) => {
  const { guardians, threshold } =
    normalizeSliceWalletRecoveryGuardians(recoveryGuardians)
  const bytes = new Uint8Array(
    guardiansHeaderBytes + guardians.length * guardianBytes
  )
  const uint24 = (value: number, at: number) =>
    bytes.set([value >> 16, (value >> 8) & 0xff, value & 0xff], at)
  uint24(threshold, 0)
  bytes[3] = guardians.length
  guardians.forEach(({ address, weight }, index) => {
    const at = guardiansHeaderBytes + index * guardianBytes
    bytes.set(hexToBytes(address), at)
    uint24(weight, at + 20)
  })
  return bytes
}

/** The guardians at the start of `bytes`, and the bytes they take. */
const decodeGuardians = (bytes: Uint8Array) => {
  const uint24 = (at: number) =>
    ((bytes[at] ?? 0) << 16) |
    ((bytes[at + 1] ?? 0) << 8) |
    (bytes[at + 2] ?? 0)
  const count = bytes[3] ?? 0
  const length = guardiansHeaderBytes + count * guardianBytes
  if (bytes.length < length)
    throw new Error("Recovery code has an invalid length.")
  try {
    return {
      length,
      recoveryGuardians: normalizeSliceWalletRecoveryGuardians({
        guardians: Array.from({ length: count }, (_, index) => {
          const at = guardiansHeaderBytes + index * guardianBytes
          return {
            address: bytesToHex(bytes.slice(at, at + 20)),
            weight: uint24(at + 20)
          }
        }),
        threshold: uint24(0)
      })
    }
  } catch {
    throw new Error("Recovery code guardians are invalid.")
  }
}

const validateRecoveryCodeBase = ({
  account,
  chainId,
  recoverySeed
}: SliceWalletRecoveryCodePayload) => {
  if (!Number.isSafeInteger(chainId) || chainId <= 0 || chainId > 0xffffffff) {
    throw new Error("Recovery chain id must be a non-zero uint32.")
  }
  if (!isAddress(account)) throw new Error("Recovery account is invalid.")
  if (!isHex(recoverySeed, { strict: true }) || size(recoverySeed) !== 32)
    throw new Error("Recovery seed is invalid.")
  return hexToBytes(recoverySeed)
}

export const encodeSliceWalletRecoveryCode = (
  payload: SliceWalletRecoveryCodePayload
) => {
  const recoverySeed = validateRecoveryCodeBase(payload)
  if (
    !Number.isInteger(payload.accountIndex) ||
    payload.accountIndex < 0 ||
    payload.accountIndex > 31
  ) {
    throw new Error("Recovery account index must be between 0 and 31.")
  }
  const credentialIdHash = hexToBytes(payload.credentialIdHash)
  if (credentialIdHash.length !== 32) {
    throw new Error("Recovery credential id hash is invalid.")
  }
  if (!sliceWalletOwnerKeyPattern.test(payload.credentialPublicKey)) {
    throw new Error("Recovery credential public key is invalid.")
  }
  const { leanSphincs, passkey } = readSliceWalletOwnerKey(
    payload.credentialPublicKey
  )
  const fixed = new Uint8Array(recoveryCodeFixedBytes)
  new DataView(fixed.buffer).setUint32(0, payload.chainId, false)
  fixed.set(hexToBytes(payload.account), 4)
  fixed.set(recoverySeed, 24)
  fixed[56] = payload.accountIndex
  fixed.set(credentialIdHash, 57)
  fixed.set(hexToBytes(passkey), 89)
  fixed[154] = payload.initConfig === undefined ? 0 : 1
  fixed[155] = recoveryCodeVersion
  fixed.set(hexToBytes(leanSphincs), recoveryCodeVersionedBytes)
  const content = concatBytes([
    fixed,
    encodeGuardians(payload.recoveryGuardians),
    payload.initConfig === undefined
      ? new Uint8Array()
      : encodeInitConfig(payload.initConfig)
  ])
  const body = concatBytes([
    content,
    new Uint8Array((5 - ((content.length + recoveryCodeChecksumBytes) % 5)) % 5)
  ])
  return formatEncodedBody(
    recoveryCodePrefix,
    encodeBase32(concatBytes([body, checksum(recoveryCodePrefix, body)]))
  )
}

export const parseSliceWalletRecoveryCode = (
  code: string
): SliceWalletRecoveryCodePayload => {
  const decoded = decodeBase32(parseEncodedBody(code))
  if (decoded.length < recoveryCodeVersionedBytes + recoveryCodeChecksumBytes) {
    throw new Error("Recovery code has an invalid length.")
  }
  const body = decoded.slice(0, -recoveryCodeChecksumBytes)
  const expectedChecksum = checksum(recoveryCodePrefix, body)
  const actualChecksum = decoded.slice(-recoveryCodeChecksumBytes)
  if (
    !expectedChecksum.every((byte, index) => byte === actualChecksum[index])
  ) {
    throw new Error("Recovery code checksum does not match. Check for a typo.")
  }
  if (body[155] !== recoveryCodeVersion)
    throw new Error("This recovery code is from an earlier version.")
  if (body.length < recoveryCodeFixedBytes + guardiansHeaderBytes)
    throw new Error("Recovery code has an invalid length.")
  const chainId = new DataView(body.buffer, body.byteOffset, 4).getUint32(
    0,
    false
  )
  if (chainId === 0) throw new Error("Recovery chain id must be non-zero.")
  const account = getAddress(bytesToHex(body.slice(4, 24)))
  const recoverySeed = bytesToHex(body.slice(24, 56))
  const accountIndex = body[56]
  if (accountIndex === undefined || accountIndex > 31) {
    throw new Error("Recovery account index must be between 0 and 31.")
  }
  if (body[154] !== 0 && body[154] !== 1) {
    throw new Error("Recovery code reserved bytes are invalid.")
  }
  const credentialIdHash = bytesToHex(body.slice(57, 89))
  const passkey = bytesToHex(body.slice(89, 154))
  if (hexToBytes(passkey)[0] !== 4) {
    throw new Error("Recovery credential public key is invalid.")
  }
  const credentialPublicKey = encodeSliceWalletOwnerKey({
    leanSphincs: bytesToHex(
      body.slice(recoveryCodeVersionedBytes, recoveryCodeFixedBytes)
    ),
    passkey
  })
  const guardians = decodeGuardians(body.slice(recoveryCodeFixedBytes))
  let end = recoveryCodeFixedBytes + guardians.length
  let initConfig: SliceWalletRecoveryCodePayload["initConfig"]
  if (body[154] === 1) {
    const genesis = decodeInitConfig(body.slice(end))
    initConfig = genesis.installs
    end += genesis.length
  }
  // What follows is the padding alone, which encoding checks below.
  if (body.length - end >= 5)
    throw new Error("Recovery code has an invalid length.")
  const payload = {
    account,
    accountIndex,
    chainId,
    credentialIdHash,
    credentialPublicKey,
    recoveryGuardians: guardians.recoveryGuardians,
    recoverySeed,
    ...(initConfig === undefined ? {} : { initConfig })
  } satisfies SliceWalletRecoveryCodePayload
  if (
    parseEncodedBody(encodeSliceWalletRecoveryCode(payload)) !==
    parseEncodedBody(code)
  )
    throw new Error("Recovery code is not canonical.")
  return payload
}

export const isSliceWalletRecoveryCodeShaped = (code: string) => {
  try {
    parseEncodedBody(code)
    return true
  } catch {
    return false
  }
}

export const sliceWalletRecoveryCodeUsername = (account: Address) =>
  `slice-recovery-${account.toLowerCase()}`
