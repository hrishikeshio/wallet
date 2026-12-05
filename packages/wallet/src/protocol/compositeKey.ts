import { Secp256k1 } from "ox"
import {
  type Address,
  bytesToHex,
  concat,
  type Hex,
  hashTypedData,
  hexToBigInt,
  hexToBytes,
  hexToNumber,
  isAddressEqual,
  numberToHex,
  parseSignature,
  size,
  slice
} from "viem"
import { verifySliceWalletLeanSphincs } from "./leanSphincs"
import { getSliceWalletSignerId, sliceWalletOwnerVerifiers } from "./ownerKey"
import type {
  SliceWalletCompositeKey,
  SliceWalletCompositeSignatureEntry
} from "./types/compositeKey"
import {
  encodeSliceWalletKeyApproval,
  normalizeSliceWalletSecp256k1Signature
} from "./weightedApproval"
import { verifySliceWalletP256KeyApproval } from "./weightedRoot"

/*
 * Composite keys, as CompositeKeyVerifier (ERC-7913) checks them: a key made
 * of member keys, `threshold` of which must sign. A key is
 * `threshold(1) ‖ count(1) ‖ count × (length(2) ‖ member) ‖ salt`, the salt
 * being whatever bytes follow the members. A member is an Ethereum address
 * (20 bytes, checked by ecrecover) or an ERC-7913 signer (a verifier's
 * address, then its key), a composite key's among them. A signature is, for
 * each member that signs, `index(1) ‖ length(2) ‖ signature`, in ascending
 * index, exactly `threshold` of them and nothing after. Members sign
 * `getSliceWalletCompositeKeyDigest`, EIP-712 typed data of the hash under
 * the verifier (`getSliceWalletCompositeKeyTypedData`), which a wallet member
 * signs as such. It names no key, so a member's signature counts under any
 * composite key that holds it. Lengths are big-endian.
 *
 * A weighted approval carries at most 65,535 bytes of signature, so a key
 * whose signing members' signatures, each with its 3 bytes before it, add
 * up to more can't approve there. That isn't checked: a passkey's signature
 * has no fixed length.
 */

const addressBytes = 20
const maxMembers = 255
const maxLength = 0xffff

const isBytes = (value: Hex) => /^0x(?:[0-9a-fA-F]{2})*$/.test(value)

/**
 * A composite key, in lowercase hex. It throws for a threshold of 0 or above
 * the members' count, more than 255 members, a member shorter than an
 * address, longer than 65,535 bytes or the zero address, a member named
 * twice, and anything that isn't whole bytes. No salt is none.
 */
export const encodeSliceWalletCompositeKey = ({
  members,
  salt = "0x",
  threshold
}: SliceWalletCompositeKey): Hex => {
  if (members.length > maxMembers)
    throw new Error("A composite key has at most 255 members.")
  if (
    !Number.isInteger(threshold) ||
    threshold < 1 ||
    threshold > members.length
  )
    throw new Error("A composite key's threshold is from 1 to its members.")
  if (!isBytes(salt)) throw new Error("A composite key's salt is bytes.")
  const named = new Set<string>()
  for (const member of members) {
    if (!isBytes(member) || size(member) < addressBytes)
      throw new Error("A member is an address, or a verifier and its key.")
    if (size(member) > maxLength) throw new Error("A member is too long.")
    if (size(member) === addressBytes && hexToBigInt(member) === 0n)
      throw new Error("A member is never the zero address.")
    if (named.has(member.toLowerCase()))
      throw new Error("A composite key names each member once.")
    named.add(member.toLowerCase())
  }
  return concat([
    numberToHex(threshold, { size: 1 }),
    numberToHex(members.length, { size: 1 }),
    ...members.flatMap((member) => [
      numberToHex(size(member), { size: 2 }),
      member
    ]),
    salt
  ]).toLowerCase() as Hex
}

/**
 * A composite key's threshold, members and salt (`0x` for none). It throws
 * for anything `encodeSliceWalletCompositeKey` wouldn't give, so a key named
 * twice is refused, which the verifier would take.
 */
export const readSliceWalletCompositeKey = (key: Hex) => {
  if (!isBytes(key)) throw new Error("Not a composite key.")
  const bytes = hexToBytes(key)
  if (bytes.length < 2) throw new Error("Not a composite key.")
  const threshold = bytes[0] ?? 0
  const count = bytes[1] ?? 0
  const members: Hex[] = []
  let at = 2
  for (let index = 0; index < count; index++) {
    if (bytes.length < at + 2) throw new Error("Not a composite key.")
    const end = at + 2 + (bytes[at] ?? 0) * 256 + (bytes[at + 1] ?? 0)
    if (bytes.length < end) throw new Error("Not a composite key.")
    members.push(bytesToHex(bytes.slice(at + 2, end)))
    at = end
  }
  const parsed = { members, salt: bytesToHex(bytes.slice(at)), threshold }
  // Encoding checks what was read: what it refuses is no key here.
  encodeSliceWalletCompositeKey(parsed)
  return parsed
}

/**
 * A composite key's ERC-7913 signer, in lowercase hex: the current
 * deployment's CompositeKeyVerifier, then the key. It throws for a
 * malformed key (`readSliceWalletCompositeKey`).
 */
export const getSliceWalletCompositeKeySigner = (key: Hex): Hex => {
  readSliceWalletCompositeKey(key)
  return concat([sliceWalletOwnerVerifiers.composite, key]).toLowerCase() as Hex
}

/** A composite key's id in the weighted modules (`getSliceWalletSignerId` of its signer). */
export const getSliceWalletCompositeKeyId = (key: Hex): Address =>
  getSliceWalletSignerId(getSliceWalletCompositeKeySigner(key))

/**
 * What a composite key's members sign for its signature of the 32-byte
 * `hash`, as EIP-712 typed data a wallet can sign:
 * `CompositeKeyApproval(bytes32 hash)` under the domain
 * `CompositeKeyVerifier`, version `1`, the current deployment's
 * CompositeKeyVerifier and no chain id (the hash binds what its checker
 * needs). It names no key: the same members' approval counts under every
 * composite key that holds them. It throws for a hash of another length.
 */
export const getSliceWalletCompositeKeyTypedData = ({
  hash
}: {
  hash: Hex
}) => {
  if (!isBytes(hash) || size(hash) !== 32)
    throw new Error("A composite key signs a 32-byte hash.")
  return {
    domain: {
      name: "CompositeKeyVerifier",
      verifyingContract: sliceWalletOwnerVerifiers.composite,
      version: "1"
    },
    message: { hash },
    primaryType: "CompositeKeyApproval",
    types: { CompositeKeyApproval: [{ name: "hash", type: "bytes32" }] }
  } as const
}

/**
 * The digest a composite key's members sign for its signature of `hash`:
 * the EIP-712 hash of `getSliceWalletCompositeKeyTypedData`.
 */
export const getSliceWalletCompositeKeyDigest = (input: { hash: Hex }) =>
  hashTypedData(getSliceWalletCompositeKeyTypedData(input))

/**
 * A composite signature from its members' signatures, in ascending index
 * whatever order they're given in. It throws for no signature, an index
 * outside 0–254 or given twice, and a signature longer than 65,535 bytes.
 * Whether they are the key's threshold is the verifier's to check.
 */
export const encodeSliceWalletCompositeSignature = (
  entries: readonly SliceWalletCompositeSignatureEntry[]
): Hex => {
  if (entries.length === 0)
    throw new Error("A composite signature has a member's signature.")
  const sorted = [...entries].sort((left, right) => left.index - right.index)
  sorted.forEach(({ index, signature }, position) => {
    if (!Number.isInteger(index) || index < 0 || index >= maxMembers)
      throw new Error("A member's index is from 0 to 254.")
    if (sorted[position - 1]?.index === index)
      throw new Error("A composite signature has each member's once.")
    if (!isBytes(signature) || size(signature) > maxLength)
      throw new Error("A member's signature is at most 65,535 bytes.")
  })
  return concat(
    sorted.flatMap(({ index, signature }) => [
      numberToHex(index, { size: 1 }),
      numberToHex(size(signature), { size: 2 }),
      signature
    ])
  )
}

/**
 * A composite signature's members' signatures, in its order. It throws for
 * bytes that aren't whole entries in strictly ascending index, which the
 * verifier never takes.
 */
export const readSliceWalletCompositeSignature = (
  signature: Hex
): SliceWalletCompositeSignatureEntry[] => {
  if (!isBytes(signature)) throw new Error("Not a composite signature.")
  const bytes = hexToBytes(signature)
  const entries: SliceWalletCompositeSignatureEntry[] = []
  for (let at = 0; at < bytes.length; ) {
    if (bytes.length < at + 3) throw new Error("Not a composite signature.")
    const index = bytes[at] ?? 0
    const end = at + 3 + (bytes[at + 1] ?? 0) * 256 + (bytes[at + 2] ?? 0)
    const previous = entries.at(-1)
    if (
      bytes.length < end ||
      (previous !== undefined && previous.index >= index)
    )
      throw new Error("Not a composite signature.")
    entries.push({ index, signature: bytesToHex(bytes.slice(at + 3, end)) })
    at = end
  }
  return entries
}

/**
 * The address a secp256k1 signature of `digest` recovers, as ecrecover
 * answers it: 65 bytes with `v` 27 or 28, or EIP-2098's 64.
 */
const recoverSecp256k1 = (digest: Hex, signature: Hex) => {
  if (
    size(signature) === 65 &&
    ![27, 28].includes(hexToNumber(slice(signature, 64)))
  )
    return null
  const { r, s, yParity } = parseSignature(
    normalizeSliceWalletSecp256k1Signature(signature)
  )
  return Secp256k1.recoverAddress({
    payload: digest,
    signature: { r: hexToBigInt(r), s: hexToBigInt(s), yParity }
  })
}

/** Whether `member` signed `digest`, checked by the kind of key it is. */
const verifiesMember = ({
  digest,
  idOrigin,
  member,
  signature
}: {
  digest: Hex
  idOrigin: string | undefined
  member: Hex
  signature: Hex
}) => {
  if (size(member) === addressBytes) {
    const signer = recoverSecp256k1(digest, signature)
    return signer !== null && isAddressEqual(signer, member)
  }
  const verifier = slice(member, 0, addressBytes)
  if (isAddressEqual(verifier, sliceWalletOwnerVerifiers.passkey))
    return (
      idOrigin !== undefined &&
      verifySliceWalletP256KeyApproval({
        approval: encodeSliceWalletKeyApproval({ signature, signer: member }),
        challenge: digest,
        idOrigin
      })
    )
  if (isAddressEqual(verifier, sliceWalletOwnerVerifiers.leanSphincs))
    return verifySliceWalletLeanSphincs({
      message: digest,
      publicKey: slice(member, addressBytes),
      signature
    })
  if (isAddressEqual(verifier, sliceWalletOwnerVerifiers.composite))
    return verifySliceWalletCompositeSignature({
      hash: digest,
      ...(idOrigin === undefined ? {} : { idOrigin }),
      key: slice(member, addressBytes),
      signature
    })
  return false
}

/**
 * Whether `signature` is `key`'s composite signature of `hash`, as
 * CompositeKeyVerifier checks it, with no chain read: exactly its threshold
 * of members, each signing the composite digest of `hash`
 * (`getSliceWalletCompositeKeyDigest`). An address must be what its
 * signature recovers; a key under the current deployment's P256KeyVerifier
 * signs as a passkey made at `idOrigin` with user verification (without
 * `idOrigin` it can't be checked, and fails); one under its
 * LeanSphincsVerifier is a leanSPHINCS key; one under its
 * CompositeKeyVerifier is checked as this one is. A member under any other
 * verifier fails, and so does anything malformed.
 */
export const verifySliceWalletCompositeSignature = ({
  hash,
  idOrigin,
  key,
  signature
}: {
  hash: Hex
  /** Slice ID's origin, where passkeys sign. */
  idOrigin?: string
  key: Hex
  signature: Hex
}): boolean => {
  try {
    const { members, threshold } = readSliceWalletCompositeKey(key)
    const entries = readSliceWalletCompositeSignature(signature)
    if (entries.length !== threshold) return false
    const digest = getSliceWalletCompositeKeyDigest({ hash })
    return entries.every(({ index, signature: signed }) => {
      const member = members[index]
      return (
        member !== undefined &&
        verifiesMember({ digest, idOrigin, member, signature: signed })
      )
    })
  } catch {
    return false
  }
}
