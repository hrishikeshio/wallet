import { PublicKey, WebAuthnP256 } from "ox"
import {
  type Address,
  bytesToHex,
  concat,
  decodeAbiParameters,
  encodeAbiParameters,
  type Hex,
  hashTypedData,
  hexToBytes,
  isAddressEqual,
  keccak256,
  numberToHex,
  stringToBytes,
  toHex,
  zeroHash
} from "viem"
import {
  decodeKernelNonce,
  isKernelReplayableValidationMode
} from "./kernel/nonce"
import {
  getSliceWalletP256SignerId,
  isSliceWalletP256LowSSignature,
  normalizeSliceWalletP256Scalars
} from "./p256Server"
import {
  getSliceWalletWeightedDomain,
  getSliceWalletWeightedOperationTypedData,
  getSliceWalletWeightedProposalTypedData
} from "./weightedApproval"

/*
 * WeightedValidator, the account's root: weighted key owners and a
 * threshold. Every passkey of a Slice account is an owner, at weight 1 and
 * threshold 1, so any of them signs for the account alone. A P-256 owner's
 * id is the low 20 bytes of keccak(x ‖ y).
 *
 * Install data carries a salt, and every approval signs the install hash,
 * the keccak of the root's last install data (its creation's, or a
 * recovery's). Owner changes (`addOwner`, `removeOwner`) keep it, so the
 * other owners' signatures survive them; installing other data, even the
 * same owners under a new salt, voids every earlier approval. An account is
 * created under the zero salt, and a recovery installs under a fresh one
 * (`createSliceWalletRootSalt`).
 *
 * The configuration hash is the root's state: the install hash at install,
 * then the previous state hashed with each owner change's call. Chains that
 * applied the same changes in the same order hold the same one.
 */

/** Whether `publicKey`'s passkey is among `owners` (owner ids). */
export const isSliceWalletRootOwner = ({
  owners,
  publicKey
}: {
  owners: readonly Address[]
  publicKey: Hex
}) => {
  const id = getSliceWalletP256SignerId(publicKey)
  return owners.some((owner) => isAddressEqual(owner, id))
}

const rootInstallParameters = [
  { name: "owners", type: "address[]" },
  { name: "weights", type: "uint24[]" },
  { name: "threshold", type: "uint24" },
  { name: "salt", type: "bytes32" }
] as const

/** The salt of the root an account is created with. */
export const sliceWalletRootCreationSalt = zeroHash

/** A new root's salt: 32 random bytes, so no earlier configuration recurs. */
export const createSliceWalletRootSalt = (): Hex =>
  bytesToHex(crypto.getRandomValues(new Uint8Array(32)))

const ascending = (owners: readonly Address[]) =>
  owners.every(
    (owner, index) =>
      index === 0 || BigInt(owner) > BigInt(owners[index - 1] ?? "0x0")
  )

/**
 * The owners and salt of `data` when it is exactly a root install Slice ID
 * makes: one or more owners in strictly ascending id, each at weight 1,
 * threshold 1, under any salt, canonically encoded. Null for anything else.
 */
export const readSliceWalletRootInstallData = (
  data: Hex
): { owners: Address[]; salt: Hex } | null => {
  try {
    const [owners, weights, threshold, salt] = decodeAbiParameters(
      rootInstallParameters,
      data
    )
    return owners.length > 0 &&
      ascending(owners) &&
      weights.length === owners.length &&
      weights.every((weight) => weight === 1) &&
      threshold === 1 &&
      encodeAbiParameters(rootInstallParameters, [
        owners,
        weights,
        threshold,
        salt
      ]).toLowerCase() === data.toLowerCase()
      ? { owners: [...owners], salt }
      : null
  } catch {
    return null
  }
}

/** Whether `data` is exactly a root install Slice ID makes (`readSliceWalletRootInstallData`). */
export const isSliceWalletRootInstallData = (data: Hex) =>
  readSliceWalletRootInstallData(data) !== null

/**
 * The root's install data: `owners`' passkeys in ascending owner id, each
 * at weight 1, threshold 1, under `salt`. It throws for no owner and for a
 * passkey named twice.
 */
export const encodeSliceWalletRootInstallData = ({
  owners,
  salt
}: {
  owners: readonly { publicKey: Hex }[]
  salt: Hex
}) => {
  const ids = owners
    .map(({ publicKey }) => getSliceWalletP256SignerId(publicKey))
    .sort((left, right) => (BigInt(left) < BigInt(right) ? -1 : 1))
  if (ids.length === 0 || !ascending(ids))
    throw new Error("A root installs one or more distinct passkeys.")
  return encodeAbiParameters(rootInstallParameters, [
    ids,
    ids.map(() => 1),
    1,
    salt
  ])
}

/**
 * The install hash of the root `encodeSliceWalletRootInstallData` gives,
 * which every approval under it signs.
 */
export const getSliceWalletRootInstallHash = (root: {
  owners: readonly { publicKey: Hex }[]
  salt: Hex
}) => keccak256(encodeSliceWalletRootInstallData(root))

/**
 * The install hash an approval signs, from what the chain reads: the
 * installed one, or, where none is (an account without code), that of the
 * root its creation installs, its `creationOwners` under the creation salt.
 */
export const toSliceWalletRootInstallHash = ({
  creationOwners,
  read
}: {
  creationOwners: readonly { publicKey: Hex }[]
  read: Hex
}) =>
  read === zeroHash
    ? getSliceWalletRootInstallHash({
        owners: creationOwners,
        salt: sliceWalletRootCreationSalt
      })
    : read

/**
 * What the root's owners sign for an operation: the hash Kernel hands the
 * root (the operation's hash, or its chain-agnostic hash in replayable mode)
 * with the install hash, in WeightedValidator's domain, without the chain
 * when replayable. It is also the operation's leaf when one approval covers
 * several operations (`getSliceWalletRootOperationsTree`).
 */
export const getSliceWalletRootOperationApprovalHash = ({
  chainId,
  installHash,
  replayable,
  userOperationHash,
  validator
}: {
  chainId: number
  installHash: Hex
  replayable: boolean
  userOperationHash: Hex
  validator: Address
}) =>
  hashTypedData(
    getSliceWalletWeightedOperationTypedData({
      binding: installHash,
      chainId,
      module: "WeightedValidator",
      replayable,
      userOperationHash,
      verifyingContract: validator
    })
  )

/**
 * An operation's proposal hash at the root: its account, calls and nonce
 * with the install hash, in WeightedValidator's domain, without the chain
 * when replayable. Every approval but the last signs it, so the last
 * approver chooses the fees. Under one approval of several operations it
 * is the operation's leaf in the proposals' tree, and with one approval
 * that tree's root, with no proof (`encodeSliceWalletRootOperationsSignature`).
 */
export const getSliceWalletRootProposalHash = ({
  chainId,
  installHash,
  replayable,
  userOperation,
  validator
}: {
  chainId: number
  installHash: Hex
  replayable: boolean
  userOperation: { callData: Hex; nonce: bigint; sender: Address }
  validator: Address
}) =>
  hashTypedData(
    getSliceWalletWeightedProposalTypedData({
      binding: installHash,
      chainId,
      id: zeroHash,
      module: "WeightedValidator",
      operation: userOperation,
      replayable,
      verifyingContract: validator
    })
  )

/**
 * What the root's owners sign for a message, an ERC-1271 check or Kernel's
 * install approval: Kernel's hash with the install hash, in
 * WeightedValidator's domain without the chain (Kernel's hash binds it
 * unless replayable).
 */
export const getSliceWalletRootMessageApprovalHash = ({
  hash,
  installHash,
  validator
}: {
  hash: Hex
  installHash: Hex
  validator: Address
}) =>
  hashTypedData({
    domain: getSliceWalletWeightedDomain({
      module: "WeightedValidator",
      verifyingContract: validator
    }),
    message: { hash, installHash },
    primaryType: "WeightedMessage",
    types: {
      WeightedMessage: [
        { name: "hash", type: "bytes32" },
        { name: "installHash", type: "bytes32" }
      ]
    }
  })

/**
 * What the root's owners sign for Kernel's `hash`: an operation's, given its
 * nonce (bound to the chain unless the nonce is replayable), or a message's,
 * an ERC-1271 check's or an install approval's.
 */
export const getSliceWalletRootApprovalHash = ({
  chainId,
  hash,
  installHash,
  nonce,
  validator
}: {
  chainId: number
  hash: Hex
  installHash: Hex
  nonce?: bigint
  validator: Address
}) =>
  nonce === undefined
    ? getSliceWalletRootMessageApprovalHash({ hash, installHash, validator })
    : getSliceWalletRootOperationApprovalHash({
        chainId,
        installHash,
        replayable: isKernelReplayableValidationMode(
          decodeKernelNonce(nonce).validationMode
        ),
        userOperationHash: hash,
        validator
      })

const p256FieldPrime =
  0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn

/** An uncompressed P-256 key (0x04 ‖ x ‖ y) in SEC1 compressed form. */
export const compressSliceWalletP256PublicKey = (publicKey: Hex): Hex => {
  const bytes = hexToBytes(publicKey)
  if (bytes.length !== 65 || bytes[0] !== 4) {
    throw new Error("Expected an uncompressed P-256 public key.")
  }
  const y = BigInt(bytesToHex(bytes.slice(33)))
  if (y >= p256FieldPrime) throw new Error("Invalid P-256 public key.")
  return concat([
    y % 2n === 0n ? "0x02" : "0x03",
    bytesToHex(bytes.slice(1, 33))
  ])
}

/**
 * The start of a passkey assertion's client data, up to its challenge, in
 * the standard field order the weighted modules rebuild.
 */
export const sliceWalletPasskeyClientDataStart =
  '{"type":"webauthn.get","challenge":"'

const toBase64Url = (bytes: Uint8Array) => {
  let binary = ""
  for (const byte of bytes) binary += String.fromCharCode(byte)
  return btoa(binary)
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replace(/=+$/, "")
}

const uint16 = (length: number, label: string) => {
  if (length > 0xffff) throw new Error(`${label} is too long.`)
  return numberToHex(length, { size: 2 })
}

/**
 * A passkey's approval in the weighted modules' packed form (key type 1):
 * its compressed key, `r ‖ s` with `s` in the low half, the authenticator
 * data and the client data after the challenge, each after a 2-byte length.
 * The modules rebuild the client data's start from the hash they check, so
 * the assertion must be of `challenge`, in the standard field order.
 */
export const encodeSliceWalletPasskeyApproval = ({
  authenticatorData,
  challenge,
  clientDataJSON,
  publicKey,
  r,
  s
}: {
  authenticatorData: Hex
  challenge: Hex
  clientDataJSON: string
  publicKey: Hex
  r: bigint
  s: bigint
}): Hex => {
  const start = `${sliceWalletPasskeyClientDataStart}${toBase64Url(hexToBytes(challenge))}`
  if (!clientDataJSON.startsWith(start)) {
    throw new Error("The passkey assertion is not of this challenge.")
  }
  const tail = stringToBytes(clientDataJSON.slice(start.length))
  const signature = normalizeSliceWalletP256Scalars(r, s)
  return concat([
    "0x01",
    compressSliceWalletP256PublicKey(publicKey),
    toHex(signature.r, { size: 32 }),
    toHex(signature.s, { size: 32 }),
    uint16(hexToBytes(authenticatorData).length, "Authenticator data"),
    authenticatorData,
    uint16(tail.length, "Client data"),
    bytesToHex(tail)
  ])
}

/**
 * A packed passkey approval's parts (`encodeSliceWalletPasskeyApproval`):
 * the compressed key, `r` and `s`, the authenticator data and the client
 * data after the challenge. It throws on anything else, trailing bytes
 * included.
 */
export const decodeSliceWalletPasskeyApproval = (approval: Hex) => {
  const bytes = hexToBytes(approval)
  if (bytes.length < 102 || bytes[0] !== 1)
    throw new Error("Not a packed passkey approval.")
  const authenticatorLength = (bytes[98] ?? 0) * 256 + (bytes[99] ?? 0)
  const tailAt = 100 + authenticatorLength
  if (bytes.length < tailAt + 2)
    throw new Error("Not a packed passkey approval.")
  const tailLength = (bytes[tailAt] ?? 0) * 256 + (bytes[tailAt + 1] ?? 0)
  if (bytes.length !== tailAt + 2 + tailLength)
    throw new Error("Not a packed passkey approval.")
  return {
    authenticatorData: bytesToHex(bytes.slice(100, tailAt)),
    // Byte for byte: a leading BOM stays part of the signed tail.
    clientDataTail: new TextDecoder("utf-8", {
      fatal: true,
      ignoreBOM: true
    }).decode(bytes.slice(tailAt + 2)),
    publicKey: bytesToHex(bytes.slice(1, 34)),
    r: BigInt(bytesToHex(bytes.slice(34, 66))),
    s: BigInt(bytesToHex(bytes.slice(66, 98)))
  }
}

/**
 * Whether `approval` is `publicKey`'s packed approval of `challenge`, made
 * at `idOrigin` with user verification: what the weighted modules check on
 * chain, and the origin they can't. It reads no chain and says nothing of
 * whether the key holds a root anywhere.
 */
export const verifySliceWalletPasskeyApproval = ({
  approval,
  challenge,
  idOrigin,
  publicKey
}: {
  approval: Hex
  challenge: Hex
  idOrigin: string
  publicKey: Hex
}) => {
  try {
    const parts = decodeSliceWalletPasskeyApproval(approval)
    if (
      parts.publicKey.toLowerCase() !==
        compressSliceWalletP256PublicKey(publicKey).toLowerCase() ||
      !isSliceWalletP256LowSSignature(parts.r, parts.s)
    )
      return false
    const clientDataJSON = `${sliceWalletPasskeyClientDataStart}${toBase64Url(hexToBytes(challenge))}${parts.clientDataTail}`
    const origin = new URL(idOrigin).origin
    return WebAuthnP256.verify({
      challenge,
      metadata: {
        authenticatorData: parts.authenticatorData,
        challengeIndex: clientDataJSON.indexOf('"challenge"'),
        clientDataJSON,
        typeIndex: clientDataJSON.indexOf('"type":"webauthn.get"'),
        userVerificationRequired: true
      },
      origin,
      publicKey: PublicKey.fromHex(publicKey),
      rpId: new URL(origin).hostname,
      signature: { r: parts.r, s: parts.s }
    })
  } catch {
    return false
  }
}
