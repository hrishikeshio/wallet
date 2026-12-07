import { PublicKey, WebAuthnP256 } from "ox"
import {
  type Address,
  bytesToHex,
  concat,
  decodeAbiParameters,
  encodeAbiParameters,
  getAddress,
  type Hex,
  hashTypedData,
  hexToBytes,
  isAddressEqual,
  keccak256,
  numberToHex,
  slice,
  stringToHex,
  toHex,
  zeroHash
} from "viem"
import {
  encodeSliceWalletCompositeSignature,
  getSliceWalletCompositeKeySigner,
  readSliceWalletCompositeKey,
  readSliceWalletCompositeSignature,
  verifySliceWalletCompositeSignature
} from "./compositeKey"
import {
  decodeKernelNonce,
  isKernelReplayableValidationMode
} from "./kernel/nonce"
import {
  encodeSliceWalletOwnerKey,
  getSliceWalletOwnerCompositeKey,
  getSliceWalletOwnerId,
  readSliceWalletOwnerKey,
  sliceWalletOwnerVerifiers
} from "./ownerKey"
import {
  isSliceWalletP256LowSSignature,
  normalizeSliceWalletP256Scalars
} from "./p256Server"
import {
  encodeSliceWalletKeyApproval,
  getSliceWalletWeightedDomain,
  getSliceWalletWeightedOperationTypedData,
  getSliceWalletWeightedProposalTypedData,
  readSliceWalletKeyApproval
} from "./weightedApproval"

/*
 * WeightedValidator, the account's root: weighted key owners and a
 * threshold. Every owner of a Slice account (a device) is one owner there,
 * its composite key of its passkey and its leanSPHINCS key, both of which
 * must sign (`getSliceWalletOwnerId`), at weight 1 under the threshold 1:
 * any owner signs for the account alone, with both of its keys.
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

/** Whether `publicKey`'s owner id (`getSliceWalletOwnerId`) is among `owners`. */
export const isSliceWalletRootOwner = ({
  owners,
  publicKey
}: {
  owners: readonly Address[]
  publicKey: Hex
}) => {
  const id = getSliceWalletOwnerId(publicKey)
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
 * The owner ids and salt of `data` when it is exactly a root install Slice
 * ID makes: one or more owners in strictly ascending id, each at weight 1,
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
 * The root's install data: `owners`' ids in ascending order, each at weight
 * 1, threshold 1, under `salt`. It throws for no owner and for an owner
 * named twice.
 */
export const encodeSliceWalletRootInstallData = ({
  owners,
  salt
}: {
  owners: readonly { publicKey: Hex }[]
  salt: Hex
}) => {
  const ids = owners
    .map(({ publicKey }) => getSliceWalletOwnerId(publicKey))
    .sort((left, right) => (BigInt(left) < BigInt(right) ? -1 : 1))
  if (ids.length === 0 || !ascending(ids))
    throw new Error("A root installs one or more distinct owners.")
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
 * What the root checks an owner's approval of for Kernel's `hash`: an
 * operation's final hash, given its nonce (bound to the chain unless the
 * nonce is replayable), or a message's, an ERC-1271 check's or an install
 * approval's. The owner's keys sign its composite digest
 * (`getSliceWalletCompositeKeyDigest`).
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
 * A passkey's signature as P256KeyVerifier takes it: `r ‖ s` with `s` in
 * the low half, the authenticator data after a 2-byte length, then the
 * client data after the challenge. The verifier rebuilds the client data's
 * start from the hash it checks, so the assertion must be of `challenge`,
 * in the standard field order.
 */
export const encodeSliceWalletPasskeySignature = ({
  authenticatorData,
  challenge,
  clientDataJSON,
  r,
  s
}: {
  authenticatorData: Hex
  challenge: Hex
  clientDataJSON: string
  r: bigint
  s: bigint
}): Hex => {
  const start = `${sliceWalletPasskeyClientDataStart}${toBase64Url(hexToBytes(challenge))}`
  if (!clientDataJSON.startsWith(start)) {
    throw new Error("The passkey assertion is not of this challenge.")
  }
  const signature = normalizeSliceWalletP256Scalars(r, s)
  return concat([
    toHex(signature.r, { size: 32 }),
    toHex(signature.s, { size: 32 }),
    uint16(hexToBytes(authenticatorData).length, "Authenticator data"),
    authenticatorData,
    stringToHex(clientDataJSON.slice(start.length))
  ])
}

/**
 * A passkey signature's parts (`encodeSliceWalletPasskeySignature`): `r`
 * and `s`, the authenticator data and the client data after the challenge.
 * It throws on anything else.
 */
export const decodeSliceWalletPasskeySignature = (signature: Hex) => {
  const signed = hexToBytes(signature)
  if (signed.length < 66) throw new Error("Not a passkey's signature.")
  const tailAt = 66 + (signed[64] ?? 0) * 256 + (signed[65] ?? 0)
  if (signed.length < tailAt) throw new Error("Not a passkey's signature.")
  return {
    authenticatorData: bytesToHex(signed.slice(66, tailAt)),
    // Byte for byte: a leading BOM stays part of the signed tail.
    clientDataTail: new TextDecoder("utf-8", {
      fatal: true,
      ignoreBOM: true
    }).decode(signed.slice(tailAt)),
    r: BigInt(bytesToHex(signed.slice(0, 32))),
    s: BigInt(bytesToHex(signed.slice(32, 64)))
  }
}

/**
 * A P-256 key's packed passkey approval's parts (kind 1, a signer of a
 * verifier and `x ‖ y`, and `encodeSliceWalletPasskeySignature`'s
 * signature): its verifier, its uncompressed key, `r` and `s`, the
 * authenticator data and the client data after the challenge. It throws on
 * anything else, trailing bytes included.
 */
export const decodeSliceWalletPasskeyApproval = (approval: Hex) => {
  const { signature, signer } = readSliceWalletKeyApproval(approval)
  if (hexToBytes(signer).length !== 84)
    throw new Error("Not a packed passkey approval.")
  return {
    ...decodeSliceWalletPasskeySignature(signature),
    publicKey: concat(["0x04", slice(signer, 20)]),
    verifier: getAddress(slice(signer, 0, 20))
  }
}

/**
 * Whether `approval` is a passkey's approval, under the P-256 verifier owners
 * and guardians sign under, of `challenge`, made at `idOrigin` with user
 * verification: what the verifier checks on chain, and the origin it can't.
 * The key is the one the approval names; it reads no chain.
 */
export const verifySliceWalletP256KeyApproval = ({
  approval,
  challenge,
  idOrigin
}: {
  approval: Hex
  challenge: Hex
  idOrigin: string
}) => {
  try {
    const parts = decodeSliceWalletPasskeyApproval(approval)
    if (
      !isAddressEqual(parts.verifier, sliceWalletOwnerVerifiers.passkey) ||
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
      publicKey: PublicKey.fromHex(parts.publicKey),
      rpId: new URL(origin).hostname,
      signature: {
        r: numberToHex(parts.r, { size: 32 }),
        s: numberToHex(parts.s, { size: 32 })
      }
    })
  } catch {
    return false
  }
}

/**
 * An owner's approval (kind 1): its composite key's signer
 * (`getSliceWalletOwnerCompositeKey`) and its composite signature, its
 * passkey's assertion (`encodeSliceWalletPasskeySignature`), then its
 * leanSPHINCS key's signature, both of `challenge`, the composite digest of
 * the root's hash (`getSliceWalletCompositeKeyDigest`).
 */
export const encodeSliceWalletRootApproval = ({
  assertion,
  challenge,
  leanSphincsSignature,
  publicKey
}: {
  /** The passkey's assertion of `challenge`. */
  assertion: {
    authenticatorData: Hex
    clientDataJSON: string
    r: bigint
    s: bigint
  }
  challenge: Hex
  leanSphincsSignature: Hex
  /** The owner's key. */
  publicKey: Hex
}): Hex =>
  encodeSliceWalletKeyApproval({
    // The members' order in the key: the passkey, then the leanSPHINCS key.
    signature: encodeSliceWalletCompositeSignature([
      {
        index: 0,
        signature: encodeSliceWalletPasskeySignature({
          ...assertion,
          challenge
        })
      },
      // leanSPHINCS pending: a key whose leanSPHINCS half is zero signs alone.
      ...(readSliceWalletOwnerKey(publicKey).leanSphincs === zeroHash
        ? []
        : [{ index: 1, signature: leanSphincsSignature }])
    ]),
    signer: getSliceWalletCompositeKeySigner(
      getSliceWalletOwnerCompositeKey(publicKey)
    )
  })

/**
 * An owner's approval's parts (`encodeSliceWalletRootApproval`): the
 * owner's key, its passkey's signature's parts
 * (`decodeSliceWalletPasskeySignature`) and its leanSPHINCS key's
 * signature. It checks no signature, and throws for anything but an owner's
 * approval under the current deployment's verifiers.
 */
export const decodeSliceWalletRootApproval = (approval: Hex) => {
  const { signature, signer } = readSliceWalletKeyApproval(approval)
  if (
    !isAddressEqual(slice(signer, 0, 20), sliceWalletOwnerVerifiers.composite)
  )
    throw new Error("Not an owner's approval.")
  const key = slice(signer, 20)
  const [passkey, leanSphincs] = readSliceWalletCompositeKey(key).members
  if (passkey === undefined) throw new Error("Not an owner's approval.")
  const publicKey = encodeSliceWalletOwnerKey({
    // leanSPHINCS pending: a passkey alone is a key whose leanSPHINCS half is zero.
    leanSphincs: leanSphincs === undefined ? zeroHash : slice(leanSphincs, 20),
    passkey: concat(["0x04", slice(passkey, 20)])
  })
  // The key the owner's would be: its verifiers, threshold and no salt.
  if (getSliceWalletOwnerCompositeKey(publicKey) !== key.toLowerCase())
    throw new Error("Not an owner's approval.")
  const [passkeySignature, leanSphincsSignature, ...rest] =
    readSliceWalletCompositeSignature(signature)
  if (
    passkeySignature?.index !== 0 ||
    // leanSPHINCS pending: a passkey alone has no leanSPHINCS signature.
    (leanSphincs === undefined
      ? leanSphincsSignature !== undefined
      : leanSphincsSignature?.index !== 1) ||
    rest.length !== 0
  )
    throw new Error("Not an owner's approval.")
  return {
    leanSphincsSignature: leanSphincsSignature?.signature,
    passkey: decodeSliceWalletPasskeySignature(passkeySignature.signature),
    publicKey
  }
}

/**
 * Whether `approval` is exactly `publicKey`'s approval of the root's `hash`
 * (`encodeSliceWalletRootApproval`), its passkey's made at `idOrigin`: what
 * the root and the verifiers check on chain, and the origin they can't. It
 * reads no chain, and says nothing of whether the owner holds a root
 * anywhere.
 */
export const verifySliceWalletRootApproval = ({
  approval,
  hash,
  idOrigin,
  publicKey
}: {
  approval: Hex
  /** What the root checks (`getSliceWalletRootApprovalHash`). */
  hash: Hex
  idOrigin: string
  /** The owner's key. */
  publicKey: Hex
}) => {
  try {
    const { signature, signer } = readSliceWalletKeyApproval(approval)
    const key = getSliceWalletOwnerCompositeKey(publicKey)
    return (
      signer.toLowerCase() === getSliceWalletCompositeKeySigner(key) &&
      verifySliceWalletCompositeSignature({ hash, idOrigin, key, signature })
    )
  } catch {
    return false
  }
}
