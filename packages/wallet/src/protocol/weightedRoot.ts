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
  zeroAddress,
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

/**
 * WeightedValidator, the account's root: weighted key owners and a
 * threshold. Slice ID installs one owner, the main passkey, at weight 1 and
 * threshold 1. A P-256 owner's id is the low 20 bytes of keccak(x ‖ y).
 *
 * Install data carries a salt, and every approval signs the configuration
 * hash, the keccak of that data: installing other data, even the same owner
 * under a new salt, voids earlier approvals, and every chain holding the same
 * data accepts the same approvals. Each change of the root picks a new salt
 * (`createSliceWalletRootSalt`), carried with the change so that every chain
 * installs the same bytes; an account's creation uses the zero salt.
 */
export const sliceWalletWeightedValidatorAbi = [
  {
    inputs: [{ name: "kernel", type: "address" }],
    name: "weightedStorage",
    outputs: [
      { name: "totalWeight", type: "uint24" },
      { name: "threshold", type: "uint24" },
      { name: "firstGuardian", type: "address" }
    ],
    stateMutability: "view",
    type: "function"
  },
  {
    inputs: [
      { name: "guardian", type: "address" },
      { name: "kernel", type: "address" }
    ],
    name: "guardian",
    outputs: [
      { name: "weight", type: "uint24" },
      { name: "nextGuardian", type: "address" }
    ],
    stateMutability: "view",
    type: "function"
  },
  {
    inputs: [{ name: "kernel", type: "address" }],
    name: "configurationHash",
    outputs: [{ name: "", type: "bytes32" }],
    stateMutability: "view",
    type: "function"
  },
  {
    inputs: [{ name: "kernel", type: "address" }],
    name: "soleOwner",
    outputs: [{ name: "owner", type: "address" }],
    stateMutability: "view",
    type: "function"
  }
] as const

/**
 * The reads of the root's configuration, in one call: the owner that holds
 * it alone (`soleOwner`) and its hash.
 */
export const getSliceWalletRootStateReads = ({
  account,
  validator
}: {
  account: Address
  validator: Address
}) =>
  [
    {
      abi: sliceWalletWeightedValidatorAbi,
      address: validator,
      args: [account],
      functionName: "soleOwner"
    },
    {
      abi: sliceWalletWeightedValidatorAbi,
      address: validator,
      args: [account],
      functionName: "configurationHash"
    }
  ] as const

/**
 * The owner that holds the root alone, from WeightedValidator's `soleOwner`:
 * the only owner, whatever its weight, so it carries the whole threshold.
 * Null for a root several owners share, or one with none, which the view
 * answers with the zero address.
 */
export const getSliceWalletRootSoleOwner = (soleOwner: Address) =>
  isAddressEqual(soleOwner, zeroAddress) ? null : soleOwner

/**
 * The root as those reads give it: the owner that holds it alone
 * (`getSliceWalletRootSoleOwner`), and the configuration hash as stored
 * (zero where none is installed).
 */
export const parseSliceWalletRootState = ([soleOwner, configuration]: readonly [
  Address,
  Hex
]) => ({
  configuration,
  owner: getSliceWalletRootSoleOwner(soleOwner)
})

/** Whether `owner` is `publicKey`'s passkey. */
export const isSliceWalletRootOwner = ({
  owner,
  publicKey
}: {
  owner: Address | null
  publicKey: Hex
}) =>
  owner !== null &&
  owner.toLowerCase() === getSliceWalletP256SignerId(publicKey).toLowerCase()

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

/**
 * The owner and salt of `data` when it is exactly a root install Slice ID
 * makes: one owner at weight 1 and threshold 1, under any salt, canonically
 * encoded. Null for anything else.
 */
export const readSliceWalletRootInstallData = (
  data: Hex
): { owner: Address; salt: Hex } | null => {
  try {
    const [owners, weights, threshold, salt] = decodeAbiParameters(
      rootInstallParameters,
      data
    )
    const [owner] = owners
    return owner !== undefined &&
      owners.length === 1 &&
      weights.length === 1 &&
      weights[0] === 1 &&
      threshold === 1 &&
      encodeAbiParameters(rootInstallParameters, [
        owners,
        weights,
        threshold,
        salt
      ]).toLowerCase() === data.toLowerCase()
      ? { owner, salt }
      : null
  } catch {
    return null
  }
}

/** Whether `data` is exactly a root install Slice ID makes (`readSliceWalletRootInstallData`). */
export const isSliceWalletRootInstallData = (data: Hex) =>
  readSliceWalletRootInstallData(data) !== null

/**
 * The root's install data: the main passkey, alone, at weight 1 and
 * threshold 1, under `salt`.
 */
export const encodeSliceWalletRootInstallData = ({
  publicKey,
  salt
}: {
  publicKey: Hex
  salt: Hex
}) =>
  encodeAbiParameters(rootInstallParameters, [
    [getSliceWalletP256SignerId(publicKey)],
    [1],
    1,
    salt
  ])

/** The configuration hash of the root `encodeSliceWalletRootInstallData` gives. */
export const getSliceWalletRootConfigurationHash = (root: {
  publicKey: Hex
  salt: Hex
}) => keccak256(encodeSliceWalletRootInstallData(root))

/**
 * The configuration hash an approval by `publicKey` signs, from what the
 * chain reads: the installed one, or, where none is (an account without
 * code), that of the root its creation installs, the passkey under the
 * creation salt.
 */
export const toSliceWalletRootConfiguration = ({
  publicKey,
  read
}: {
  publicKey: Hex
  read: Hex
}) =>
  read === zeroHash
    ? getSliceWalletRootConfigurationHash({
        publicKey,
        salt: sliceWalletRootCreationSalt
      })
    : read

const weightedValidatorName = "WeightedValidator"
const weightedValidatorVersion = "0.0.1"

/**
 * What the root's owners sign for an operation: the hash Kernel hands the
 * root (the operation's hash, or its chain-agnostic hash in replayable mode)
 * with the configuration hash, in WeightedValidator's domain, without the
 * chain when replayable.
 */
export const getSliceWalletRootOperationApprovalHash = ({
  chainId,
  configuration,
  replayable,
  userOperationHash,
  validator
}: {
  chainId: number
  configuration: Hex
  replayable: boolean
  userOperationHash: Hex
  validator: Address
}) =>
  hashTypedData({
    domain: {
      name: weightedValidatorName,
      version: weightedValidatorVersion,
      ...(replayable ? {} : { chainId }),
      verifyingContract: validator
    },
    message: {
      configurationHash: configuration,
      userOpHash: userOperationHash
    },
    primaryType: "WeightedUserOperation",
    types: {
      WeightedUserOperation: [
        { name: "userOpHash", type: "bytes32" },
        { name: "configurationHash", type: "bytes32" }
      ]
    }
  })

/**
 * What the root's owners sign for a message, an ERC-1271 check or Kernel's
 * install approval: Kernel's hash with the configuration hash, in
 * WeightedValidator's domain without the chain (Kernel's hash binds it
 * unless replayable).
 */
export const getSliceWalletRootMessageApprovalHash = ({
  configuration,
  hash,
  validator
}: {
  configuration: Hex
  hash: Hex
  validator: Address
}) =>
  hashTypedData({
    domain: {
      name: weightedValidatorName,
      version: weightedValidatorVersion,
      verifyingContract: validator
    },
    message: { configurationHash: configuration, hash },
    primaryType: "WeightedMessage",
    types: {
      WeightedMessage: [
        { name: "hash", type: "bytes32" },
        { name: "configurationHash", type: "bytes32" }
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
  configuration,
  hash,
  nonce,
  validator
}: {
  chainId: number
  configuration: Hex
  hash: Hex
  nonce?: bigint
  validator: Address
}) =>
  nonce === undefined
    ? getSliceWalletRootMessageApprovalHash({ configuration, hash, validator })
    : getSliceWalletRootOperationApprovalHash({
        chainId,
        configuration,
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
