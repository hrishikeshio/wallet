import {
  type Address,
  bytesToHex,
  concat,
  encodeAbiParameters,
  type Hex,
  hashTypedData,
  hexToBytes,
  numberToHex,
  stringToBytes,
  toHex
} from "viem"
import {
  getSliceWalletP256SignerId,
  normalizeSliceWalletP256Scalars
} from "./p256Server"

/**
 * WeightedValidator, the account's root: weighted key owners and a
 * threshold. Slice ID installs one owner, the main passkey, at weight 1 and
 * threshold 1. A P-256 owner's id is the low 20 bytes of keccak(x ‖ y).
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
    name: "configurationEpoch",
    outputs: [{ name: "", type: "uint256" }],
    stateMutability: "view",
    type: "function"
  }
] as const

/** The read of whether a passkey is one of the root's owners. */
export const getSliceWalletRootOwnerRead = ({
  account,
  publicKey,
  validator
}: {
  account: Address
  publicKey: Hex
  validator: Address
}) =>
  ({
    abi: sliceWalletWeightedValidatorAbi,
    address: validator,
    args: [getSliceWalletP256SignerId(publicKey), account],
    functionName: "guardian"
  }) as const

/** The reads of the root's configuration: its owners' totals and its epoch. */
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
      functionName: "weightedStorage"
    },
    {
      abi: sliceWalletWeightedValidatorAbi,
      address: validator,
      args: [account],
      functionName: "configurationEpoch"
    }
  ] as const

/**
 * The root as those reads give it: the owner that holds it alone (all of its
 * weight, so the whole threshold), or null where it has none or several, and
 * the configuration epoch as stored (0 before any install).
 */
export const parseSliceWalletRootState = ([storage, epoch]: readonly [
  readonly [number, number, Address],
  bigint
]) => ({
  epoch,
  owner: storage[0] === 1 ? storage[2] : null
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

/** The root's install data: the main passkey, alone, at weight 1 and threshold 1. */
export const encodeSliceWalletRootInstallData = (publicKey: Hex) =>
  encodeAbiParameters(
    [
      { name: "owners", type: "address[]" },
      { name: "weights", type: "uint24[]" },
      { name: "threshold", type: "uint24" }
    ],
    [[getSliceWalletP256SignerId(publicKey)], [1], 1]
  )

/**
 * The configuration epoch an approval signs at, from what the chain reads:
 * an account without code has none yet, and its creation installs the
 * root at epoch 1.
 */
export const toSliceWalletRootEpoch = (read: bigint) =>
  read === 0n ? 1n : read

const weightedValidatorName = "WeightedValidator"
const weightedValidatorVersion = "0.0.1"

/**
 * What the root's owners sign for an operation: the hash Kernel hands the
 * root (the operation's hash, or its chain-agnostic hash in replayable mode)
 * with the configuration epoch, in WeightedValidator's domain, without the
 * chain when replayable.
 */
export const getSliceWalletRootOperationApprovalHash = ({
  chainId,
  epoch,
  replayable,
  userOperationHash,
  validator
}: {
  chainId: number
  epoch: bigint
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
    message: { configurationEpoch: epoch, userOpHash: userOperationHash },
    primaryType: "WeightedUserOperation",
    types: {
      WeightedUserOperation: [
        { name: "userOpHash", type: "bytes32" },
        { name: "configurationEpoch", type: "uint256" }
      ]
    }
  })

/**
 * What the root's owners sign for a message, an ERC-1271 check or Kernel's
 * install approval: Kernel's hash with the configuration epoch, in
 * WeightedValidator's domain without the chain (Kernel's hash binds it
 * unless replayable).
 */
export const getSliceWalletRootMessageApprovalHash = ({
  epoch,
  hash,
  validator
}: {
  epoch: bigint
  hash: Hex
  validator: Address
}) =>
  hashTypedData({
    domain: {
      name: weightedValidatorName,
      version: weightedValidatorVersion,
      verifyingContract: validator
    },
    message: { configurationEpoch: epoch, hash },
    primaryType: "WeightedMessage",
    types: {
      WeightedMessage: [
        { name: "hash", type: "bytes32" },
        { name: "configurationEpoch", type: "uint256" }
      ]
    }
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

const clientDataStart = '{"type":"webauthn.get","challenge":"'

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
  const start = `${clientDataStart}${toBase64Url(hexToBytes(challenge))}`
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
