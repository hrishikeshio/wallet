import {
  type Address,
  decodeAbiParameters,
  encodeAbiParameters,
  getAddress,
  type Hex,
  hexToBigInt,
  isAddress,
  isAddressEqual,
  isHex,
  keccak256,
  size,
  toHex,
  zeroHash
} from "viem"
import { getUserOperationHash } from "viem/account-abstraction"
import {
  assertSliceWalletAccountTargetVersion,
  getSliceWalletAccountTargetKey,
  readSliceWalletAccountTargetMarkers
} from "./accountTargetMarkers"
import { verifySliceWalletRootAssertion } from "./authorization"
import { sliceWalletKernelAddresses } from "./constants"
import { getSliceWalletDevicePermissionId } from "./devicePermission"
import { parseSliceWalletDeviceEnablingUserOperation } from "./execution/utils/sliceDeviceEnablingOperation"
import {
  kernelEntryPoint,
  kernelValidationMode,
  kernelValidationType
} from "./kernel/constants"
import {
  decodeKernelNonce,
  getKernelPermissionNonceKey,
  getKernelReplayableRootNonceKey,
  getKernelRootNonceKey,
  splitKernelNonce
} from "./kernel/nonce"
import { getKernelChainAgnosticUserOperationHash } from "./kernel/userOperationHash"
import {
  getSliceWalletRecoveryPermissionGeneration,
  parseSliceWalletRecoveryGuardians
} from "./recovery"
import type { SliceWalletRegisteredRootCredential } from "./types/account"
import type {
  SliceWalletAccountTarget,
  SliceWalletAccountTargetProof,
  SliceWalletAccountTargetRecovery,
  SliceWalletAccountTargetRemoved,
  SliceWalletAccountTargetSigner,
  SliceWalletAccountTargetUserOperation
} from "./types/accountTarget"
import {
  getSliceWalletRootOperationApprovalHash,
  verifySliceWalletPasskeyApproval
} from "./weightedRoot"

/** The most removed device passkeys a target lists. */
export const sliceWalletAccountTargetRemovedLimit = 16

/** What a target's hash starts with: the encoding's name and version. */
const targetHashTag = "slice-id-account-target-v1"

/**
 * The most bytes each part of a proof's operation holds. A batch of ten
 * calls, an enable envelope and an account's creation are each a few
 * kilobytes at their widest.
 */
const maximumCallDataSize = 32_768
const maximumSignatureSize = 8_192
const maximumFactoryDataSize = 8_192
const maximumPaymasterDataSize = 2_048

const uint128 = (1n << 128n) - 1n
const uint256 = (1n << 256n) - 1n

type JsonRecord = { readonly [key: string]: unknown }

const isRecord = (value: unknown): value is JsonRecord =>
  typeof value === "object" && value !== null && !Array.isArray(value)

/** Throws unless `value` is an object with exactly `keys`. */
const readRecord = (value: unknown, keys: readonly string[], name: string) => {
  if (
    !isRecord(value) ||
    Object.keys(value).sort().join(",") !== [...keys].sort().join(",")
  )
    throw new Error(`${name} is not an object of ${keys.join(", ")}.`)
  return value
}

const readHex = (value: unknown, bytes: number | null, name: string): Hex => {
  if (
    typeof value !== "string" ||
    !isHex(value, { strict: true }) ||
    value.length % 2 !== 0 ||
    (bytes !== null && size(value) !== bytes)
  )
    throw new Error(
      bytes === null ? `${name} is not hex.` : `${name} is not ${bytes} bytes.`
    )
  return value.toLowerCase() as Hex
}

const readAddress = (value: unknown, name: string): Address => {
  if (typeof value !== "string" || !isAddress(value, { strict: false }))
    throw new Error(`${name} is not an address.`)
  return getAddress(value)
}

const readPasskey = (
  credentialIdHash: unknown,
  publicKey: unknown,
  name: string
): SliceWalletRegisteredRootCredential => {
  const key = readHex(publicKey, 65, `${name}'s key`)
  if (!key.startsWith("0x04"))
    throw new Error(`${name}'s key is not an uncompressed P-256 key.`)
  return {
    credentialIdHash: readHex(credentialIdHash, 32, `${name}'s credential`),
    publicKey: key
  }
}

const readRecovery = (value: unknown): SliceWalletAccountTargetRecovery => {
  const record = readRecord(
    value,
    ["permissionId", "recoveryGuardians"],
    "A target's recovery"
  )
  const permissionId = readHex(
    record.permissionId,
    4,
    "A target's recovery permission id"
  )
  const recoveryGuardians = parseSliceWalletRecoveryGuardians(
    record.recoveryGuardians
  )
  // The id must be a setup of these guardians: they rebuild what it names.
  if (
    getSliceWalletRecoveryPermissionGeneration({
      permissionId,
      recoveryGuardians
    }) === null
  )
    throw new Error("A target's recovery id is no setup of its guardians.")
  return {
    permissionId,
    recoveryGuardians: {
      guardians: recoveryGuardians.guardians.map(({ address, weight }) => ({
        address,
        weight
      })),
      threshold: recoveryGuardians.threshold
    }
  }
}

/**
 * A recovery method read from JSON as a target names one: exactly
 * `{ permissionId, recoveryGuardians }`, the guardians in their canonical
 * form and the id one of their setups under Slice's timelock. It throws on
 * anything else.
 */
export const parseSliceWalletAccountTargetRecovery = (
  value: unknown
): SliceWalletAccountTargetRecovery => readRecovery(value)

const compare = (left: bigint | number, right: bigint | number) =>
  left < right ? -1 : left > right ? 1 : 0

const readList = (value: unknown, limit: number, name: string) => {
  if (!Array.isArray(value) || value.length > limit)
    throw new Error(`${name} is not a list of at most ${limit}.`)
  return value as readonly unknown[]
}

/**
 * A target read from JSON, in its canonical form, with every bound checked.
 * It throws on anything else: another key anywhere, a version that is not
 * an integer from 1, a root that is not a passkey, a recovery whose id is
 * no setup of its guardians, more than 16 removed passkeys, a removal dated
 * after the target, or the same passkey listed twice.
 *
 * It says the target is well formed, not that anyone signed it:
 * `verifySliceWalletAccountTargetProof` does.
 */
export const parseSliceWalletAccountTarget = (
  value: unknown
): SliceWalletAccountTarget => {
  const record = readRecord(
    value,
    ["account", "recovery", "removed", "root", "rootSalt", "version"],
    "A target"
  )
  const { version } = record
  if (typeof version !== "number")
    throw new Error("A target's version is not a number.")
  assertSliceWalletAccountTargetVersion(version)
  const rootRecord = readRecord(
    record.root,
    ["credentialIdHash", "publicKey"],
    "A target's root"
  )
  const recovery =
    record.recovery === null ? null : readRecovery(record.recovery)

  const removed = readList(
    record.removed,
    sliceWalletAccountTargetRemovedLimit,
    "A target's removed passkeys"
  )
    .map((entry): SliceWalletAccountTargetRemoved => {
      const removal = readRecord(
        entry,
        ["credentialIdHash", "version"],
        "A removed passkey"
      )
      const { version: removedAt } = removal
      if (typeof removedAt !== "number")
        throw new Error("A removed passkey's version is no number.")
      assertSliceWalletAccountTargetVersion(removedAt)
      if (removedAt > version)
        throw new Error("A passkey is removed by a later target.")
      return {
        credentialIdHash: readHex(
          removal.credentialIdHash,
          32,
          "A removed passkey's credential"
        ),
        version: removedAt
      }
    })
    .sort((left, right) =>
      compare(
        hexToBigInt(left.credentialIdHash),
        hexToBigInt(right.credentialIdHash)
      )
    )
  if (
    removed.some(({ credentialIdHash }, index) => {
      const previous = removed[index - 1]
      return previous?.credentialIdHash === credentialIdHash
    })
  )
    throw new Error("A target removes the same passkey twice.")

  return {
    account: readAddress(record.account, "A target's account"),
    recovery,
    removed,
    root: readPasskey(
      rootRecord.credentialIdHash,
      rootRecord.publicKey,
      "A target's root"
    ),
    rootSalt: readHex(record.rootSalt, 32, "A target's root salt"),
    version
  }
}

/**
 * A target as the ID registry and a browser store it: plain JSON in its
 * canonical form. `parseSliceWalletAccountTarget` reads it back.
 */
export const serializeSliceWalletAccountTarget = (
  target: SliceWalletAccountTarget
): SliceWalletAccountTarget => parseSliceWalletAccountTarget(target)

const hashOf = (
  parameters: Parameters<typeof encodeAbiParameters>[0],
  values: readonly unknown[]
) => keccak256(encodeAbiParameters(parameters, values as never))

/**
 * A target's hash, the one its marker and its proof name. The target is
 * taken in its canonical form, so its lists' order as given never matters.
 *
 *   keccak256(abi.encode(
 *     string  "slice-id-account-target-v1",
 *     address account,
 *     uint64  version,
 *     bytes32 root.credentialIdHash,
 *     bytes   root.publicKey,
 *     bytes32 rootSalt,
 *     bytes32 recoveryHash,
 *     bytes32 removedHash))
 *
 * - `recoveryHash`: 32 zero bytes for no recovery, else
 *   `keccak256(abi.encode(bytes4 permissionId, address[] guardians,
 *   uint24[] weights, uint24 threshold))`, the guardians in ascending
 *   address order.
 * - `removedHash`: `keccak256(abi.encode((bytes32 credentialIdHash, uint64
 *   version)[]))`, in ascending `credentialIdHash`.
 */
export const hashSliceWalletAccountTarget = (
  target: SliceWalletAccountTarget
) => {
  const { account, recovery, removed, root, rootSalt, version } =
    parseSliceWalletAccountTarget(target)
  const recoveryHash =
    recovery === null
      ? zeroHash
      : hashOf(
          [
            { type: "bytes4" },
            { type: "address[]" },
            { type: "uint24[]" },
            { type: "uint24" }
          ],
          [
            recovery.permissionId,
            recovery.recoveryGuardians.guardians.map(({ address }) => address),
            recovery.recoveryGuardians.guardians.map(({ weight }) => weight),
            recovery.recoveryGuardians.threshold
          ]
        )
  const removedHash = hashOf(
    [
      {
        components: [
          { name: "credentialIdHash", type: "bytes32" },
          { name: "version", type: "uint64" }
        ],
        type: "tuple[]"
      }
    ],
    [removed.map((entry) => ({ ...entry, version: BigInt(entry.version) }))]
  )
  return hashOf(
    [
      { type: "string" },
      { type: "address" },
      { type: "uint64" },
      { type: "bytes32" },
      { type: "bytes" },
      { type: "bytes32" },
      { type: "bytes32" },
      { type: "bytes32" }
    ],
    [
      targetHashTag,
      account,
      BigInt(version),
      root.credentialIdHash,
      root.publicKey,
      rootSalt,
      recoveryHash,
      removedHash
    ]
  )
}

const requiredOperationFields = [
  "callData",
  "callGasLimit",
  "maxFeePerGas",
  "maxPriorityFeePerGas",
  "nonce",
  "preVerificationGas",
  "sender",
  "signature",
  "verificationGasLimit"
] as const
const factoryFields = ["factory", "factoryData"] as const
const paymasterFields = [
  "paymaster",
  "paymasterData",
  "paymasterPostOpGasLimit",
  "paymasterVerificationGasLimit"
] as const

const readQuantity = (value: unknown, maximum: bigint, name: string) => {
  // A quantity in its one spelling: no leading zero.
  if (typeof value !== "string" || !/^0x(0|[1-9a-f][0-9a-f]*)$/.test(value))
    throw new Error(`${name} is not a hex quantity.`)
  const quantity = BigInt(value)
  if (quantity > maximum) throw new Error(`${name} is too large.`)
  return quantity
}

const readData = (value: unknown, maximum: number, name: string) => {
  const data = readHex(value, null, name)
  if (size(data) > maximum) throw new Error(`${name} is too long.`)
  return data
}

/** A signer as a proof's JSON carries it: a root's with its configuration. */
const wireSigner = (
  signer: SliceWalletAccountTargetSigner
):
  | {
      configuration: Hex
      credentialIdHash: Hex
      kind: "root"
      publicKey: Hex
    }
  | { credentialIdHash: Hex; kind: "device"; publicKey: Hex } =>
  signer.kind === "root"
    ? {
        configuration: signer.configuration,
        credentialIdHash: signer.credentialIdHash,
        kind: signer.kind,
        publicKey: signer.publicKey
      }
    : {
        credentialIdHash: signer.credentialIdHash,
        kind: signer.kind,
        publicKey: signer.publicKey
      }

/**
 * A target's proof read from JSON, its fields and bounds checked. It is
 * exactly `{ chainId, signer, userOperation }`:
 *
 * - `chainId`: a chain's id, or null for a replayable operation;
 * - `signer`: `{ credentialIdHash, publicKey, kind }`, `kind` being `root`
 *   or `device`, and a root's `configuration`, the configuration hash its
 *   approval was signed under;
 * - `userOperation`: `sender`, `callData`, `signature` and, as hex
 *   quantities, `nonce`, `callGasLimit`, `verificationGasLimit`,
 *   `preVerificationGas`, `maxFeePerGas` and `maxPriorityFeePerGas`. A
 *   chain-bound operation may also carry its deployment (`factory` with
 *   `factoryData`) and its paymaster (`paymaster` with `paymasterData`,
 *   `paymasterVerificationGasLimit` and `paymasterPostOpGasLimit`), which
 *   its hash covers.
 *
 * It throws on anything else, any other key included. Whether the signer
 * signed the operation, and for which target, is
 * `verifySliceWalletAccountTargetProof`'s to say.
 */
export const parseSliceWalletAccountTargetProof = (
  value: unknown
): SliceWalletAccountTargetProof => {
  const record = readRecord(
    value,
    ["chainId", "signer", "userOperation"],
    "A target's proof"
  )
  const { chainId } = record
  if (
    chainId !== null &&
    (typeof chainId !== "number" ||
      !Number.isSafeInteger(chainId) ||
      chainId < 1)
  )
    throw new Error("A target proof's chain is a chain id or null.")
  const kind = isRecord(record.signer) ? record.signer.kind : undefined
  if (kind !== "device" && kind !== "root")
    throw new Error("A target proof's signer is a root or a device.")
  // A root's approval signs under the configuration it names; a device's
  // names none.
  const signerRecord = readRecord(
    record.signer,
    kind === "root"
      ? ["configuration", "credentialIdHash", "kind", "publicKey"]
      : ["credentialIdHash", "kind", "publicKey"],
    "A target proof's signer"
  )
  const passkey = readPasskey(
    signerRecord.credentialIdHash,
    signerRecord.publicKey,
    "A target proof's signer"
  )
  const signer: SliceWalletAccountTargetSigner =
    kind === "root"
      ? {
          ...passkey,
          configuration: readHex(
            signerRecord.configuration,
            32,
            "A target proof's configuration"
          ),
          kind
        }
      : { ...passkey, kind }

  if (!isRecord(record.userOperation))
    throw new Error("A target proof's operation is not an object.")
  const given = record.userOperation
  const deploys = factoryFields.some((field) => field in given)
  const sponsored = paymasterFields.some((field) => field in given)
  // A replayable operation's bytes are every chain's: no deployment, no
  // paymaster.
  if (chainId === null && (deploys || sponsored))
    throw new Error("A replayable operation deploys and is paid by nothing.")
  const operation = readRecord(
    given,
    [
      ...requiredOperationFields,
      ...(deploys ? factoryFields : []),
      ...(sponsored ? paymasterFields : [])
    ],
    "A target proof's operation"
  )
  const quantity = (field: string, maximum = uint128) =>
    readQuantity(operation[field], maximum, `A target proof's ${field}`)
  const userOperation: SliceWalletAccountTargetUserOperation = {
    callData: readData(
      operation.callData,
      maximumCallDataSize,
      "A target proof's callData"
    ),
    callGasLimit: quantity("callGasLimit"),
    ...(deploys
      ? {
          factory: readAddress(operation.factory, "A target proof's factory"),
          factoryData: readData(
            operation.factoryData,
            maximumFactoryDataSize,
            "A target proof's factoryData"
          )
        }
      : {}),
    maxFeePerGas: quantity("maxFeePerGas"),
    maxPriorityFeePerGas: quantity("maxPriorityFeePerGas"),
    nonce: quantity("nonce", uint256),
    ...(sponsored
      ? {
          paymaster: readAddress(
            operation.paymaster,
            "A target proof's paymaster"
          ),
          paymasterData: readData(
            operation.paymasterData,
            maximumPaymasterDataSize,
            "A target proof's paymasterData"
          ),
          paymasterPostOpGasLimit: quantity("paymasterPostOpGasLimit"),
          paymasterVerificationGasLimit: quantity(
            "paymasterVerificationGasLimit"
          )
        }
      : {}),
    preVerificationGas: quantity("preVerificationGas", uint256),
    sender: readAddress(operation.sender, "A target proof's sender"),
    signature: readData(
      operation.signature,
      maximumSignatureSize,
      "A target proof's signature"
    ),
    verificationGasLimit: quantity("verificationGasLimit")
  }
  return { chainId, signer, userOperation }
}

/**
 * A target's proof as the ID registry and a browser store it: plain JSON,
 * quantities as hex, hex in lowercase, addresses checksummed.
 * `parseSliceWalletAccountTargetProof` reads it back. It throws for a proof
 * that is not one.
 */
export const serializeSliceWalletAccountTargetProof = (
  proof: SliceWalletAccountTargetProof
) => {
  const { chainId, signer, userOperation } = proof
  const quantities = Object.fromEntries(
    Object.entries(userOperation).map(([field, value]) => [
      field,
      typeof value === "bigint" ? toHex(value) : value
    ])
  )
  // Read back: what is written is what a reader takes.
  const parsed = parseSliceWalletAccountTargetProof({
    chainId,
    signer: wireSigner(signer),
    userOperation: quantities
  })
  return {
    chainId: parsed.chainId,
    signer: wireSigner(parsed.signer),
    userOperation: Object.fromEntries(
      Object.entries(parsed.userOperation).map(([field, value]) => [
        field,
        typeof value === "bigint" ? toHex(value) : value
      ])
    ) as Record<string, string>
  }
}

/** The fields of an operation its hash covers, or that change it, but a proof cannot carry. */
const unprovableOperationFields = [
  "authorization",
  "eip7702Auth",
  "initCode",
  "paymasterAndData",
  "paymasterSignature"
] as const

/**
 * A target's proof, from one signed operation of the change that set it:
 * the fields its hash covers and its signature, with who signed it. For a
 * change signed for several groups of chains, any one of its operations
 * proves the same; store one.
 *
 * `chainId` is null for an operation signed in Kernel's replayable mode,
 * and the operation's chain otherwise (a device's enabling operation, with
 * its deployment and paymaster where it has them). It throws for an
 * operation a proof cannot carry. It checks no signature:
 * `verifySliceWalletAccountTargetProof` does.
 */
export const buildSliceWalletAccountTargetProof = ({
  chainId,
  signer,
  userOperation
}: {
  chainId: number | null
  signer: SliceWalletAccountTargetSigner
  userOperation: SliceWalletAccountTargetUserOperation
}): SliceWalletAccountTargetProof => {
  const extra = userOperation as Record<string, unknown>
  for (const field of unprovableOperationFields)
    if (extra[field] !== undefined && extra[field] !== null)
      throw new Error(`A target's proof cannot carry an operation's ${field}.`)
  // What EntryPoint hashes: a deployment only with a factory, a paymaster's
  // fields only with a paymaster, each absent part of either as empty. A
  // bundler answers the fields an operation lacks as null.
  const { factory, paymaster } = userOperation
  const hashed = {
    ...Object.fromEntries(
      requiredOperationFields.map((field) => [field, userOperation[field]])
    ),
    ...(factory == null
      ? {}
      : { factory, factoryData: userOperation.factoryData ?? "0x" }),
    ...(paymaster == null
      ? {}
      : {
          paymaster,
          paymasterData: userOperation.paymasterData ?? "0x",
          paymasterPostOpGasLimit: userOperation.paymasterPostOpGasLimit ?? 0n,
          paymasterVerificationGasLimit:
            userOperation.paymasterVerificationGasLimit ?? 0n
        })
  }
  return parseSliceWalletAccountTargetProof({
    chainId,
    signer: wireSigner(signer),
    userOperation: Object.fromEntries(
      Object.entries(hashed).map(([field, value]) => [
        field,
        typeof value === "bigint" ? toHex(value) : value
      ])
    )
  })
}

const signaturesAbiParameters = [
  { name: "signatures", type: "bytes[]" }
] as const

/**
 * A device permission's signature, taken apart: DevicePolicy's empty slot,
 * then the passkey's assertion, in the one encoding. Null for anything else.
 */
const readDeviceAssertion = (signature: Hex) => {
  const [signatures] = decodeAbiParameters(signaturesAbiParameters, signature)
  const [policy, assertion, ...others] = signatures
  return policy === "0x" &&
    assertion !== undefined &&
    others.length === 0 &&
    encodeAbiParameters(signaturesAbiParameters, [signatures]) === signature
    ? assertion
    : null
}

/**
 * The passkey assertion a proof's operation carries, for the validation its
 * nonce asks of Kernel, or null when that is not the signer's own:
 *
 * - the root's, on its replayable key or, for a chain, on its ordinary one;
 * - the signer's device permission's, on that permission's replayable key
 *   or, for a chain, its ordinary one;
 * - a device's enabling operation (mode 0x0c), for a chain, installing
 *   exactly the signer.
 */
const readProofAssertion = ({
  chainId,
  signer,
  userOperation: { nonce, signature }
}: SliceWalletAccountTargetProof) => {
  const { customKey, validationMode, validationType } = decodeKernelNonce(nonce)
  const { key } = splitKernelNonce(nonce)
  const replayable = chainId === null
  if (signer.kind === "root")
    return validationType === kernelValidationType.root &&
      key ===
        (replayable
          ? getKernelReplayableRootNonceKey(customKey)
          : getKernelRootNonceKey(customKey))
      ? signature
      : null
  const permissionId = getSliceWalletDevicePermissionId(signer.credentialIdHash)
  if (!replayable && validationMode === kernelValidationMode.enableReplayable) {
    const enabling = parseSliceWalletDeviceEnablingUserOperation({
      nonce,
      signature
    })
    return enabling !== null &&
      enabling.credential.credentialIdHash.toLowerCase() ===
        signer.credentialIdHash &&
      enabling.credential.publicKey.toLowerCase() === signer.publicKey
      ? readDeviceAssertion(enabling.userOperationSignature)
      : null
  }
  return key ===
    getKernelPermissionNonceKey({ customKey, permissionId, replayable })
    ? readDeviceAssertion(signature)
    : null
}

/**
 * Whether a signed operation's signature holds its signer's passkey
 * signature, made at Slice ID's origin, over the operation's hash: Kernel's
 * chain-agnostic hash for a replayable operation, EntryPoint's for
 * `chainId` otherwise, under the validation the operation's nonce names
 * (the root's, the signer's own device permission's, or that device's
 * enabling operation), on any nonce key of it. A root signs a packed
 * approval of that hash under the proof's configuration hash; a device, a
 * WebAuthn assertion of the hash itself. No chain is read.
 *
 * It answers false for anything else. It says nothing of what the
 * operation does: that is its reader's to check, before this.
 */
export const verifySliceWalletSignedOperation = ({
  idOrigin,
  operation
}: {
  idOrigin: string
  /** The signer and its operation, in the shape of a target's proof. */
  operation: SliceWalletAccountTargetProof
}) => {
  try {
    const assertion = readProofAssertion(operation)
    if (assertion === null) return false
    const { chainId, signer, userOperation } = operation
    const hash =
      chainId === null
        ? getKernelChainAgnosticUserOperationHash({
            entryPointAddress: kernelEntryPoint.address,
            userOperation: { ...userOperation, signature: "0x" }
          })
        : getUserOperationHash({
            chainId,
            entryPointAddress: kernelEntryPoint.address,
            entryPointVersion: "0.9",
            userOperation
          })
    if (signer.kind === "root")
      return verifySliceWalletPasskeyApproval({
        approval: assertion,
        challenge: getSliceWalletRootOperationApprovalHash({
          // A replayable approval's domain names no chain.
          chainId: chainId ?? 0,
          configuration: signer.configuration,
          replayable: chainId === null,
          userOperationHash: hash,
          validator: sliceWalletKernelAddresses.weightedValidator
        }),
        idOrigin,
        publicKey: signer.publicKey
      })
    return verifySliceWalletRootAssertion({
      authorizationSignature: assertion,
      challenge: hash,
      idOrigin,
      rootCredential: signer
    })
  } catch {
    // A signature that isn't one is nobody's.
    return false
  }
}

/**
 * Whether `proof` shows its signer signed `target`, with no chain read:
 *
 * 1. the proof's operation is the target's account's;
 * 2. its calldata is the account's batch ending with the two markers of
 *    this target's version and hash (`readSliceWalletAccountTargetMarkers`);
 * 3. its signature is its signer's over that operation
 *    (`verifySliceWalletSignedOperation`).
 *
 * It answers false for anything else, a malformed target or proof included.
 * It says nothing of any chain: whether the signer is a passkey of the
 * account, and has a say on a given chain, is the reader's to establish. A
 * root's signature names no credential, so a reader that knows the signer
 * by its `credentialIdHash` compares the key it holds for it.
 */
export const verifySliceWalletAccountTargetProof = ({
  idOrigin,
  proof,
  target
}: {
  idOrigin: string
  proof: SliceWalletAccountTargetProof
  target: SliceWalletAccountTarget
}) => {
  try {
    const canonical = parseSliceWalletAccountTarget(target)
    const checked = parseSliceWalletAccountTargetProof(
      serializeSliceWalletAccountTargetProof(proof)
    )
    const { userOperation } = checked
    if (!isAddressEqual(userOperation.sender, canonical.account)) return false
    const markers = readSliceWalletAccountTargetMarkers({
      account: canonical.account,
      callData: userOperation.callData
    })
    if (
      markers === null ||
      markers.version !== canonical.version ||
      markers.targetKey !==
        getSliceWalletAccountTargetKey(hashSliceWalletAccountTarget(canonical))
    )
      return false
    return verifySliceWalletSignedOperation({ idOrigin, operation: checked })
  } catch {
    // A target or an operation that isn't one proves nothing.
    return false
  }
}
