import {
  type Address,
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
import { sliceWalletKernelAddresses } from "./constants"
import {
  kernelEntryPoint,
  kernelValidationMode,
  kernelValidationType
} from "./kernel/constants"
import { decodeKernelNonce } from "./kernel/nonce"
import { getKernelChainAgnosticUserOperationHash } from "./kernel/userOperationHash"
import { getSliceWalletOwnerId, sliceWalletOwnerKeyPattern } from "./ownerKey"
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
  getSliceWalletRootOperationsApprovalHash,
  getSliceWalletRootOperationsRoot,
  readSliceWalletRootOperationsSignature
} from "./weightedOperations"
import {
  getSliceWalletRootOperationApprovalHash,
  getSliceWalletRootProposalHash,
  verifySliceWalletRootApproval
} from "./weightedRoot"

/** The most passkeys a target names as the root's owners. */
export const sliceWalletAccountTargetOwnerLimit = 16

/** The most removed passkeys a target lists. */
export const sliceWalletAccountTargetRemovedLimit = 16

/** What a target's hash starts with: the encoding's name and version. */
const targetHashTag = "slice-id-account-target-v1"

/**
 * The most bytes each part of a proof's operation holds. A batch of ten
 * calls and an account's creation are each a few kilobytes at their widest;
 * a signature holds three owners' approvals, each by both of its keys, and
 * its proof adds 32 bytes for each level of its tree.
 */
const maximumCallDataSize = 32_768
const maximumSignatureSize = 32_768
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
  const key = readHex(publicKey, null, `${name}'s key`)
  if (!sliceWalletOwnerKeyPattern.test(key))
    throw new Error(
      key.startsWith("0x04")
        ? `${name}'s key is not 97 bytes: a passkey's and a leanSPHINCS key.`
        : `${name}'s key is not an uncompressed P-256 key.`
    )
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

/** An owner's order in a target: its id (`getSliceWalletOwnerId`). */
const ownerIdOf = ({ publicKey }: { publicKey: Hex }) =>
  hexToBigInt(getSliceWalletOwnerId(publicKey))

/**
 * A target read from JSON, in its canonical form, with every bound checked.
 * It throws on anything else: another key anywhere, a version that is not
 * an integer from 1, no owner or more than 16, an owner that is not a
 * passkey, a recovery whose id is no setup of its guardians, more than 16
 * removed passkeys, a removal dated after the target, the same passkey
 * listed twice, or one both an owner and removed.
 *
 * It says the target is well formed, not that anyone signed it:
 * `verifySliceWalletAccountTargetProof` does.
 */
export const parseSliceWalletAccountTarget = (
  value: unknown
): SliceWalletAccountTarget => {
  const record = readRecord(
    value,
    ["account", "owners", "recovery", "removed", "version"],
    "A target"
  )
  const { version } = record
  if (typeof version !== "number")
    throw new Error("A target's version is not a number.")
  assertSliceWalletAccountTargetVersion(version)
  const ownerList = readList(
    record.owners,
    sliceWalletAccountTargetOwnerLimit,
    "A target's owners"
  )
  if (ownerList.length === 0) throw new Error("A target names an owner.")
  const owners = ownerList
    .map((entry) => {
      const owner = readRecord(
        entry,
        ["credentialIdHash", "publicKey"],
        "A target's owner"
      )
      return readPasskey(
        owner.credentialIdHash,
        owner.publicKey,
        "A target's owner"
      )
    })
    .sort((left, right) => compare(ownerIdOf(left), ownerIdOf(right)))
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
        ["credentialIdHash", "publicKey", "version"],
        "A removed passkey"
      )
      const { version: removedAt } = removal
      if (typeof removedAt !== "number")
        throw new Error("A removed passkey's version is no number.")
      assertSliceWalletAccountTargetVersion(removedAt)
      if (removedAt > version)
        throw new Error("A passkey is removed by a later target.")
      return {
        ...readPasskey(
          removal.credentialIdHash,
          removal.publicKey,
          "A removed passkey"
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
  const passkeys = [...owners, ...removed]
  if (
    new Set(passkeys.map(({ credentialIdHash }) => credentialIdHash)).size !==
      passkeys.length ||
    new Set(passkeys.map((passkey) => ownerIdOf(passkey))).size !==
      passkeys.length
  )
    throw new Error("A target names the same passkey twice.")

  return {
    account: readAddress(record.account, "A target's account"),
    owners,
    recovery,
    removed,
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
 *     bytes32 ownersHash,
 *     bytes32 recoveryHash,
 *     bytes32 removedHash))
 *
 * - `ownersHash`: `keccak256(abi.encode((bytes32 credentialIdHash, bytes
 *   publicKey)[]))`, in ascending owner id.
 * - `recoveryHash`: 32 zero bytes for no recovery, else
 *   `keccak256(abi.encode(bytes4 permissionId, address[] guardians,
 *   uint24[] weights, uint24 threshold))`, the guardians in ascending
 *   address order.
 * - `removedHash`: `keccak256(abi.encode((bytes32 credentialIdHash, bytes
 *   publicKey, uint64 version)[]))`, in ascending `credentialIdHash`.
 */
export const hashSliceWalletAccountTarget = (
  target: SliceWalletAccountTarget
) => {
  const { account, owners, recovery, removed, version } =
    parseSliceWalletAccountTarget(target)
  const passkeyComponents = [
    { name: "credentialIdHash", type: "bytes32" },
    { name: "publicKey", type: "bytes" }
  ] as const
  const ownersHash = hashOf(
    [{ components: passkeyComponents, type: "tuple[]" }],
    [
      owners.map(({ credentialIdHash, publicKey }) => ({
        credentialIdHash,
        publicKey
      }))
    ]
  )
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
        components: [...passkeyComponents, { name: "version", type: "uint64" }],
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
      { type: "bytes32" },
      { type: "bytes32" }
    ],
    [
      targetHashTag,
      account,
      BigInt(version),
      ownersHash,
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

/** A signer as a proof's JSON carries it. */
const wireSigner = ({
  credentialIdHash,
  installHash,
  publicKey
}: SliceWalletAccountTargetSigner): SliceWalletAccountTargetSigner => ({
  credentialIdHash,
  installHash,
  publicKey
})

/**
 * A target's proof read from JSON, its fields and bounds checked. It is
 * exactly `{ chainId, signer, userOperation }`:
 *
 * - `chainId`: a chain's id, or null for a replayable operation;
 * - `signer`: `{ credentialIdHash, installHash, publicKey }`, the passkey
 *   and the root's install hash its approval was signed under;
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
  const signerRecord = readRecord(
    record.signer,
    ["credentialIdHash", "installHash", "publicKey"],
    "A target proof's signer"
  )
  const signer: SliceWalletAccountTargetSigner = {
    ...readPasskey(
      signerRecord.credentialIdHash,
      signerRecord.publicKey,
      "A target proof's signer"
    ),
    installHash: readHex(
      signerRecord.installHash,
      32,
      "A target proof's install hash"
    )
  }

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
 * the fields its hash covers and its signature, with who signed it. Every
 * operation of a change (each chain's own, and its catch-up copy) proves
 * the same; store one.
 *
 * `chainId` is null for an operation signed in Kernel's replayable mode,
 * and the operation's chain otherwise (with its deployment and paymaster
 * where it has them). It throws for an operation a proof cannot carry. It
 * checks no signature: `verifySliceWalletAccountTargetProof` does.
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

/**
 * Whether a proof's operation asks Kernel for the root's validation, in the
 * mode its chain says: replayable for no chain, bound to it otherwise, and
 * never one that installs modules first.
 */
const asksForRoot = ({
  chainId,
  userOperation: { nonce }
}: SliceWalletAccountTargetProof) => {
  const { validationMode, validationType } = decodeKernelNonce(nonce)
  return (
    validationType === kernelValidationType.root &&
    validationMode ===
      (chainId === null
        ? kernelValidationMode.replayable
        : kernelValidationMode.normal)
  )
}

/**
 * Whether a signed operation's signature is its signer's, an owner of the
 * account's root, made at Slice ID's origin, with no chain read. The hash
 * the root checks is the operation's final hash under the signer's install
 * hash (`getSliceWalletRootOperationApprovalHash`): of Kernel's
 * chain-agnostic hash for a replayable operation, of EntryPoint's for
 * `chainId` otherwise. The signature is the signer's packed approval of
 * that hash, or one approval of several operations: the prefix, a root, a
 * proof leading from that hash to the root, and the signer's approval of
 * the root (`readSliceWalletRootOperationsSignature`).
 *
 * The nonce must ask for the root's validation in the operation's mode, on
 * any nonce key. It answers false for anything else. It says nothing of
 * what the operation does: that is its reader's to check, before this.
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
    if (!asksForRoot(operation)) return false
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
    const validator = sliceWalletKernelAddresses.weightedValidator
    const leaf = getSliceWalletRootOperationApprovalHash({
      // A replayable approval's domain names no chain.
      chainId: chainId ?? 0,
      installHash: signer.installHash,
      replayable: chainId === null,
      userOperationHash: hash,
      validator
    })
    const several = readSliceWalletRootOperationsSignature(
      userOperation.signature
    )
    if (several === null)
      return verifySliceWalletRootApproval({
        approval: userOperation.signature,
        hash: leaf,
        idOrigin,
        publicKey: signer.publicKey
      })
    // One approval signs the final hashes' root alone; the proposals' root
    // must still be reached from the operation's own proposal hash.
    const proposal = getSliceWalletRootProposalHash({
      chainId: chainId ?? 0,
      installHash: signer.installHash,
      replayable: chainId === null,
      userOperation,
      validator
    })
    const reaches = (branch: { proof: readonly Hex[]; root: Hex }, from: Hex) =>
      getSliceWalletRootOperationsRoot({
        leaf: from,
        proof: branch.proof
      }).toLowerCase() === branch.root.toLowerCase()
    return (
      reaches(several, leaf) &&
      reaches(several.proposal, proposal) &&
      verifySliceWalletRootApproval({
        approval: several.approvals,
        hash: getSliceWalletRootOperationsApprovalHash({
          root: several.root,
          validator
        }),
        idOrigin,
        publicKey: signer.publicKey
      })
    )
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
 * It says nothing of any chain: whether the signer is an owner of the
 * account's root there, under the install hash it signed under, is the
 * reader's to establish. A root's signature names no credential, so a
 * reader that knows the signer by its `credentialIdHash` compares the key
 * it holds for it.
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
