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
import {
  assertSliceWalletDeviceApprovalIndex,
  getSliceWalletDevicePermissionId
} from "./devicePermission"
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
  SliceWalletAccountTargetStopped,
  SliceWalletAccountTargetUserOperation
} from "./types/accountTarget"

/** The most recovery requests a target ends. */
export const sliceWalletAccountTargetStoppedLimit = 8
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

const maximumRequestKey = 0xffff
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
 * no setup of its guardians, more than 8 stopped requests or 16 removed
 * passkeys, a stopped request of another permission than the target's
 * recovery (so none without a recovery), a request key outside 1 to 65,535,
 * a removal dated after the target, or the same request or the same
 * passkey's approval listed twice.
 *
 * It says the target is well formed, not that anyone signed it:
 * `verifySliceWalletAccountTargetProof` does.
 */
export const parseSliceWalletAccountTarget = (
  value: unknown
): SliceWalletAccountTarget => {
  const record = readRecord(
    value,
    ["account", "recovery", "removed", "root", "stopped", "version"],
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

  const stopped = readList(
    record.stopped,
    sliceWalletAccountTargetStoppedLimit,
    "A target's stopped requests"
  )
    .map((entry): SliceWalletAccountTargetStopped => {
      const request = readRecord(
        entry,
        ["permissionId", "requestKey"],
        "A stopped request"
      )
      const permissionId = readHex(
        request.permissionId,
        4,
        "A stopped request's permission id"
      )
      const { requestKey } = request
      if (
        typeof requestKey !== "number" ||
        !Number.isInteger(requestKey) ||
        requestKey < 1 ||
        requestKey > maximumRequestKey
      )
        throw new Error("A stopped request's key is 1 to 65,535.")
      // A request dies with its permission: only the current one's count.
      if (permissionId !== recovery?.permissionId)
        throw new Error(
          "A stopped request is not of the target's recovery method."
        )
      return { permissionId, requestKey }
    })
    .sort((left, right) => compare(left.requestKey, right.requestKey))
  if (
    stopped.some(
      ({ requestKey }, index) => stopped[index - 1]?.requestKey === requestKey
    )
  )
    throw new Error("A target stops the same request twice.")

  const removed = readList(
    record.removed,
    sliceWalletAccountTargetRemovedLimit,
    "A target's removed passkeys"
  )
    .map((entry): SliceWalletAccountTargetRemoved => {
      const removal = readRecord(
        entry,
        ["approvalIndex", "credentialIdHash", "version"],
        "A removed passkey"
      )
      const { approvalIndex, version: removedAt } = removal
      if (typeof approvalIndex !== "number" || typeof removedAt !== "number")
        throw new Error("A removed passkey's index or version is no number.")
      assertSliceWalletDeviceApprovalIndex(approvalIndex)
      assertSliceWalletAccountTargetVersion(removedAt)
      if (removedAt > version)
        throw new Error("A passkey is removed by a later target.")
      return {
        approvalIndex,
        credentialIdHash: readHex(
          removal.credentialIdHash,
          32,
          "A removed passkey's credential"
        ),
        version: removedAt
      }
    })
    .sort(
      (left, right) =>
        compare(
          hexToBigInt(left.credentialIdHash),
          hexToBigInt(right.credentialIdHash)
        ) || compare(left.approvalIndex, right.approvalIndex)
    )
  if (
    removed.some(({ approvalIndex, credentialIdHash }, index) => {
      const previous = removed[index - 1]
      return (
        previous?.credentialIdHash === credentialIdHash &&
        previous.approvalIndex === approvalIndex
      )
    })
  )
    throw new Error("A target removes the same passkey's approval twice.")

  return {
    account: readAddress(record.account, "A target's account"),
    recovery,
    removed,
    root: readPasskey(
      rootRecord.credentialIdHash,
      rootRecord.publicKey,
      "A target's root"
    ),
    stopped,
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
 *     bytes32 recoveryHash,
 *     bytes32 stoppedHash,
 *     bytes32 removedHash))
 *
 * - `recoveryHash`: 32 zero bytes for no recovery, else
 *   `keccak256(abi.encode(bytes4 permissionId, address[] guardians,
 *   uint24[] weights, uint24 threshold))`, the guardians in ascending
 *   address order.
 * - `stoppedHash`: `keccak256(abi.encode((bytes4 permissionId, uint16
 *   requestKey)[]))`, in ascending `requestKey`.
 * - `removedHash`: `keccak256(abi.encode((bytes32 credentialIdHash, uint32
 *   approvalIndex, uint64 version)[]))`, in ascending `credentialIdHash`,
 *   then `approvalIndex`.
 */
export const hashSliceWalletAccountTarget = (
  target: SliceWalletAccountTarget
) => {
  const { account, recovery, removed, root, stopped, version } =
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
  const stoppedHash = hashOf(
    [
      {
        components: [
          { name: "permissionId", type: "bytes4" },
          { name: "requestKey", type: "uint16" }
        ],
        type: "tuple[]"
      }
    ],
    [stopped]
  )
  const removedHash = hashOf(
    [
      {
        components: [
          { name: "credentialIdHash", type: "bytes32" },
          { name: "approvalIndex", type: "uint32" },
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
      recoveryHash,
      stoppedHash,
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

/**
 * A target's proof read from JSON, its fields and bounds checked. It is
 * exactly `{ chainId, signer, userOperation }`:
 *
 * - `chainId`: a chain's id, or null for a replayable operation;
 * - `signer`: `{ credentialIdHash, publicKey, kind }`, `kind` being `root`
 *   or `device`;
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
    ["credentialIdHash", "kind", "publicKey"],
    "A target proof's signer"
  )
  const { kind } = signerRecord
  if (kind !== "device" && kind !== "root")
    throw new Error("A target proof's signer is a root or a device.")
  const signer: SliceWalletAccountTargetSigner = {
    ...readPasskey(
      signerRecord.credentialIdHash,
      signerRecord.publicKey,
      "A target proof's signer"
    ),
    kind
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
    signer: {
      credentialIdHash: signer.credentialIdHash,
      kind: signer.kind,
      publicKey: signer.publicKey
    },
    userOperation: quantities
  })
  return {
    chainId: parsed.chainId,
    signer: parsed.signer,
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
    signer: {
      credentialIdHash: signer.credentialIdHash,
      kind: signer.kind,
      publicKey: signer.publicKey
    },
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
 * A device permission's signature, taken apart: SudoPolicy's empty slot,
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
 * Whether `proof` shows its signer signed `target`, with no chain read:
 *
 * 1. the proof's operation is the target's account's;
 * 2. its calldata is the account's batch ending with the two markers of
 *    this target's version and hash (`readSliceWalletAccountTargetMarkers`);
 * 3. its signature holds the signer's passkey assertion, made at Slice ID's
 *    origin, over the operation's hash: Kernel's chain-agnostic hash for a
 *    replayable operation, EntryPoint's for `chainId` otherwise, under the
 *    validation the operation's nonce names (the root's, the signer's own
 *    device permission's, or that device's enabling operation).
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
    const { chainId, signer, userOperation } = checked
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
    const assertion = readProofAssertion(checked)
    if (assertion === null) return false
    return verifySliceWalletRootAssertion({
      authorizationSignature: assertion,
      challenge:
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
            }),
      idOrigin,
      rootCredential: signer
    })
  } catch {
    // A target, an operation or a signature that isn't one proves nothing.
    return false
  }
}
