import {
  type Address,
  compactSignatureToSignature,
  concat,
  getAddress,
  type Hex,
  hexToBytes,
  isHex,
  parseCompactSignature,
  parseSignature,
  serializeSignature,
  size,
  slice
} from "viem"

/**
 * What the weighted modules' approvals share: WeightedValidator's (the
 * root's owners) and WeightedSigner's (a permission's signers, recovery's
 * guardians among them). Both verify the same packed approvals, under an
 * EIP-712 domain of their own name, and both bind every approval to the
 * configuration hash, the keccak of their install data.
 */
export type SliceWalletWeightedModule = "WeightedSigner" | "WeightedValidator"

/**
 * A weighted module's EIP-712 domain. Without `chainId` it is the
 * chain-agnostic one: a replayable operation's approvals, and messages,
 * whose hash Kernel already binds to the chain unless replayable.
 */
export const getSliceWalletWeightedDomain = ({
  chainId,
  module,
  verifyingContract
}: {
  chainId?: number
  module: SliceWalletWeightedModule
  verifyingContract: Address
}) => ({
  name: module,
  version: "0.0.1",
  ...(chainId === undefined ? {} : { chainId }),
  verifyingContract: getAddress(verifyingContract)
})

const operationTypes = {
  WeightedUserOperation: [
    { name: "userOpHash", type: "bytes32" },
    { name: "configurationHash", type: "bytes32" }
  ]
} as const

/**
 * An operation's final approval: the hash Kernel hands the module (the
 * operation's hash, or its chain-agnostic hash in replayable mode) with the
 * configuration hash, in the module's domain, without the chain when
 * replayable. It binds the whole operation, its gas included.
 */
export const getSliceWalletWeightedOperationTypedData = ({
  chainId,
  configuration,
  module,
  replayable,
  userOperationHash,
  verifyingContract
}: {
  /** Needed only for a chain-bound (non-replayable) operation. */
  chainId?: number
  configuration: Hex
  module: SliceWalletWeightedModule
  replayable: boolean
  userOperationHash: Hex
  verifyingContract: Address
}) => {
  if (!replayable && chainId === undefined)
    throw new Error("A chain-bound approval needs its chain.")
  return {
    domain: getSliceWalletWeightedDomain({
      ...(replayable ? {} : { chainId }),
      module,
      verifyingContract
    }),
    message: {
      configurationHash: configuration,
      userOpHash: userOperationHash
    },
    primaryType: "WeightedUserOperation" as const,
    types: operationTypes
  }
}

const proposalTypes = {
  Proposal: [
    { name: "account", type: "address" },
    { name: "id", type: "bytes32" },
    { name: "callData", type: "bytes" },
    { name: "nonce", type: "uint256" },
    { name: "configurationHash", type: "bytes32" }
  ]
} as const

/**
 * Every approval of an operation but the last: its account, the
 * permission's 32-byte id (zero for the root), its calls and nonce, and the
 * configuration hash, never its gas. The last approver alone chooses the
 * fees, so a fee change sends no one back to approve again.
 */
export const getSliceWalletWeightedProposalTypedData = ({
  chainId,
  configuration,
  id,
  module,
  operation,
  replayable,
  verifyingContract
}: {
  /** Needed only for a chain-bound (non-replayable) operation. */
  chainId?: number
  configuration: Hex
  id: Hex
  module: SliceWalletWeightedModule
  operation: { callData: Hex; nonce: bigint; sender: Address }
  replayable: boolean
  verifyingContract: Address
}) => {
  if (!replayable && chainId === undefined)
    throw new Error("A chain-bound approval needs its chain.")
  return {
    domain: getSliceWalletWeightedDomain({
      ...(replayable ? {} : { chainId }),
      module,
      verifyingContract
    }),
    message: {
      account: getAddress(operation.sender),
      callData: operation.callData,
      configurationHash: configuration,
      id,
      nonce: operation.nonce
    },
    primaryType: "Proposal" as const,
    types: proposalTypes
  }
}

/** The packed approvals' key types, their first byte. */
const keyTypes = {
  passkey: 1,
  p256: 2,
  secp256k1: 0
} as const

/**
 * A secp256k1 signature as the weighted modules recover it: 65 bytes,
 * `r ‖ s ‖ v` with `v` 27 or 28, whichever form the key answered with (65
 * bytes with a y-parity `v`, or EIP-2098's 64).
 */
export const normalizeSliceWalletSecp256k1Signature = (signature: Hex): Hex => {
  if (!isHex(signature, { strict: true }))
    throw new Error("A signature must be hex.")
  if (size(signature) === 64)
    return serializeSignature(
      compactSignatureToSignature(parseCompactSignature(signature))
    )
  if (size(signature) !== 65) throw new Error("A signature must be 65 bytes.")
  return serializeSignature(parseSignature(signature))
}

/**
 * An Ethereum key's approval in the packed form (key type 0): its
 * signature (`normalizeSliceWalletSecp256k1Signature`) after the type.
 */
export const encodeSliceWalletSecp256k1Approval = (signature: Hex): Hex =>
  concat(["0x00", normalizeSliceWalletSecp256k1Signature(signature)])

/**
 * The length of the packed approval at `offset` of `bytes`, as
 * WeightedThresholdBase delimits it, or 0 when none fits there: 66 bytes
 * for secp256k1, 98 for a browser P-256 key, and a passkey's after its two
 * length-prefixed parts.
 */
const approvalLength = (bytes: Uint8Array, offset: number) => {
  const remaining = bytes.length - offset
  const keyType = bytes[offset]
  if (keyType === keyTypes.secp256k1) return remaining >= 66 ? 66 : 0
  if (keyType === keyTypes.p256) return remaining >= 98 ? 98 : 0
  if (keyType !== keyTypes.passkey || remaining < 102) return 0
  const uint16 = (at: number) =>
    (bytes[offset + at] ?? 0) * 256 + (bytes[offset + at + 1] ?? 0)
  const clientAt = 100 + uint16(98)
  if (remaining < clientAt + 2) return 0
  const length = clientAt + 2 + uint16(clientAt)
  return remaining >= length ? length : 0
}

/**
 * A sequence of packed approvals, split as the weighted modules read it.
 * Throws unless `approvals` is exactly whole approvals, one or more.
 */
export const splitSliceWalletWeightedApprovals = (approvals: Hex): Hex[] => {
  const bytes = hexToBytes(approvals)
  const split: Hex[] = []
  for (let offset = 0; offset < bytes.length; ) {
    const length = approvalLength(bytes, offset)
    if (length === 0) throw new Error("Not a sequence of packed approvals.")
    split.push(slice(approvals, offset, offset + length))
    offset += length
  }
  if (split.length === 0) throw new Error("Not a sequence of packed approvals.")
  return split
}
