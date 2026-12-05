import {
  type Address,
  compactSignatureToSignature,
  concat,
  getAddress,
  type Hex,
  hexToBytes,
  isHex,
  numberToHex,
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
 * EIP-712 domain of their own name, and both bind every approval to a hash
 * of their install data (`binding`): WeightedValidator's install hash, which
 * adding or removing an owner keeps and setting the threshold or raising a
 * weight rekeys, and WeightedSigner's configuration hash.
 */
export type SliceWalletWeightedModule = "WeightedSigner" | "WeightedValidator"

/** The name of the field each module's approvals bind its install under. */
const bindingField = {
  WeightedSigner: "configurationHash",
  WeightedValidator: "installHash"
} as const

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

/**
 * An operation's final approval: the hash Kernel hands the module (the
 * operation's hash, or its chain-agnostic hash in replayable mode) with the
 * module's binding, in the module's domain, without the chain when
 * replayable. It binds the whole operation, its gas included.
 */
export const getSliceWalletWeightedOperationTypedData = ({
  binding,
  chainId,
  module,
  replayable,
  userOperationHash,
  verifyingContract
}: {
  /** WeightedValidator's install hash, or WeightedSigner's configuration hash. */
  binding: Hex
  /** Needed only for a chain-bound (non-replayable) operation. */
  chainId?: number
  module: SliceWalletWeightedModule
  replayable: boolean
  userOperationHash: Hex
  verifyingContract: Address
}) => {
  if (!replayable && chainId === undefined)
    throw new Error("A chain-bound approval needs its chain.")
  const field = bindingField[module]
  return {
    domain: getSliceWalletWeightedDomain({
      ...(replayable ? {} : { chainId }),
      module,
      verifyingContract
    }),
    message: { [field]: binding, userOpHash: userOperationHash },
    primaryType: "WeightedUserOperation" as const,
    types: {
      WeightedUserOperation: [
        { name: "userOpHash", type: "bytes32" },
        { name: field, type: "bytes32" }
      ]
    }
  }
}

/**
 * Every approval of an operation but the last: its account, the
 * permission's 32-byte id (zero for the root), its calls and nonce, and the
 * module's binding. The last approval is
 * `getSliceWalletWeightedOperationTypedData`.
 */
export const getSliceWalletWeightedProposalTypedData = ({
  binding,
  chainId,
  id,
  module,
  operation,
  replayable,
  verifyingContract
}: {
  /** WeightedValidator's install hash, or WeightedSigner's configuration hash. */
  binding: Hex
  /** Needed only for a chain-bound (non-replayable) operation. */
  chainId?: number
  id: Hex
  module: SliceWalletWeightedModule
  operation: { callData: Hex; nonce: bigint; sender: Address }
  replayable: boolean
  verifyingContract: Address
}) => {
  if (!replayable && chainId === undefined)
    throw new Error("A chain-bound approval needs its chain.")
  const field = bindingField[module]
  return {
    domain: getSliceWalletWeightedDomain({
      ...(replayable ? {} : { chainId }),
      module,
      verifyingContract
    }),
    message: {
      account: getAddress(operation.sender),
      callData: operation.callData,
      [field]: binding,
      id,
      nonce: operation.nonce
    },
    primaryType: "Proposal" as const,
    types: {
      Proposal: [
        { name: "account", type: "address" },
        { name: "id", type: "bytes32" },
        { name: "callData", type: "bytes" },
        { name: "nonce", type: "uint256" },
        { name: field, type: "bytes32" }
      ]
    }
  }
}

/** The packed approvals' kinds, their first byte. */
const approvalKinds = {
  key: 1,
  wallet: 0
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
 * An Ethereum wallet's approval in the packed form (kind 0): its signature
 * (`normalizeSliceWalletSecp256k1Signature`) after the kind.
 */
export const encodeSliceWalletSecp256k1Approval = (signature: Hex): Hex =>
  concat(["0x00", normalizeSliceWalletSecp256k1Signature(signature)])

const uint16 = (length: number, label: string) => {
  if (length > 0xffff) throw new Error(`${label} is too long.`)
  return numberToHex(length, { size: 2 })
}

/**
 * Any other key's approval in the packed form (kind 1): its ERC-7913 signer
 * (a verifier's address, then the key) and its signature, each after a
 * 2-byte length. The verifier checks the signature.
 */
export const encodeSliceWalletKeyApproval = ({
  signature,
  signer
}: {
  signature: Hex
  signer: Hex
}): Hex => {
  if (size(signer) <= 20) throw new Error("A signer names a key.")
  return concat([
    "0x01",
    uint16(size(signer), "A signer"),
    signer,
    uint16(size(signature), "A signature"),
    signature
  ])
}

/** A kind 1 approval's signer and signature. It throws on anything else. */
export const readSliceWalletKeyApproval = (approval: Hex) => {
  const bytes = hexToBytes(approval)
  if (
    bytes[0] !== approvalKinds.key ||
    approvalLength(bytes, 0) !== bytes.length
  )
    throw new Error("Not a key's packed approval.")
  const signerLength = (bytes[1] ?? 0) * 256 + (bytes[2] ?? 0)
  return {
    signature: slice(approval, 5 + signerLength),
    signer: slice(approval, 3, 3 + signerLength)
  }
}

/**
 * The length of the packed approval at `offset` of `bytes`, as
 * WeightedThresholdBase delimits it, or 0 when none fits there: 66 bytes
 * for a wallet, a key's after its signer and signature, each after a 2-byte
 * length. A signer is longer than an address.
 */
const approvalLength = (bytes: Uint8Array, offset: number): number => {
  const remaining = bytes.length - offset
  const kind = bytes[offset]
  if (kind === approvalKinds.wallet) return remaining >= 66 ? 66 : 0
  if (kind !== approvalKinds.key || remaining < 3) return 0
  const uint16At = (at: number) =>
    (bytes[offset + at] ?? 0) * 256 + (bytes[offset + at + 1] ?? 0)
  const signerLength = uint16At(1)
  const signatureAt = 3 + signerLength + 2
  if (signerLength <= 20 || remaining < signatureAt) return 0
  const length = signatureAt + uint16At(signatureAt - 2)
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
