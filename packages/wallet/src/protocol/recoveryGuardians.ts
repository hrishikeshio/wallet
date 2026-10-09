import {
  type Address,
  compactSignatureToSignature,
  concat,
  getAddress,
  type Hex,
  hexToBigInt,
  isAddressEqual,
  isHex,
  pad,
  parseCompactSignature,
  parseSignature,
  recoverTypedDataAddress,
  serializeSignature,
  size
} from "viem"
import { readContract } from "viem/actions"
import { getAction } from "viem/utils"
import { normalizeSliceWalletRecoveryGuardians } from "./recovery"
import type { SliceKernelClient } from "./types/kernel"
import type {
  SliceWalletRecoveryApprovalOperation,
  SliceWalletRecoveryGuardianSignature,
  SliceWalletRecoveryGuardians
} from "./types/recovery"

/**
 * WeightedECDSASigner (kernel-7579-plugins PR #61, vendored in
 * packages/contracts/wallet) as recovery reads it: its guardian list, kept
 * as a linked list per permission and account, and the configuration epoch
 * every signature binds.
 */
export const weightedEcdsaSignerAbi = [
  {
    inputs: [
      { name: "id", type: "bytes32" },
      { name: "kernel", type: "address" }
    ],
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
      { name: "id", type: "bytes32" },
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
    inputs: [
      { name: "id", type: "bytes32" },
      { name: "kernel", type: "address" }
    ],
    name: "configurationEpoch",
    outputs: [{ name: "", type: "uint256" }],
    stateMutability: "view",
    type: "function"
  },
  {
    anonymous: false,
    inputs: [
      { indexed: true, name: "guardian", type: "address" },
      { indexed: true, name: "kernel", type: "address" },
      { indexed: false, name: "weight", type: "uint24" }
    ],
    name: "GuardianAdded",
    type: "event"
  }
] as const

/** The signer's EIP-712 domain, without the chain id in replayable mode. */
const signerDomain = { name: "WeightedECDSASigner", version: "0.0.3" } as const

// Kernel's replayable validation mode, as the signer reads it from the nonce.
const replayableModeMask = 0x40n << 248n

const approvalTypes = {
  Proposal: [
    { name: "account", type: "address" },
    { name: "id", type: "bytes32" },
    { name: "callData", type: "bytes" },
    { name: "nonce", type: "uint256" },
    { name: "configurationEpoch", type: "uint256" }
  ]
} as const

const finalizationTypes = {
  WeightedUserOperation: [
    { name: "userOpHash", type: "bytes32" },
    { name: "configurationEpoch", type: "uint256" }
  ]
} as const

const guardianProofTypes = {
  GuardianProof: [
    { name: "statement", type: "string" },
    { name: "guardian", type: "address" },
    { name: "challenge", type: "bytes32" }
  ]
} as const

const guardianProofStatement =
  "This wallet can approve recovering a Slice ID account."

/** Whether Kernel checks this nonce's operation chain-agnostically. */
export const isSliceWalletReplayableRecoveryNonce = (nonce: bigint) =>
  (nonce & replayableModeMask) !== 0n

const getSignerDomain = ({
  chainId,
  replayable,
  signerModule
}: {
  chainId?: number
  replayable: boolean
  signerModule: Address
}) => {
  if (replayable)
    return { ...signerDomain, verifyingContract: getAddress(signerModule) }
  if (chainId === undefined)
    throw new Error("A chain-bound recovery signature needs its chain.")
  return {
    ...signerDomain,
    chainId,
    verifyingContract: getAddress(signerModule)
  }
}

/**
 * What an approving guardian signs: the recovery operation's account,
 * permission, calls and nonce, without its gas. An approval of a replayable
 * operation holds on every chain, and doesn't change when the fees do.
 */
export const getSliceWalletRecoveryApprovalTypedData = ({
  chainId,
  configurationEpoch,
  operation,
  permissionId,
  signerModule
}: {
  /** Needed only for a chain-bound (non-replayable) operation. */
  chainId?: number
  configurationEpoch: bigint
  operation: SliceWalletRecoveryApprovalOperation
  permissionId: Hex
  signerModule: Address
}) => ({
  domain: getSignerDomain({
    ...(chainId === undefined ? {} : { chainId }),
    replayable: isSliceWalletReplayableRecoveryNonce(operation.nonce),
    signerModule
  }),
  message: {
    account: getAddress(operation.sender),
    callData: operation.callData,
    configurationEpoch,
    id: pad(permissionId, { dir: "right", size: 32 }),
    nonce: operation.nonce
  },
  primaryType: "Proposal" as const,
  types: approvalTypes
})

/**
 * What the finalizing guardian signs: the operation's hash as Kernel checks
 * it (chain-agnostic when replayable), binding its gas too.
 */
export const getSliceWalletRecoveryFinalizationTypedData = ({
  chainId,
  configurationEpoch,
  replayable,
  signerModule,
  userOperationHash
}: {
  chainId?: number
  configurationEpoch: bigint
  replayable: boolean
  signerModule: Address
  userOperationHash: Hex
}) => ({
  domain: getSignerDomain({
    ...(chainId === undefined ? {} : { chainId }),
    replayable,
    signerModule
  }),
  message: { configurationEpoch, userOpHash: userOperationHash },
  primaryType: "WeightedUserOperation" as const,
  types: finalizationTypes
})

/**
 * A wallet's 65-byte signature as the signer's `ecrecover` reads it: `v`
 * of 27 or 28, whichever form the wallet answered with (65 bytes with a
 * y-parity `v`, or EIP-2098's 64).
 */
export const normalizeSliceWalletRecoveryGuardianSignature = (
  signature: Hex
): Hex => {
  if (!isHex(signature, { strict: true }))
    throw new Error("A guardian signature must be hex.")
  if (size(signature) === 64)
    return serializeSignature(
      compactSignatureToSignature(parseCompactSignature(signature))
    )
  if (size(signature) !== 65)
    throw new Error("A guardian signature must be 65 bytes.")
  return serializeSignature(parseSignature(signature))
}

const recover = async (
  typedData:
    | ReturnType<typeof getSliceWalletRecoveryApprovalTypedData>
    | ReturnType<typeof getSliceWalletRecoveryFinalizationTypedData>,
  signature: Hex
) => {
  try {
    return await recoverTypedDataAddress({
      ...typedData,
      signature: normalizeSliceWalletRecoveryGuardianSignature(signature)
    } as Parameters<typeof recoverTypedDataAddress>[0])
  } catch {
    return null
  }
}

const findGuardian = (
  recoveryGuardians: SliceWalletRecoveryGuardians,
  address: Address
) =>
  recoveryGuardians.guardians.find((guardian) =>
    isAddressEqual(guardian.address, address)
  )

/** The weight the distinct guardians among `signers` add up to. */
export const getSliceWalletRecoveryApprovalWeight = ({
  recoveryGuardians,
  signers
}: {
  recoveryGuardians: SliceWalletRecoveryGuardians
  signers: readonly Address[]
}) => {
  const counted = new Set<string>()
  let weight = 0
  for (const signer of signers) {
    const guardian = findGuardian(recoveryGuardians, signer)
    if (guardian === undefined || counted.has(guardian.address)) continue
    counted.add(guardian.address)
    weight += guardian.weight
  }
  return weight
}

/**
 * Checks one guardian's approval as the signer will: it must recover to a
 * guardian, the one it claims to come from.
 */
export const verifySliceWalletRecoveryApproval = async ({
  approval,
  recoveryGuardians,
  typedData
}: {
  approval: SliceWalletRecoveryGuardianSignature
  recoveryGuardians: SliceWalletRecoveryGuardians
  typedData: ReturnType<typeof getSliceWalletRecoveryApprovalTypedData>
}) => {
  const recovered = await recover(typedData, approval.signature)
  return (
    recovered !== null &&
    isAddressEqual(recovered, approval.guardian) &&
    findGuardian(recoveryGuardians, recovered) !== undefined
  )
}

/**
 * The signer's part of a recovery operation's signature, checked first as
 * the signer will check it, since one bad approval makes the whole operation
 * revert rather than fail softly: every approval recovers to a distinct
 * guardian over the approval typed data, the finalization recovers to a
 * guardian over the finalization typed data, and together they reach the
 * threshold (a finalizer who also approved counts once). Approvals go in
 * ascending guardian order, the finalization last.
 */
export const encodeSliceWalletRecoveryGuardianSignature = async ({
  approvalTypedData,
  approvals,
  finalization,
  finalizationTypedData,
  recoveryGuardians
}: {
  approvalTypedData: ReturnType<typeof getSliceWalletRecoveryApprovalTypedData>
  approvals: readonly SliceWalletRecoveryGuardianSignature[]
  finalization: SliceWalletRecoveryGuardianSignature
  finalizationTypedData: ReturnType<
    typeof getSliceWalletRecoveryFinalizationTypedData
  >
  recoveryGuardians: SliceWalletRecoveryGuardians
}): Promise<Hex> => {
  const guardians = normalizeSliceWalletRecoveryGuardians(recoveryGuardians)
  const sorted = [...approvals].sort((left, right) => {
    const difference =
      hexToBigInt(getAddress(left.guardian)) -
      hexToBigInt(getAddress(right.guardian))
    return difference < 0n ? -1 : difference > 0n ? 1 : 0
  })
  for (let index = 0; index < sorted.length; index += 1) {
    const approval = sorted[index] as SliceWalletRecoveryGuardianSignature
    const previous = sorted[index - 1]
    if (
      previous !== undefined &&
      isAddressEqual(previous.guardian, approval.guardian)
    )
      throw new Error(`${getAddress(approval.guardian)} approved twice.`)
    if (
      !(await verifySliceWalletRecoveryApproval({
        approval,
        recoveryGuardians: guardians,
        typedData: approvalTypedData
      }))
    )
      throw new Error(
        `The approval from ${getAddress(approval.guardian)} is not this recovery's.`
      )
  }
  const finalizer = await recover(finalizationTypedData, finalization.signature)
  if (
    finalizer === null ||
    !isAddressEqual(finalizer, finalization.guardian) ||
    findGuardian(guardians, finalizer) === undefined
  )
    throw new Error(
      `The final signature from ${getAddress(finalization.guardian)} is not this operation's.`
    )
  const weight = getSliceWalletRecoveryApprovalWeight({
    recoveryGuardians: guardians,
    signers: [...sorted.map(({ guardian }) => guardian), finalizer]
  })
  if (weight < guardians.threshold)
    throw new Error(
      `These guardians add up to ${weight} of the ${guardians.threshold} needed.`
    )
  return concat([
    ...sorted.map(({ signature }) =>
      normalizeSliceWalletRecoveryGuardianSignature(signature)
    ),
    normalizeSliceWalletRecoveryGuardianSignature(finalization.signature)
  ])
}

/**
 * What a wallet signs to become a guardian: proof that it signs typed data
 * with its own key, as recovery will need. No chain in the domain, like
 * recovery's replayable signatures, so a wallet that can't sign that way is
 * caught at setup. Never valid as a recovery signature.
 */
export const getSliceWalletRecoveryGuardianProofTypedData = ({
  challenge,
  guardian
}: {
  challenge: Hex
  guardian: Address
}) => ({
  domain: { name: "Slice ID Recovery", version: "1" },
  message: {
    challenge,
    guardian: getAddress(guardian),
    statement: guardianProofStatement
  },
  primaryType: "GuardianProof" as const,
  types: guardianProofTypes
})

/**
 * Whether a guardian proof recovers to the guardian by `ecrecover` alone,
 * never ERC-1271: a smart wallet's signature doesn't count.
 */
export const verifySliceWalletRecoveryGuardianProof = async ({
  challenge,
  guardian,
  signature
}: {
  challenge: Hex
  guardian: Address
  signature: Hex
}) => {
  try {
    const recovered = await recoverTypedDataAddress({
      ...getSliceWalletRecoveryGuardianProofTypedData({ challenge, guardian }),
      signature: normalizeSliceWalletRecoveryGuardianSignature(signature)
    })
    return isAddressEqual(recovered, guardian)
  } catch {
    return false
  }
}

/** The configuration epoch every guardian signature of this permission binds. */
export const readSliceWalletRecoveryConfigurationEpoch = ({
  account,
  client,
  permissionId,
  signerModule
}: {
  account: Address
  client: SliceKernelClient
  permissionId: Hex
  signerModule: Address
}) =>
  getAction(
    client,
    readContract,
    "readContract"
  )({
    abi: weightedEcdsaSignerAbi,
    address: signerModule,
    args: [pad(permissionId, { dir: "right", size: 32 }), account],
    functionName: "configurationEpoch"
  })

/**
 * The guardians a deployed account has installed for this permission, read
 * by walking the signer's list, or null when the permission holds none.
 */
export const readSliceWalletRecoveryGuardians = async ({
  account,
  client,
  permissionId,
  signerModule
}: {
  account: Address
  client: SliceKernelClient
  permissionId: Hex
  signerModule: Address
}): Promise<SliceWalletRecoveryGuardians | null> => {
  const id = pad(permissionId, { dir: "right", size: 32 })
  const read = getAction(client, readContract, "readContract")
  const [, threshold, firstGuardian] = await read({
    abi: weightedEcdsaSignerAbi,
    address: signerModule,
    args: [id, account],
    functionName: "weightedStorage"
  })
  if (threshold === 0) return null
  const guardians: { address: Address; weight: number }[] = []
  for (let current = firstGuardian; !isAddressEqual(current, account); ) {
    if (guardians.length === 64)
      throw new Error("The recovery guardian list does not end.")
    const [weight, nextGuardian] = await read({
      abi: weightedEcdsaSignerAbi,
      address: signerModule,
      args: [current, id, account],
      functionName: "guardian"
    })
    guardians.push({ address: current, weight })
    current = nextGuardian
  }
  return normalizeSliceWalletRecoveryGuardians({ guardians, threshold })
}
