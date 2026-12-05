import { weightedSignerAbi } from "@slicekit/abi/wallet"
import {
  type Address,
  concat,
  getAddress,
  type Hex,
  hashTypedData,
  hexToBigInt,
  isAddressEqual,
  pad,
  recoverTypedDataAddress,
  slice
} from "viem"
import { readContract } from "viem/actions"
import { getAction } from "viem/utils"
import { verifySliceWalletCompositeSignature } from "./compositeKey"
import { verifySliceWalletLeanSphincs } from "./leanSphincs"
import { getSliceWalletSignerId, sliceWalletOwnerVerifiers } from "./ownerKey"
import {
  normalizeSliceWalletRecoveryGuardians,
  sliceWalletRecoveryGuardianLimit
} from "./recovery"
import type { SliceKernelClient } from "./types/kernel"
import type {
  SliceWalletRecoveryApprovalOperation,
  SliceWalletRecoveryGuardianSignature,
  SliceWalletRecoveryGuardians
} from "./types/recovery"
import {
  encodeSliceWalletSecp256k1Approval,
  getSliceWalletWeightedOperationTypedData,
  getSliceWalletWeightedProposalTypedData,
  normalizeSliceWalletSecp256k1Signature,
  readSliceWalletKeyApproval
} from "./weightedApproval"
import { verifySliceWalletP256KeyApproval } from "./weightedRoot"

// Kernel's replayable validation mode, as the signer reads it from the nonce.
const replayableModeMask = 0x40n << 248n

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

/**
 * What an approving guardian signs: WeightedSigner's `Proposal` of the
 * recovery operation, its account, permission, calls and nonce and the
 * guardians' configuration hash, without its gas. An approval of a
 * replayable operation holds on every chain that installed the same
 * guardians, and doesn't change when the fees do.
 */
export const getSliceWalletRecoveryApprovalTypedData = ({
  chainId,
  configuration,
  operation,
  permissionId,
  signerModule
}: {
  /** Needed only for a chain-bound (non-replayable) operation. */
  chainId?: number
  /** The configuration hash (`getSliceWalletRecoveryConfigurationHash`). */
  configuration: Hex
  operation: SliceWalletRecoveryApprovalOperation
  permissionId: Hex
  signerModule: Address
}) =>
  getSliceWalletWeightedProposalTypedData({
    binding: configuration,
    ...(chainId === undefined ? {} : { chainId }),
    id: pad(permissionId, { dir: "right", size: 32 }),
    module: "WeightedSigner",
    operation,
    replayable: isSliceWalletReplayableRecoveryNonce(operation.nonce),
    verifyingContract: signerModule
  })

/**
 * What the finalizing guardian signs: WeightedSigner's
 * `WeightedUserOperation`, the operation's hash as Kernel checks it
 * (chain-agnostic when replayable) with the configuration hash, binding its
 * gas too.
 */
export const getSliceWalletRecoveryFinalizationTypedData = ({
  chainId,
  configuration,
  replayable,
  signerModule,
  userOperationHash
}: {
  chainId?: number
  configuration: Hex
  replayable: boolean
  signerModule: Address
  userOperationHash: Hex
}) =>
  getSliceWalletWeightedOperationTypedData({
    binding: configuration,
    ...(chainId === undefined ? {} : { chainId }),
    module: "WeightedSigner",
    replayable,
    userOperationHash,
    verifyingContract: signerModule
  })

/**
 * The guardian a packed approval of `typedData` comes from (its signer id),
 * or null, checked as WeightedSigner and its verifiers check it:
 * - a wallet's, in the form the signer's `ecrecover` reads (`v` of 27 or
 *   28);
 * - a composite key's (a recovery code's or a passkey's), under the
 *   composite key verifier, each of its members as that verifier checks it
 *   (`verifySliceWalletCompositeSignature`);
 * - a leanSPHINCS key's, under the leanSPHINCS verifier;
 * - a passkey's, under the P-256 verifier.
 * A passkey signs at `idOrigin` with user verification: without `idOrigin`
 * an approval a passkey signs can't be checked and comes from no one. A key
 * under any other verifier comes from no one here.
 */
export const recoverSliceWalletRecoveryApprovalSigner = async ({
  approval,
  idOrigin,
  typedData
}: {
  approval: Hex
  /** Slice ID's origin, where guardians' passkeys sign. */
  idOrigin?: string
  typedData:
    | ReturnType<typeof getSliceWalletRecoveryApprovalTypedData>
    | ReturnType<typeof getSliceWalletRecoveryFinalizationTypedData>
}): Promise<Address | null> => {
  try {
    if (approval.startsWith("0x00")) {
      const signature = slice(approval, 1)
      if (
        approval.toLowerCase() !==
        encodeSliceWalletSecp256k1Approval(signature).toLowerCase()
      )
        return null
      return await recoverTypedDataAddress({
        ...typedData,
        signature
      } as Parameters<typeof recoverTypedDataAddress>[0])
    }
    const { signature, signer } = readSliceWalletKeyApproval(approval)
    const verifier = getAddress(slice(signer, 0, 20))
    const key = slice(signer, 20)
    const hash = hashTypedData(typedData as Parameters<typeof hashTypedData>[0])
    const origin = idOrigin === undefined ? {} : { idOrigin }
    const verified = isAddressEqual(
      verifier,
      sliceWalletOwnerVerifiers.composite
    )
      ? verifySliceWalletCompositeSignature({ hash, ...origin, key, signature })
      : isAddressEqual(verifier, sliceWalletOwnerVerifiers.leanSphincs)
        ? verifySliceWalletLeanSphincs({
            message: hash,
            publicKey: key,
            signature
          })
        : isAddressEqual(verifier, sliceWalletOwnerVerifiers.passkey) &&
          idOrigin !== undefined &&
          verifySliceWalletP256KeyApproval({
            approval,
            challenge: hash,
            idOrigin
          })
    return verified ? getSliceWalletSignerId(signer) : null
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
 * Checks one guardian's approval as the signer will: it must come from a
 * guardian, the one it claims to come from.
 */
export const verifySliceWalletRecoveryApproval = async ({
  approval,
  idOrigin,
  recoveryGuardians,
  typedData
}: {
  approval: SliceWalletRecoveryGuardianSignature
  idOrigin?: string
  recoveryGuardians: SliceWalletRecoveryGuardians
  typedData: ReturnType<typeof getSliceWalletRecoveryApprovalTypedData>
}) => {
  const recovered = await recoverSliceWalletRecoveryApprovalSigner({
    approval: approval.approval,
    ...(idOrigin === undefined ? {} : { idOrigin }),
    typedData
  })
  return (
    recovered !== null &&
    isAddressEqual(recovered, approval.guardian) &&
    findGuardian(recoveryGuardians, recovered) !== undefined
  )
}

/**
 * The signer's part of a recovery operation's signature, checked first as
 * the signer will check it, since one bad approval makes the whole operation
 * revert rather than fail softly: every approval comes from a distinct
 * guardian over the approval typed data, the finalization from a guardian
 * over the finalization typed data, and together they reach the threshold
 * (a finalizer who also approved counts once). Approvals go in ascending
 * guardian order, the finalization last, each in WeightedSigner's packed
 * form.
 */
export const encodeSliceWalletRecoveryGuardianSignature = async ({
  approvalTypedData,
  approvals,
  finalization,
  finalizationTypedData,
  idOrigin,
  recoveryGuardians
}: {
  approvalTypedData: ReturnType<typeof getSliceWalletRecoveryApprovalTypedData>
  approvals: readonly SliceWalletRecoveryGuardianSignature[]
  finalization: SliceWalletRecoveryGuardianSignature
  finalizationTypedData: ReturnType<
    typeof getSliceWalletRecoveryFinalizationTypedData
  >
  /** Slice ID's origin, where guardians' passkeys sign. */
  idOrigin?: string
  recoveryGuardians: SliceWalletRecoveryGuardians
}): Promise<Hex> => {
  const guardians = normalizeSliceWalletRecoveryGuardians(recoveryGuardians)
  const origin = idOrigin === undefined ? {} : { idOrigin }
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
        ...origin,
        recoveryGuardians: guardians,
        typedData: approvalTypedData
      }))
    )
      throw new Error(
        `The approval from ${getAddress(approval.guardian)} is not this recovery's.`
      )
  }
  const finalizer = await recoverSliceWalletRecoveryApprovalSigner({
    approval: finalization.approval,
    ...origin,
    typedData: finalizationTypedData
  })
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
    ...sorted.map(({ approval }) => approval),
    finalization.approval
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
      signature: normalizeSliceWalletSecp256k1Signature(signature)
    })
    return isAddressEqual(recovered, guardian)
  } catch {
    return false
  }
}

/**
 * The guardians a deployed account has installed for this permission, read
 * by walking WeightedSigner's list of its signers, or null when the
 * permission holds none.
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
  const [, threshold, firstSigner] = await read({
    abi: weightedSignerAbi,
    address: signerModule,
    args: [id, account],
    functionName: "weightedStorage"
  })
  if (threshold === 0) return null
  const guardians: { address: Address; weight: number }[] = []
  for (let current = firstSigner; !isAddressEqual(current, account); ) {
    if (guardians.length === sliceWalletRecoveryGuardianLimit)
      throw new Error(
        "The recovery guardian list is longer than any recovery's."
      )
    const [weight, nextSigner] = await read({
      abi: weightedSignerAbi,
      address: signerModule,
      args: [current, id, account],
      functionName: "signers"
    })
    guardians.push({ address: current, weight })
    current = nextSigner
  }
  return normalizeSliceWalletRecoveryGuardians({ guardians, threshold })
}

/**
 * The configuration hash WeightedSigner holds for this permission: the
 * keccak of its install data, which every guardian approval binds. Zero
 * where it holds none.
 */
export const readSliceWalletRecoveryConfigurationHash = ({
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
    abi: weightedSignerAbi,
    address: signerModule,
    args: [pad(permissionId, { dir: "right", size: 32 }), account],
    functionName: "configurationHash"
  })
