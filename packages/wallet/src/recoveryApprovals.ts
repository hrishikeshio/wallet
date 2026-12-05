import {
  type Address,
  bytesToHex,
  concat,
  type Hex,
  hashTypedData,
  hexToBytes,
  isAddressEqual
} from "viem"
import {
  encodeSliceWalletRecoveryGuardianSignature,
  encodeSliceWalletRootApproval,
  encodeSliceWalletSecp256k1Approval,
  getSliceWalletCompositeKeyDigest,
  getSliceWalletOwnerId,
  getSliceWalletRecoveryGuardianId,
  getSliceWalletRecoveryGuardianWeight,
  normalizeSliceWalletRecoveryGuardians,
  recoverSliceWalletRecoveryApprovalSigner,
  type SliceWalletRecoveryGuardians,
  splitSliceWalletWeightedApprovals
} from "./protocol/index"
import type { createSliceWalletRecoveryCodeSigner } from "./recoveryCodeKeys"
import {
  check,
  recoveryLinkCheckLength as checkLength,
  fromBase64Url,
  toBase64Url
} from "./recoveryEncoding"
import {
  encodeSliceWalletRecoveryRequest,
  getSliceWalletRecoveryApprovalTypedDatas,
  getSliceWalletRecoveryFinalizationTypedDatas,
  getSliceWalletRecoveryRequestOperations
} from "./recoveryRequest"
import type { SliceWalletOwnerSigner } from "./types/account"
import type {
  SliceWalletRecoveryApproval,
  SliceWalletRecoveryApprovalTally,
  SliceWalletRecoveryFinalizations,
  SliceWalletRecoveryRequest
} from "./types/recoveryRequest"

/*
 * Approving a request: a guardian (a recovery code, a passkey or a wallet,
 * each one member of WeightedSigner) signs a `Proposal` of both operations
 * and sends the two approvals back as one code. The finalizer checks every
 * code against its own request, counts the weight, then signs last.
 */

const approvalCodePrefix = "SLA2-"
/**
 * Both operations' approvals, 16 KiB each at most: a composite key's carries
 * a leanSPHINCS signature of about 7.7 KB and its other member's.
 */
const approvalCodeBytesLimit = 2 * 16_384

type ApprovalTypedData = ReturnType<
  typeof getSliceWalletRecoveryApprovalTypedDatas
>["creation"]

/**
 * What a code's check binds: the request's operations and its finalizer.
 * The approvals themselves don't name the finalizer (any guardian may sign
 * last onchain), so the check keeps an honest page from counting a code made
 * for a request that named someone else as asking.
 */
const codeCheck = (request: SliceWalletRecoveryRequest, signatures: Hex) =>
  check(
    bytesToHex(fromBase64Url(encodeSliceWalletRecoveryRequest(request))),
    signatures
  )

/**
 * The code a guardian sends back, after `SLA2-`: its two approvals in
 * WeightedSigner's packed form, the creation's then the execution's, of any
 * kind and length, and a check binding them to this request and its
 * finalizer. It holds no request data; the guardian is recovered from the
 * approvals.
 */
export const encodeSliceWalletRecoveryApprovalCode = ({
  creation,
  execution,
  request
}: {
  /** The creation's packed approval. */
  creation: Hex
  /** The execution's packed approval. */
  execution: Hex
  request: SliceWalletRecoveryRequest
}) => {
  const approvals = concat([creation, execution])
  return `${approvalCodePrefix}${toBase64Url(
    hexToBytes(concat([approvals, codeCheck(request, approvals)]))
  )}`
}

/**
 * Signs both operations of `request` as `guardian` and returns its code:
 * `sign` answers the guardian's packed approval of one `Proposal`, the
 * creation's, then the execution's. An approval that doesn't come from
 * `guardian` is refused here with `refused`, not at the finalizer.
 */
const signApprovalCode = async ({
  guardian,
  idOrigin,
  refused,
  request,
  sign
}: {
  guardian: Address
  idOrigin?: string
  refused: string
  request: SliceWalletRecoveryRequest
  sign: (typedData: ApprovalTypedData) => Promise<Hex | null>
}) => {
  const typedData = getSliceWalletRecoveryApprovalTypedDatas(request)
  const signed = async (operation: "creation" | "execution") => {
    const approval = await sign(typedData[operation])
    const recovered =
      approval === null
        ? null
        : await recoverSliceWalletRecoveryApprovalSigner({
            approval,
            ...(idOrigin === undefined ? {} : { idOrigin }),
            typedData: typedData[operation]
          })
    if (
      approval === null ||
      recovered === null ||
      !isAddressEqual(recovered, guardian)
    )
      throw new Error(refused)
    return approval
  }
  const creation = await signed("creation")
  const execution = await signed("execution")
  return encodeSliceWalletRecoveryApprovalCode({ creation, execution, request })
}

/**
 * Signs both approvals of a request with a wallet's own key (two prompts:
 * the creation, then the execution) and returns its code. Each signature
 * must recover to `guardian`: a wallet that signs some other way (a
 * smart-contract wallet) is refused here, not at the finalizer.
 */
export const signSliceWalletRecoveryApproval = ({
  guardian,
  request,
  signTypedData
}: {
  guardian: Address
  request: SliceWalletRecoveryRequest
  signTypedData: (typedData: ApprovalTypedData) => Promise<Hex>
}) =>
  signApprovalCode({
    guardian,
    refused:
      "This wallet didn’t sign with its own key, so its approval wouldn’t count.",
    request,
    sign: async (typedData) => {
      try {
        return encodeSliceWalletSecp256k1Approval(
          await signTypedData(typedData)
        )
      } catch {
        return null
      }
    }
  })

/**
 * A passkey guardian's packed approval of `typedData`, a recovery's
 * `Proposal` or its `WeightedUserOperation`, from one prompt: both of its
 * keys sign the composite digest of the typed data's hash
 * (`getSliceWalletCompositeKeyDigest`), the passkey's assertion and the
 * signature of the leanSPHINCS key its PRF gives under
 * `sliceWalletRecoveryGuardianPrfInput`, as an owner's do
 * (`encodeSliceWalletRootApproval`).
 */
export const signSliceWalletRecoveryPasskeyTypedData = async ({
  publicKey,
  sign,
  typedData
}: {
  /** The guardian's key: its passkey's, then its leanSPHINCS key. */
  publicKey: Hex
  sign: SliceWalletOwnerSigner
  typedData:
    | ApprovalTypedData
    | ReturnType<
        typeof getSliceWalletRecoveryFinalizationTypedDatas
      >["creation"]
}) => {
  const challenge = getSliceWalletCompositeKeyDigest({
    hash: hashTypedData(typedData as Parameters<typeof hashTypedData>[0])
  })
  return encodeSliceWalletRootApproval({
    ...(await sign(challenge)),
    challenge,
    publicKey
  })
}

/**
 * Signs both approvals of a request with a passkey guardian (two prompts:
 * the creation, then the execution, each giving both of its keys'
 * signatures) and returns its code. Each approval is checked as the
 * finalizer will check it, the passkey's at `idOrigin`, where it signs.
 */
export const signSliceWalletRecoveryPasskeyApproval = ({
  idOrigin,
  publicKey,
  request,
  sign
}: {
  /** Slice ID's origin, where the guardian's passkey signs. */
  idOrigin: string
  /** The guardian's key: its passkey's, then its leanSPHINCS key. */
  publicKey: Hex
  request: SliceWalletRecoveryRequest
  /** One prompt of the guardian's passkey, its PRF asked for under the guardian's input. */
  sign: SliceWalletOwnerSigner
}) =>
  signApprovalCode({
    guardian: getSliceWalletOwnerId(publicKey),
    idOrigin,
    refused: "This passkey’s approval didn’t check out, so it wouldn’t count.",
    request,
    sign: (typedData) =>
      signSliceWalletRecoveryPasskeyTypedData({ publicKey, sign, typedData })
  })

/**
 * Signs both approvals of a request with a recovery code's composite key
 * (`createSliceWalletRecoveryCodeSigner`) and returns its code.
 */
export const signSliceWalletRecoveryCodeApproval = ({
  request,
  signer
}: {
  request: SliceWalletRecoveryRequest
  signer: Pick<
    Awaited<ReturnType<typeof createSliceWalletRecoveryCodeSigner>>,
    "account" | "approve" | "leanSphincsKey"
  >
}) =>
  signApprovalCode({
    guardian: getSliceWalletRecoveryGuardianId({
      address: signer.account.address,
      kind: "recovery-code",
      leanSphincs: signer.leanSphincsKey
    }),
    refused: "This recovery key’s approval didn’t check out.",
    request,
    sign: signer.approve
  })

/**
 * Checks a pasted code against the request and the account's guardians:
 * intact, made for this request, both approvals from the same guardian, and
 * that guardian one of the account's, other than the finalizer. An approval
 * a passkey signs checks only with `idOrigin`, where guardians' passkeys
 * sign.
 */
export const parseSliceWalletRecoveryApprovalCode = async ({
  code,
  idOrigin,
  recoveryGuardians,
  request
}: {
  code: string
  /** Slice ID's origin, where guardians' passkeys sign. */
  idOrigin?: string
  recoveryGuardians: SliceWalletRecoveryGuardians
  request: SliceWalletRecoveryRequest
}): Promise<SliceWalletRecoveryApproval> => {
  const operations = getSliceWalletRecoveryRequestOperations(request)
  const trimmed = code.replace(/\s+/g, "")
  let bytes: Uint8Array
  try {
    if (!trimmed.toUpperCase().startsWith(approvalCodePrefix))
      throw new Error("No prefix.")
    const encoded = trimmed.slice(approvalCodePrefix.length)
    if (
      encoded.length >
      Math.ceil(((approvalCodeBytesLimit + checkLength) * 4) / 3)
    )
      throw new Error("Too long.")
    bytes = fromBase64Url(encoded)
  } catch {
    throw new Error("That isn’t an approval code. Paste the whole code.")
  }
  const approvals =
    bytes.length > checkLength ? bytesToHex(bytes.slice(0, -checkLength)) : null
  let split: Hex[] | undefined
  try {
    if (approvals !== null) split = splitSliceWalletWeightedApprovals(approvals)
  } catch {
    // Not whole approvals: read as cut short below.
  }
  const [creation, execution] = split ?? []
  if (
    approvals === null ||
    split?.length !== 2 ||
    creation === undefined ||
    execution === undefined
  )
    throw new Error("That approval code is incomplete. Paste the whole code.")
  if (
    bytesToHex(bytes.slice(-checkLength)).toLowerCase() !==
    codeCheck(request, approvals).toLowerCase()
  )
    throw new Error(
      "That approval code is for another recovery request, or has a typo."
    )
  const typedData = getSliceWalletRecoveryApprovalTypedDatas(
    request,
    operations
  )
  const origin = idOrigin === undefined ? {} : { idOrigin }
  const [creationSigner, executionSigner] = await Promise.all([
    recoverSliceWalletRecoveryApprovalSigner({
      approval: creation,
      ...origin,
      typedData: typedData.creation
    }),
    recoverSliceWalletRecoveryApprovalSigner({
      approval: execution,
      ...origin,
      typedData: typedData.execution
    })
  ])
  if (creationSigner === null || executionSigner === null)
    throw new Error("That approval code has a typo.")
  if (!isAddressEqual(creationSigner, executionSigner))
    throw new Error("That approval code mixes two wallets’ signatures.")
  const guardians = normalizeSliceWalletRecoveryGuardians(recoveryGuardians)
  const guardian = guardians.guardians.find(({ address }) =>
    isAddressEqual(address, creationSigner)
  )
  if (guardian === undefined)
    throw new Error(
      "That approval is from a wallet that can’t recover this account."
    )
  if (isAddressEqual(guardian.address, request.finalizer))
    throw new Error(
      "That’s your own approval: you sign last, after the others."
    )
  return {
    creation,
    execution,
    guardian: guardian.address,
    weight: guardian.weight
  }
}

/** How far approvals and the finalizer go toward the threshold. */
export const tallySliceWalletRecoveryApprovals = ({
  approvals,
  recoveryGuardians,
  request
}: {
  approvals: readonly Pick<SliceWalletRecoveryApproval, "guardian">[]
  recoveryGuardians: SliceWalletRecoveryGuardians
  request: Pick<SliceWalletRecoveryRequest, "finalizer">
}): SliceWalletRecoveryApprovalTally => {
  const guardians = normalizeSliceWalletRecoveryGuardians(recoveryGuardians)
  const counted = guardians.guardians.filter(
    ({ address }) =>
      isAddressEqual(address, request.finalizer) ||
      approvals.some(({ guardian }) => isAddressEqual(guardian, address))
  )
  const weight = getSliceWalletRecoveryGuardianWeight({ guardians: counted })
  return {
    approvers: counted
      .filter(({ address }) => !isAddressEqual(address, request.finalizer))
      .map(({ address }) => address),
    complete: weight >= guardians.threshold,
    missing: Math.max(0, guardians.threshold - weight),
    threshold: guardians.threshold,
    weight
  }
}

/**
 * The signer signature of each operation the finalizer signed: the
 * approvals, in the signer's order, then the finalization. Every signature
 * is checked first, as the signer will: one bad approval reverts the whole
 * operation on every chain.
 */
export const assembleSliceWalletRecoverySignerSignatures = async ({
  approvals,
  finalizations,
  idOrigin,
  recoveryGuardians,
  request
}: {
  approvals: readonly SliceWalletRecoveryApproval[]
  finalizations: SliceWalletRecoveryFinalizations
  /** Slice ID's origin, where guardians' passkeys sign. */
  idOrigin?: string
  recoveryGuardians: SliceWalletRecoveryGuardians
  request: SliceWalletRecoveryRequest
}): Promise<{ creation?: Hex; execution?: Hex }> => {
  const tally = tallySliceWalletRecoveryApprovals({
    approvals,
    recoveryGuardians,
    request
  })
  if (!tally.complete)
    throw new Error("The recovery doesn’t have enough approvals yet.")
  const operations = getSliceWalletRecoveryRequestOperations(request)
  const approvalTypedData = getSliceWalletRecoveryApprovalTypedDatas(
    request,
    operations
  )
  const finalizationTypedData = getSliceWalletRecoveryFinalizationTypedDatas(
    request,
    operations
  )
  const assemble = async (operation: "creation" | "execution") => {
    const finalization = finalizations[operation]
    if (finalization === undefined) return undefined
    if (!isAddressEqual(finalization.guardian, request.finalizer))
      throw new Error("Only the guardian who asked signs last.")
    return encodeSliceWalletRecoveryGuardianSignature({
      approvalTypedData: approvalTypedData[operation],
      approvals: approvals
        .filter(({ guardian }) => !isAddressEqual(guardian, request.finalizer))
        .map((approval) => ({
          approval: approval[operation],
          guardian: approval.guardian
        })),
      finalization,
      finalizationTypedData: finalizationTypedData[operation],
      ...(idOrigin === undefined ? {} : { idOrigin }),
      recoveryGuardians
    })
  }
  const [creation, execution] = await Promise.all([
    assemble("creation"),
    assemble("execution")
  ])
  return {
    ...(creation === undefined ? {} : { creation }),
    ...(execution === undefined ? {} : { execution })
  }
}
