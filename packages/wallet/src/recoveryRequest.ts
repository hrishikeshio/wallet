import {
  type Account,
  type Address,
  bytesToHex,
  bytesToString,
  type Chain,
  concat,
  encodeFunctionData,
  getAddress,
  type Hex,
  hexToBytes,
  isAddressEqual,
  size,
  stringToBytes,
  type Transport,
  type WalletClient
} from "viem"
import {
  entryPoint09Abi,
  entryPoint09Address,
  toPackedUserOperation
} from "viem/account-abstraction"
import { call, readContract } from "viem/actions"
import { getAction } from "viem/utils"
import { encodeKernelCalls } from "./kernel/execution"
import {
  encodeSliceWalletRecoveryGuardianSignature,
  encodeSliceWalletSecp256k1Approval,
  getSliceWalletRecoveryApprovalTypedData,
  getSliceWalletRecoveryFinalizationTypedData,
  getSliceWalletRecoveryGuardianWeight,
  isSameSliceWalletRecoveryGuardians,
  normalizeSliceWalletRecoveryGuardians,
  readSliceWalletRecoveryConfigurationHash,
  readSliceWalletRecoveryGuardians,
  recoverSliceWalletRecoveryApprovalSigner,
  type SliceKernelClient,
  type SliceWalletRecoveryGuardians,
  splitSliceWalletWeightedApprovals
} from "./protocol/index"
import {
  getKernelPermissionValidationId,
  kernelValidationInfoAbi,
  resolveSliceWalletDeployment
} from "./protocol/kernel"
import {
  buildRecoveryProposalCall,
  buildRecoveryRotationCalls,
  getRecoveryConfig,
  getRecoveryState,
  parseSliceWalletRecoveryNonce,
  prepareSliceWalletRecoveryExecution,
  sliceWalletRecoveryOperationGas
} from "./recovery"
import { isSliceWalletRecoveryAuthorityActive } from "./recoveryAuthority"
import {
  check,
  recoveryLinkCheckLength as checkLength,
  fromBase64Url,
  reader,
  toBase64Url,
  uint
} from "./recoveryEncoding"
import {
  assertSliceWalletRecoveryFinish as assertFinish,
  readSliceWalletRecoveryFinish
} from "./recoveryFinishEncoding"
import { getSliceWalletCredentialIdHash } from "./registry"
import { toSliceWalletReplayableViemUserOperation } from "./rotation/operation"
import { createSliceWalletEoaRotationPayer } from "./rotation/payers"
import { serializeSliceWalletReplayableUserOperation } from "./rotation/serialization"
import type { SliceWalletPublicClient } from "./types/account"
import type {
  SliceWalletRecoveryApproval,
  SliceWalletRecoveryApprovalTally,
  SliceWalletRecoveryFinalizations,
  SliceWalletRecoveryFinish,
  SliceWalletRecoveryRequest,
  SliceWalletRecoveryRequestChainState,
  SliceWalletRecoveryRequestCheck,
  SliceWalletRecoveryRequestOperations
} from "./types/recoveryRequest"
import type { SliceWalletPendingRecovery } from "./types/recoveryRuntime"
import type { SliceWalletReplayableUserOperation } from "./types/rotation"

/**
 * Guardian recovery's collection layer, the same wherever recovery runs.
 *
 * The guardian who asks (the finalizer) shares a link whose fragment holds
 * the request. Each approving guardian opens it, rebuilds both operations
 * from it, checks the chain, and signs two approvals: the proposal's
 * creation and its execution, each WeightedSigner's EIP-712 `Proposal`. Its
 * approval code carries only those two approvals and a check, never the
 * request. The finalizer checks every code against its own request, then
 * signs last.
 */

const requestVersion = 1
const approvalCodePrefix = "SLA1-"
/** The request's own key, as its nonce's top 192 bits. */
const nonceKeyOf = (nonce: bigint) => nonce >> 64n

const assertRequest = (request: SliceWalletRecoveryRequest) => {
  if (
    !Number.isSafeInteger(request.accountIndex) ||
    request.accountIndex < 0 ||
    request.accountIndex > 255
  )
    throw new Error("The recovery request's account index is invalid.")
  if (
    request.chainIds.length === 0 ||
    request.chainIds.length > 16 ||
    new Set(request.chainIds).size !== request.chainIds.length ||
    request.chainIds.some(
      (chainId) => !Number.isSafeInteger(chainId) || chainId <= 0
    )
  )
    throw new Error("The recovery request's chains are invalid.")
  if (
    request.scopeChainIds !== undefined &&
    (request.scopeChainIds.length > 16 ||
      new Set(request.scopeChainIds).size !== request.scopeChainIds.length ||
      request.scopeChainIds.some(
        (chainId) => !Number.isSafeInteger(chainId) || chainId <= 0
      ) ||
      request.chainIds.some(
        (chainId) => !request.scopeChainIds?.includes(chainId)
      ))
  )
    throw new Error("The recovery request's consent scope is invalid.")
  if (size(request.permissionId) !== 4)
    throw new Error("The recovery request's permission is invalid.")
  if (size(request.configuration) !== 32)
    throw new Error("The recovery request's configuration is invalid.")
  // Sequence 0 of a key of the request's own: its proposal runs first
  // there on every chain, and its execution next.
  const key = parseSliceWalletRecoveryNonce(request.nonce)
  if (
    key === null ||
    key.sequence !== 0n ||
    key.permissionId.toLowerCase() !== request.permissionId.toLowerCase()
  )
    throw new Error("The recovery request's nonce isn't a request's own.")
  if (
    size(request.replacement.credentialIdHash) !== 32 ||
    size(request.replacement.publicKey) !== 65 ||
    !request.replacement.publicKey.toLowerCase().startsWith("0x04") ||
    size(request.replacement.salt) !== 32
  )
    throw new Error("The recovery request's passkey is invalid.")
  const factoryVersion = stringToBytes(request.factoryVersion)
  if (factoryVersion.length === 0 || factoryVersion.length > 64)
    throw new Error("The recovery request's account version is invalid.")
}

/**
 * The request as a link fragment: its fields packed in a fixed order, then
 * a check, in base64url. A damaged link fails to decode instead of asking
 * for a different recovery.
 */
export const encodeSliceWalletRecoveryRequest = (
  request: SliceWalletRecoveryRequest
) => {
  assertRequest(request)
  const factoryVersion = bytesToHex(stringToBytes(request.factoryVersion))
  const body = concat([
    uint(requestVersion, 1),
    getAddress(request.account),
    uint(request.accountIndex, 1),
    request.permissionId,
    request.configuration,
    uint(request.nonce, 32),
    request.replacement.credentialIdHash,
    request.replacement.publicKey,
    request.replacement.salt,
    getAddress(request.finalizer),
    uint(request.chainIds.length, 1),
    ...request.chainIds.map((chainId) => uint(chainId, 8)),
    uint(size(factoryVersion), 1),
    factoryVersion,
    uint(request.scopeChainIds?.length ?? 0, 1),
    ...(request.scopeChainIds ?? []).map((chainId) => uint(chainId, 8))
  ])
  return toBase64Url(hexToBytes(concat([body, check(body)])))
}

/** Reads a request from a link fragment (with or without its `#`). */
export const decodeSliceWalletRecoveryRequest = (
  fragment: string
): SliceWalletRecoveryRequest => {
  let request: SliceWalletRecoveryRequest
  try {
    const bytes = fromBase64Url(fragment.replace(/^#/, "").trim())
    if (bytes.length <= checkLength) throw new Error("Too short.")
    const body = bytesToHex(bytes.slice(0, -checkLength))
    if (
      bytesToHex(bytes.slice(-checkLength)).toLowerCase() !==
      check(body).toLowerCase()
    )
      throw new Error("Check failed.")
    const read = reader(hexToBytes(body))
    if (read.uint(1) !== BigInt(requestVersion))
      throw new Error("Unknown version.")
    const account = getAddress(read.hex(20))
    const accountIndex = Number(read.uint(1))
    const permissionId = read.hex(4)
    const configuration = read.hex(32)
    const nonce = read.uint(32)
    const credentialIdHash = read.hex(32)
    const publicKey = read.hex(65)
    const salt = read.hex(32)
    const finalizer = getAddress(read.hex(20))
    const chainCount = Number(read.uint(1))
    const chainIds = Array.from({ length: chainCount }, () =>
      Number(read.uint(8))
    )
    const factoryVersion = bytesToString(read.take(Number(read.uint(1))))
    const scopeCount = Number(read.uint(1))
    const scopeChainIds = Array.from({ length: scopeCount }, () =>
      Number(read.uint(8))
    )
    if (!read.done()) throw new Error("Trailing bytes.")
    request = {
      account,
      accountIndex,
      chainIds,
      configuration,
      factoryVersion,
      finalizer,
      nonce,
      permissionId,
      replacement: { credentialIdHash, publicKey, salt },
      ...(scopeCount === 0 ? {} : { scopeChainIds })
    }
  } catch {
    throw new Error(
      "This recovery link is damaged. Ask for the link again and open it whole."
    )
  }
  assertRequest(request)
  return request
}

/** The link an approving guardian opens: `page` with the request as its fragment. */
export const getSliceWalletRecoveryRequestLink = ({
  page,
  request
}: {
  /** The approval page, on the origin that created the request. */
  page: string | URL
  request: SliceWalletRecoveryRequest
}) => {
  const url = new URL(page)
  url.hash = encodeSliceWalletRecoveryRequest(request)
  return url.href
}

/**
 * The root rotation to `replacement` under its salt, the same calls on every
 * chain, and the guardian signer module they share.
 */
const rebuildRotation = ({
  chainIds,
  factoryVersion,
  replacement
}: Pick<
  SliceWalletRecoveryRequest,
  "chainIds" | "factoryVersion" | "replacement"
>) => {
  const signerModules = new Set(
    chainIds.map((chainId) =>
      resolveSliceWalletDeployment({
        chainId,
        factoryVersion
      }).manifest.contracts.weightedSigner.address.toLowerCase()
    )
  )
  const rotations = new Set(
    chainIds.map((chainId) =>
      encodeKernelCalls(
        buildRecoveryRotationCalls(
          {
            credential: {
              credentialIdHash: replacement.credentialIdHash,
              publicKey: replacement.publicKey
            },
            salt: replacement.salt
          },
          { chainId, factoryVersion }
        )
      ).toLowerCase()
    )
  )
  const [signerModule] = signerModules
  const [rotation] = rotations
  if (
    signerModules.size !== 1 ||
    rotations.size !== 1 ||
    signerModule === undefined ||
    rotation === undefined
  )
    throw new Error("The recovery request's chains don't share one recovery.")
  return { rotation: rotation as Hex, signerModule: getAddress(signerModule) }
}

/**
 * Rebuilds what a request stands for: the execution rotates the account's
 * root to the request's passkey, and the creation records that execution as
 * the permission's proposal. Nothing else can be approved through a request.
 * Both are one zero-fee operation for every chain, on the request's own key.
 */
export const getSliceWalletRecoveryRequestOperations = (
  request: SliceWalletRecoveryRequest
): SliceWalletRecoveryRequestOperations => {
  assertRequest(request)
  const { rotation, signerModule } = rebuildRotation(request)
  const proposal = { callData: rotation, nonce: request.nonce + 1n }
  const creationCallData = encodeKernelCalls([
    buildRecoveryProposalCall({
      ...proposal,
      permissionId: request.permissionId
    })
  ])
  // Each is one replayable operation with the recovery gas: an execution
  // is any callData at its nonce, so the creation is prepared the same way.
  const [creation] = prepareSliceWalletRecoveryExecution({
    account: request.account,
    chainIds: request.chainIds,
    proposal: { callData: creationCallData, nonce: request.nonce }
  })
  const [execution] = prepareSliceWalletRecoveryExecution({
    account: request.account,
    chainIds: request.chainIds,
    proposal
  })
  if (creation === undefined || execution === undefined)
    throw new Error("The recovery request has no chain to run on.")
  return { creation, execution, proposal, signerModule }
}

/** What an approving guardian signs: a `Proposal` for each operation. */
export const getSliceWalletRecoveryApprovalTypedDatas = (
  request: SliceWalletRecoveryRequest,
  operations = getSliceWalletRecoveryRequestOperations(request)
) => {
  const typedData = (operation: { callData: Hex; nonce: bigint }) =>
    getSliceWalletRecoveryApprovalTypedData({
      configuration: request.configuration,
      operation: { ...operation, sender: request.account },
      permissionId: request.permissionId,
      signerModule: operations.signerModule
    })
  return {
    creation: typedData(operations.creation.userOperation),
    execution: typedData(operations.execution.userOperation)
  }
}

/** What the finalizer signs: a `WeightedUserOperation` for each operation. */
export const getSliceWalletRecoveryFinalizationTypedDatas = (
  request: SliceWalletRecoveryRequest,
  operations = getSliceWalletRecoveryRequestOperations(request)
) => {
  const typedData = (hash: Hex) =>
    getSliceWalletRecoveryFinalizationTypedData({
      configuration: request.configuration,
      replayable: true,
      signerModule: operations.signerModule,
      userOperationHash: hash
    })
  return {
    creation: typedData(operations.creation.hash),
    execution: typedData(operations.execution.hash)
  }
}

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
 * The code a guardian sends back: its two approvals in WeightedSigner's
 * packed form (an Ethereum key's are 66 bytes each) and a check binding them
 * to this request and its finalizer, after `SLA1-`. It holds no request
 * data; the guardian is recovered from the approvals.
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
 * Signs both approvals of a request with a guardian's own key (two
 * prompts: the creation, then the execution) and returns its code. Each
 * signature must recover to `guardian`: a wallet that signs some other way
 * (a smart-contract wallet) is refused here, not at the finalizer.
 */
export const signSliceWalletRecoveryApproval = async ({
  guardian,
  request,
  signTypedData
}: {
  guardian: Address
  request: SliceWalletRecoveryRequest
  signTypedData: (
    typedData: ReturnType<
      typeof getSliceWalletRecoveryApprovalTypedDatas
    >["creation"]
  ) => Promise<Hex>
}) => {
  const typedData = getSliceWalletRecoveryApprovalTypedDatas(request)
  const sign = async (operation: "creation" | "execution") => {
    const signature = await signTypedData(typedData[operation])
    let approval: Hex | null = null
    try {
      approval = encodeSliceWalletSecp256k1Approval(signature)
    } catch {
      approval = null
    }
    const recovered =
      approval === null
        ? null
        : await recoverSliceWalletRecoveryApprovalSigner({
            approval,
            typedData: typedData[operation]
          })
    if (
      approval === null ||
      recovered === null ||
      !isAddressEqual(recovered, guardian)
    )
      throw new Error(
        "This wallet didn’t sign with its own key, so its approval wouldn’t count."
      )
    return approval
  }
  const creation = await sign("creation")
  const execution = await sign("execution")
  return encodeSliceWalletRecoveryApprovalCode({ creation, execution, request })
}

/**
 * Checks a pasted code against the request and the account's guardians:
 * intact, made for this request, both approvals from the same guardian, and
 * that guardian one of the account's, other than the finalizer.
 */
export const parseSliceWalletRecoveryApprovalCode = async ({
  code,
  recoveryGuardians,
  request
}: {
  code: string
  recoveryGuardians: SliceWalletRecoveryGuardians
  request: SliceWalletRecoveryRequest
}): Promise<SliceWalletRecoveryApproval> => {
  const operations = getSliceWalletRecoveryRequestOperations(request)
  const trimmed = code.replace(/\s+/g, "")
  let bytes: Uint8Array
  try {
    if (!trimmed.toUpperCase().startsWith(approvalCodePrefix))
      throw new Error("No prefix.")
    bytes = fromBase64Url(trimmed.slice(approvalCodePrefix.length))
  } catch {
    throw new Error("That isn’t an approval code. Paste the whole code.")
  }
  const approvals =
    bytes.length > checkLength ? bytesToHex(bytes.slice(0, -checkLength)) : null
  let creation: Hex | undefined
  let execution: Hex | undefined
  try {
    if (approvals !== null)
      [creation, execution] = splitSliceWalletWeightedApprovals(approvals)
  } catch {
    // Not two whole approvals: read as cut short below.
  }
  if (
    approvals === null ||
    creation === undefined ||
    execution === undefined ||
    size(approvals) !== size(creation) + size(execution)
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
  const [creationSigner, executionSigner] = await Promise.all([
    recoverSliceWalletRecoveryApprovalSigner({
      approval: creation,
      typedData: typedData.creation
    }),
    recoverSliceWalletRecoveryApprovalSigner({
      approval: execution,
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
  recoveryGuardians,
  request
}: {
  approvals: readonly SliceWalletRecoveryApproval[]
  finalizations: SliceWalletRecoveryFinalizations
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

/**
 * Where a request stands on one chain, read by a guardian before it
 * approves: the account's guardians and their configuration hash there,
 * and where the request's own key stands. A key that moved with no proposal
 * recorded means a passkey stopped the request and burned it.
 */
export const readSliceWalletRecoveryRequestState = async ({
  chainId,
  client,
  request
}: {
  chainId: number
  client: SliceKernelClient
  request: SliceWalletRecoveryRequest
}): Promise<SliceWalletRecoveryRequestChainState> => {
  const operations = getSliceWalletRecoveryRequestOperations(request)
  const read = { account: request.account, client }
  const [
    recoveryGuardians,
    configuration,
    sequence,
    proposal,
    timelock,
    validation
  ] = await Promise.all([
    readSliceWalletRecoveryGuardians({
      ...read,
      permissionId: request.permissionId,
      signerModule: operations.signerModule
    }),
    readSliceWalletRecoveryConfigurationHash({
      ...read,
      permissionId: request.permissionId,
      signerModule: operations.signerModule
    }),
    getAction(
      client,
      readContract,
      "readContract"
    )({
      abi: entryPoint09Abi,
      address: entryPoint09Address,
      args: [request.account, nonceKeyOf(request.nonce)],
      functionName: "getNonce"
    }),
    getRecoveryState({
      ...read,
      ...operations.proposal,
      permissionId: request.permissionId
    }).then(({ status }) => status),
    getRecoveryConfig({ ...read, permissionId: request.permissionId }),
    getAction(
      client,
      readContract,
      "readContract"
    )({
      abi: kernelValidationInfoAbi,
      address: request.account,
      args: [getKernelPermissionValidationId(request.permissionId)],
      functionName: "validationInfo"
    })
  ])
  const active = isSliceWalletRecoveryAuthorityActive({
    chainId,
    factoryVersion: request.factoryVersion,
    signerModule: operations.signerModule,
    validation
  })
  const status =
    proposal === "executed"
      ? "executed"
      : !active || proposal === "cancelled"
        ? "cancelled"
        : proposal === "pending"
          ? "proposed"
          : sequence > request.nonce
            ? "cancelled"
            : "requested"
  return {
    chainId,
    configurationMatches:
      configuration.toLowerCase() === request.configuration.toLowerCase(),
    delaySec: timelock.initialized ? Number(timelock.delaySec) : null,
    nonceMatches: sequence === request.nonce,
    proposal,
    recoveryGuardians,
    status
  }
}

/**
 * Whether the checking page serves every chain a request names: the ones
 * its signatures are for, which it reads, and the others of the same
 * recovery, which it names. A recovery runs where the guardians are the
 * account's recovery, which needn't be every chain of the page.
 */
export const isSliceWalletRecoveryRequestScope = (
  request: Pick<SliceWalletRecoveryRequest, "chainIds" | "scopeChainIds">,
  chainIds: readonly number[]
) =>
  [...request.chainIds, ...(request.scopeChainIds ?? [])].every((chainId) =>
    chainIds.includes(chainId)
  )

/**
 * Whether a request is one of several for the same recovery, and how they
 * split: the chains this one's signatures are for, and the chains a request
 * of their own covers. Null for the one request that covers every chain
 * the recovery runs on, which is every recovery unless chains hold the
 * guardians under another id of the recovery permission (removed and set up
 * again on some), which both operations and every guardian approval name.
 * Those chains take a request of their own.
 */
export const getSliceWalletRecoveryRequestSplit = (
  request: Pick<SliceWalletRecoveryRequest, "chainIds" | "scopeChainIds">
) => {
  const otherChainIds = (request.scopeChainIds ?? []).filter(
    (chainId) => !request.chainIds.includes(chainId)
  )
  return otherChainIds.length === 0
    ? null
    : { chainIds: request.chainIds, otherChainIds }
}

/**
 * Reads the request on each chain it is for (`request.chainIds`), all of
 * which the checking page must serve: an approval is replayable, valid on
 * every chain where the account has these guardians under this permission,
 * at the request's configuration hash, and the request's key is unused, so
 * it is only checked where all of those are. Anything past `requested` on
 * one of them decides: the recovery started, finished or was cancelled
 * there. Guardians and waiting period must agree on all of them, each must
 * hold the request's configuration with its key unused, or there is
 * nothing to approve yet.
 * The page's other chains aren't read: the recovery doesn't run there, or
 * another request of it does.
 */
export const checkSliceWalletRecoveryRequest = async ({
  chains,
  read = readSliceWalletRecoveryRequestState,
  request
}: {
  /** Every chain the checking page serves, each connected. */
  chains: readonly {
    chainId: number
    chainName: string
    client: SliceKernelClient
  }[]
  read?: typeof readSliceWalletRecoveryRequestState
  request: SliceWalletRecoveryRequest
}): Promise<SliceWalletRecoveryRequestCheck> => {
  if (
    !isSliceWalletRecoveryRequestScope(
      request,
      chains.map(({ chainId }) => chainId)
    )
  )
    return { kind: "scope" }
  const states = await Promise.all(
    chains
      .filter(({ chainId }) => request.chainIds.includes(chainId))
      .map(async ({ chainId, chainName, client }) => ({
        ...(await read({ chainId, client, request })),
        chainName
      }))
  )
  for (const kind of ["cancelled", "executed", "proposed"] as const)
    if (states.some(({ status }) => status === kind)) return { kind }
  // The requester deploys the account on each of the request's chains
  // before asking: one without guardians or a waiting period, or where the
  // request's key already moved, can't be checked.
  const [first, ...rest] = states
  if (
    first === undefined ||
    states.some(
      ({ delaySec, nonceMatches, recoveryGuardians }) =>
        recoveryGuardians === null || delaySec === null || !nonceMatches
    )
  )
    return { kind: "unverifiable" }
  const guardians = first.recoveryGuardians as SliceWalletRecoveryGuardians
  const delaySec = first.delaySec as number
  if (
    states.some(({ configurationMatches }) => !configurationMatches) ||
    rest.some(
      (state) =>
        state.delaySec !== delaySec ||
        !isSameSliceWalletRecoveryGuardians(
          state.recoveryGuardians as SliceWalletRecoveryGuardians,
          guardians
        )
    )
  )
    return { kind: "stale" }
  // Whoever the link says asked must be one of the account's guardians.
  if (
    !guardians.guardians.some(({ address }) =>
      isAddressEqual(address, request.finalizer)
    )
  )
    return { kind: "foreign" }
  return {
    chains: states,
    delaySec,
    kind: "open",
    recoveryGuardians: guardians,
    request
  }
}

/**
 * Refuses a wallet that can't approve an open request: the one that asked
 * (it signs last), or one that isn't among the account's guardians, and a
 * request whose asker isn't one either.
 */
export const assertSliceWalletRecoveryApprover = ({
  check,
  guardian
}: {
  check: Extract<SliceWalletRecoveryRequestCheck, { kind: "open" }>
  guardian: Address
}) => {
  const isGuardian = (candidate: Address) =>
    check.recoveryGuardians.guardians.some(({ address }) =>
      isAddressEqual(address, candidate)
    )
  if (!isGuardian(check.request.finalizer))
    throw new Error(
      "This request names someone who isn’t one of the account’s recovery wallets as asking. Don’t approve it."
    )
  if (isAddressEqual(guardian, check.request.finalizer))
    throw new Error(
      "This is the wallet that asked. Approvals come from the other recovery wallets."
    )
  if (!isGuardian(guardian))
    throw new Error(
      "This wallet can’t recover this account. Switch to your recovery wallet’s account, then try again."
    )
}

/**
 * A short code both people compare out loud, from the request's operations
 * and who asked: the guardian checks it is approving the recovery the
 * owner started, as the owner sees it.
 */
export const getSliceWalletRecoveryRequestCode = (
  request: SliceWalletRecoveryRequest
) => {
  const hex = check(
    bytesToHex(fromBase64Url(encodeSliceWalletRecoveryRequest(request)))
  )
    .slice(2)
    .toUpperCase()
  return `${hex.slice(0, 4)}-${hex.slice(4)}`
}

/**
 * The finish's operation, rebuilt: the account's root rotation to the
 * finish's passkey at its nonce, with the recovery's fixed zero-fee gas,
 * and the finish's signature. Nothing else can be sent through a finish.
 */
export const getSliceWalletRecoveryFinishOperation = (
  finish: SliceWalletRecoveryFinish
) => {
  assertFinish(finish)
  const { rotation } = rebuildRotation(finish)
  const [execution] = prepareSliceWalletRecoveryExecution({
    account: finish.account,
    chainIds: finish.chainIds,
    proposal: { callData: rotation, nonce: finish.nonce }
  })
  if (execution === undefined)
    throw new Error("The recovery finish has no chain to run on.")
  return { ...execution.userOperation, signature: finish.signature }
}

/**
 * A finish from the signed execution a recovery holds, refused unless that
 * operation is exactly the one the finish rebuilds (same account, calls,
 * nonce and gas) and runs the recovery's recorded proposal.
 */
export const createSliceWalletRecoveryFinish = ({
  chainIds,
  factoryVersion,
  permissionId,
  proposal,
  replacement,
  userOperation
}: Omit<SliceWalletRecoveryFinish, "account" | "nonce" | "signature"> & {
  /** The proposal the recovery recorded: what the execution must run. */
  proposal: { callData: Hex; nonce: bigint }
  userOperation: SliceWalletReplayableUserOperation
}): SliceWalletRecoveryFinish => {
  if (
    userOperation.nonce !== proposal.nonce ||
    userOperation.callData.toLowerCase() !== proposal.callData.toLowerCase()
  )
    throw new Error("The signed finish doesn't run this recovery's proposal.")
  const finish: SliceWalletRecoveryFinish = {
    account: getAddress(userOperation.sender),
    chainIds,
    factoryVersion,
    nonce: userOperation.nonce,
    permissionId,
    replacement,
    signature: userOperation.signature
  }
  const rebuilt = serializeSliceWalletReplayableUserOperation(
    getSliceWalletRecoveryFinishOperation(finish)
  )
  const given = serializeSliceWalletReplayableUserOperation(userOperation)
  if (
    Object.keys(rebuilt).length !== Object.keys(given).length ||
    Object.entries(rebuilt).some(
      ([field, value]) => given[field]?.toLowerCase() !== value.toLowerCase()
    )
  )
    throw new Error("The signed finish isn't this recovery's rotation.")
  return finish
}

/**
 * The finish of a recovery this runtime started, from its pending proposal
 * and the signed execution it holds; null when that execution isn't exactly
 * the proposal's rotation, so no link can carry anything else.
 */
export const getSliceWalletPendingRecoveryFinish = ({
  chainIds,
  factoryVersion,
  pending,
  userOperation
}: {
  chainIds: readonly number[]
  factoryVersion: string
  pending: SliceWalletPendingRecovery
  userOperation: SliceWalletReplayableUserOperation
}): SliceWalletRecoveryFinish | null => {
  try {
    if (!isAddressEqual(pending.account, userOperation.sender)) return null
    return createSliceWalletRecoveryFinish({
      chainIds,
      factoryVersion,
      permissionId:
        pending.proposals.find((proposal) =>
          proposal.chainIds.some((chainId) => chainIds.includes(chainId))
        )?.permissionId ?? "0x",
      proposal: {
        callData:
          pending.proposals.find((proposal) =>
            proposal.chainIds.some((chainId) => chainIds.includes(chainId))
          )?.callData ?? "0x",
        nonce: BigInt(
          pending.proposals.find((proposal) =>
            proposal.chainIds.some((chainId) => chainIds.includes(chainId))
          )?.nonce ?? "-1"
        )
      },
      replacement: {
        credentialIdHash: getSliceWalletCredentialIdHash(pending.credentialId),
        publicKey: pending.credentialPublicKey,
        salt: pending.rootSalt
      },
      userOperation
    })
  } catch {
    return null
  }
}

/** Reads a finish from a link fragment (with or without its `#`). */
export const decodeSliceWalletRecoveryFinish = (
  fragment: string
): SliceWalletRecoveryFinish => {
  try {
    const finish = readSliceWalletRecoveryFinish(fragment)
    getSliceWalletRecoveryFinishOperation(finish)
    return finish
  } catch {
    throw new Error(
      "This finish link is damaged. Ask for the link again and open it whole."
    )
  }
}

/**
 * The most gas sending a finish takes: its operation's fixed limits and
 * EntryPoint's overhead around them. Whoever sends it pays at most this.
 */
export const sliceWalletRecoveryFinishGas =
  sliceWalletRecoveryOperationGas.callGasLimit +
  sliceWalletRecoveryOperationGas.verificationGasLimit +
  sliceWalletRecoveryOperationGas.preVerificationGas +
  300_000n

/**
 * Sends a finish on one of its chains from `walletClient`'s account, through
 * the EOA rotation payer: bound to the finish's account, refusing anything
 * outside the gas envelope, and capped at `sliceWalletRecoveryFinishGas`.
 * The operation is the rebuilt one (zero fee, so nothing is deposited), and
 * it is simulated first: one EntryPoint would refuse costs nothing.
 */
export const submitSliceWalletRecoveryFinish = async ({
  chainId,
  client,
  finish,
  walletClient
}: {
  chainId: number
  client: SliceWalletPublicClient
  finish: SliceWalletRecoveryFinish
  walletClient: WalletClient<Transport, Chain, Account>
}) => {
  if (!finish.chainIds.includes(chainId))
    throw new Error(`The recovery finish isn't for chain ${chainId}.`)
  const userOperation = getSliceWalletRecoveryFinishOperation(finish)
  const payer = createSliceWalletEoaRotationPayer({
    account: finish.account,
    chainId,
    client,
    gas: sliceWalletRecoveryFinishGas,
    walletClient
  })
  const sender = walletClient.account.address
  try {
    await getAction(
      client,
      call,
      "call"
    )({
      account: sender,
      data: encodeFunctionData({
        abi: entryPoint09Abi,
        args: [
          [
            toPackedUserOperation(
              toSliceWalletReplayableViemUserOperation(userOperation)
            )
          ],
          sender
        ],
        functionName: "handleOps"
      }),
      gas: sliceWalletRecoveryFinishGas,
      to: entryPoint09Address
    })
  } catch (error) {
    throw new Error(
      `The recovery’s finish wouldn’t go through on chain ${chainId}, so nothing was sent.`,
      { cause: error }
    )
  }
  return payer.submit(userOperation)
}
