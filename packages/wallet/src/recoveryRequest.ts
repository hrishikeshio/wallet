import { Base64 } from "ox"
import {
  type Address,
  bytesToHex,
  bytesToString,
  compactSignatureToSignature,
  concat,
  getAddress,
  type Hex,
  hexToBigInt,
  hexToBytes,
  isAddressEqual,
  keccak256,
  numberToHex,
  parseCompactSignature,
  parseSignature,
  recoverTypedDataAddress,
  serializeCompactSignature,
  serializeSignature,
  signatureToCompactSignature,
  size,
  slice,
  stringToBytes
} from "viem"
import { entryPoint09Abi, entryPoint09Address } from "viem/account-abstraction"
import { readContract } from "viem/actions"
import { getAction } from "viem/utils"
import { encodeKernelCalls } from "./kernel/execution"
import {
  encodeSliceWalletRecoveryGuardianSignature,
  getSliceWalletRecoveryApprovalTypedData,
  getSliceWalletRecoveryFinalizationTypedData,
  getSliceWalletRecoveryGuardianWeight,
  isSameSliceWalletRecoveryGuardians,
  normalizeSliceWalletRecoveryGuardianSignature,
  normalizeSliceWalletRecoveryGuardians,
  readSliceWalletRecoveryConfigurationEpoch,
  readSliceWalletRecoveryGuardians,
  type SliceKernelClient,
  type SliceWalletRecoveryGuardians
} from "./protocol/index"
import { resolveSliceWalletDeployment } from "./protocol/kernel"
import {
  buildRecoveryProposalCall,
  buildRecoveryRotationCalls,
  getRecoveryState,
  getSliceWalletRecoveryNonceKey,
  prepareSliceWalletRecoveryExecution
} from "./recovery"
import {
  parseSliceWalletReplayableUserOperation,
  serializeSliceWalletReplayableUserOperation
} from "./rotation/serialization"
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

/**
 * Guardian recovery's collection layer, the same wherever recovery runs.
 *
 * The guardian who asks (the finalizer) shares a link whose fragment holds
 * the request. Each approving guardian opens it, rebuilds both operations
 * from it, checks the chain, and signs two approvals: the proposal's
 * creation and its execution, each an EIP-712 `Proposal`. Its approval code
 * carries only those two signatures and a check, never the request. The
 * finalizer checks every code against its own request, then signs last.
 */

const requestVersion = 1
const approvalCodePrefix = "SLA1-"
const checkLength = 4

const toBase64Url = (bytes: Uint8Array) =>
  Base64.fromBytes(bytes, { pad: false, url: true })

const fromBase64Url = (value: string) => {
  if (!/^[A-Za-z0-9_-]+$/.test(value)) throw new Error("Not base64url.")
  return Base64.toBytes(value.replaceAll("-", "+").replaceAll("_", "/"))
}

const check = (...parts: Hex[]) =>
  slice(keccak256(concat(parts)), 0, checkLength)

const uint = (value: bigint | number, bytes: number) =>
  numberToHex(value, { size: bytes })

/** A byte reader that refuses reading past the end. */
const reader = (bytes: Uint8Array) => {
  let offset = 0
  const take = (length: number) => {
    if (offset + length > bytes.length) throw new Error("Too short.")
    const part = bytes.slice(offset, offset + length)
    offset += length
    return part
  }
  return {
    done: () => offset === bytes.length,
    hex: (length: number) => bytesToHex(take(length)),
    take,
    uint: (length: number) => hexToBigInt(bytesToHex(take(length)))
  }
}

/** The permission's replayable sequence key, as a nonce's top 192 bits. */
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
  if (size(request.permissionId) !== 4)
    throw new Error("The recovery request's permission is invalid.")
  if (
    request.configurationEpoch < 0n ||
    request.configurationEpoch >= 1n << 64n
  )
    throw new Error("The recovery request's epoch is invalid.")
  if (
    nonceKeyOf(request.nonce) !==
    getSliceWalletRecoveryNonceKey(request.permissionId)
  )
    throw new Error("The recovery request's nonce isn't its permission's.")
  if (
    size(request.replacement.credentialIdHash) !== 32 ||
    size(request.replacement.publicKey) !== 65 ||
    !request.replacement.publicKey.toLowerCase().startsWith("0x04")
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
    uint(request.configurationEpoch, 8),
    uint(request.nonce, 32),
    request.replacement.credentialIdHash,
    request.replacement.publicKey,
    getAddress(request.finalizer),
    uint(request.chainIds.length, 1),
    ...request.chainIds.map((chainId) => uint(chainId, 8)),
    uint(size(factoryVersion), 1),
    factoryVersion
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
    const configurationEpoch = read.uint(8)
    const nonce = read.uint(32)
    const credentialIdHash = read.hex(32)
    const publicKey = read.hex(65)
    const finalizer = getAddress(read.hex(20))
    const chainCount = Number(read.uint(1))
    const chainIds = Array.from({ length: chainCount }, () =>
      Number(read.uint(8))
    )
    const factoryVersion = bytesToString(read.take(Number(read.uint(1))))
    if (!read.done()) throw new Error("Trailing bytes.")
    request = {
      account,
      accountIndex,
      chainIds,
      configurationEpoch,
      factoryVersion,
      finalizer,
      nonce,
      permissionId,
      replacement: { credentialIdHash, publicKey }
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
 * Rebuilds what a request stands for: the execution rotates the account's
 * root to the request's passkey, and the creation records that execution as
 * the permission's proposal. Nothing else can be approved through a request.
 * Both are one zero-fee operation for every chain.
 */
export const getSliceWalletRecoveryRequestOperations = (
  request: SliceWalletRecoveryRequest
): SliceWalletRecoveryRequestOperations => {
  assertRequest(request)
  const deployments = request.chainIds.map((chainId) =>
    resolveSliceWalletDeployment({
      chainId,
      factoryVersion: request.factoryVersion
    })
  )
  const signerModules = new Set(
    deployments.map(({ manifest }) =>
      manifest.contracts.weightedEcdsaSigner.address.toLowerCase()
    )
  )
  const rotations = new Set(
    request.chainIds.map((chainId) =>
      encodeKernelCalls(
        buildRecoveryRotationCalls(request.replacement, {
          chainId,
          factoryVersion: request.factoryVersion
        })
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
  const proposal = { callData: rotation as Hex, nonce: request.nonce + 1n }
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
  return {
    creation,
    execution,
    proposal,
    signerModule: getAddress(signerModule)
  }
}

/** What an approving guardian signs: a `Proposal` for each operation. */
export const getSliceWalletRecoveryApprovalTypedDatas = (
  request: SliceWalletRecoveryRequest,
  operations = getSliceWalletRecoveryRequestOperations(request)
) => {
  const typedData = (operation: { callData: Hex; nonce: bigint }) =>
    getSliceWalletRecoveryApprovalTypedData({
      configurationEpoch: request.configurationEpoch,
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
      configurationEpoch: request.configurationEpoch,
      replayable: true,
      signerModule: operations.signerModule,
      userOperationHash: hash
    })
  return {
    creation: typedData(operations.creation.hash),
    execution: typedData(operations.execution.hash)
  }
}

const toCompact = (signature: Hex) =>
  serializeCompactSignature(
    signatureToCompactSignature(
      parseSignature(normalizeSliceWalletRecoveryGuardianSignature(signature))
    )
  )

const fromCompact = (compact: Hex) =>
  serializeSignature(
    compactSignatureToSignature(parseCompactSignature(compact))
  )

/**
 * What a code's check binds: the request's operations and its finalizer.
 * The approvals themselves don't name the finalizer (any guardian may sign
 * last onchain), so the check keeps an honest page from counting a code made
 * for a request that named someone else as asking.
 */
const codeCheck = (request: SliceWalletRecoveryRequest, signatures: Hex) =>
  check(
    getSliceWalletRecoveryRequestOperations(request).creation.hash,
    getAddress(request.finalizer),
    signatures
  )

/**
 * The code a guardian sends back: its two approvals (EIP-2098, 64 bytes
 * each) and a check binding them to this request and its finalizer, after
 * `SLA1-`. It holds no request data; the guardian is recovered from the
 * signatures.
 */
export const encodeSliceWalletRecoveryApprovalCode = ({
  creation,
  execution,
  request
}: {
  creation: Hex
  execution: Hex
  request: SliceWalletRecoveryRequest
}) => {
  const signatures = concat([toCompact(creation), toCompact(execution)])
  return `${approvalCodePrefix}${toBase64Url(
    hexToBytes(concat([signatures, codeCheck(request, signatures)]))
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
    let recovered: Address | null = null
    try {
      recovered = await recoverTypedDataAddress({
        ...typedData[operation],
        signature: normalizeSliceWalletRecoveryGuardianSignature(signature)
      })
    } catch {
      recovered = null
    }
    if (recovered === null || !isAddressEqual(recovered, guardian))
      throw new Error(
        "This wallet didn’t sign with its own key, so its approval wouldn’t count."
      )
    return signature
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
  if (bytes.length !== 128 + checkLength)
    throw new Error("That approval code is incomplete. Paste the whole code.")
  const signatures = bytesToHex(bytes.slice(0, 128))
  if (
    bytesToHex(bytes.slice(128)).toLowerCase() !==
    codeCheck(request, signatures).toLowerCase()
  )
    throw new Error(
      "That approval code is for another recovery request, or has a typo."
    )
  let creation: Hex
  let execution: Hex
  try {
    creation = fromCompact(slice(signatures, 0, 64))
    execution = fromCompact(slice(signatures, 64, 128))
  } catch {
    throw new Error("That approval code has a typo.")
  }
  const typedData = getSliceWalletRecoveryApprovalTypedDatas(
    request,
    operations
  )
  const [creationSigner, executionSigner] = await Promise.all([
    recoverTypedDataAddress({ ...typedData.creation, signature: creation }),
    recoverTypedDataAddress({ ...typedData.execution, signature: execution })
  ])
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
          guardian: approval.guardian,
          signature: approval[operation]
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
 * approves: the account's guardians and epoch there, and how far the
 * permission's replayable sequence went. A sequence past the request with
 * no proposal recorded means a passkey cancelled it and burned its nonce.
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
  const [recoveryGuardians, configurationEpoch, sequence, proposal] =
    await Promise.all([
      readSliceWalletRecoveryGuardians({
        ...read,
        permissionId: request.permissionId,
        signerModule: operations.signerModule
      }),
      readSliceWalletRecoveryConfigurationEpoch({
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
      }).then(({ status }) => status)
    ])
  const status =
    proposal === "executed"
      ? "executed"
      : proposal === "cancelled"
        ? "cancelled"
        : proposal === "pending"
          ? "proposed"
          : sequence > request.nonce
            ? "cancelled"
            : "requested"
  return {
    chainId,
    epochMatches: configurationEpoch === request.configurationEpoch,
    proposal,
    recoveryGuardians,
    status
  }
}

/**
 * Reads the request on every chain it runs on. Anything past `requested` on
 * one chain decides: the recovery started, finished or was cancelled there,
 * so there is nothing left to approve. Guardians must agree wherever they
 * show, at the request's epoch, or the request is stale. A chain where the
 * account isn't deployed shows none; the others decide.
 */
export const checkSliceWalletRecoveryRequest = async ({
  chains,
  read = readSliceWalletRecoveryRequestState,
  request
}: {
  chains: readonly {
    chainId: number
    chainName: string
    client: SliceKernelClient
  }[]
  read?: typeof readSliceWalletRecoveryRequestState
  request: SliceWalletRecoveryRequest
}): Promise<SliceWalletRecoveryRequestCheck> => {
  const states = await Promise.all(
    request.chainIds.map(async (chainId) => {
      const chain = chains.find((candidate) => candidate.chainId === chainId)
      if (chain === undefined)
        throw new Error(`No connection to chain ${chainId}.`)
      return {
        ...(await read({ chainId, client: chain.client, request })),
        chainName: chain.chainName
      }
    })
  )
  for (const kind of ["cancelled", "executed", "proposed"] as const)
    if (states.some(({ status }) => status === kind)) return { kind }
  // The requester deploys the account everywhere before asking: a chain
  // without guardians leaves who may approve, and who asked, unchecked.
  const shown = states.flatMap(({ epochMatches, recoveryGuardians }) =>
    recoveryGuardians === null ? [] : [{ epochMatches, recoveryGuardians }]
  )
  const [first] = shown
  if (first === undefined || shown.length !== states.length)
    return { kind: "unverifiable" }
  if (
    shown.some(
      ({ epochMatches, recoveryGuardians }) =>
        !epochMatches ||
        !isSameSliceWalletRecoveryGuardians(
          recoveryGuardians,
          first.recoveryGuardians
        )
    )
  )
    return { kind: "stale" }
  // Whoever the link says asked must be one of the account's guardians.
  if (
    !first.recoveryGuardians.guardians.some(({ address }) =>
      isAddressEqual(address, request.finalizer)
    )
  )
    return { kind: "foreign" }
  return {
    chains: states,
    kind: "open",
    recoveryGuardians: first.recoveryGuardians,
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
    getSliceWalletRecoveryRequestOperations(request).creation.hash,
    getAddress(request.finalizer)
  )
    .slice(2)
    .toUpperCase()
  return `${hex.slice(0, 4)}-${hex.slice(4)}`
}

/**
 * A recovery's finish, signed when it started: one replayable operation that
 * rotates the account's root on every chain of `chainIds` once the wait is
 * over. Anyone holding it can send it; it changes nothing but what the
 * guardians approved, and only after the delay the chain enforces.
 */
const finishVersion = 1

/** The finish as a link fragment: versioned JSON in base64url. */
export const encodeSliceWalletRecoveryFinish = (
  finish: SliceWalletRecoveryFinish
) =>
  toBase64Url(
    stringToBytes(
      JSON.stringify({
        c: finish.chainIds,
        o: serializeSliceWalletReplayableUserOperation(finish.userOperation),
        p: finish.permissionId,
        v: finishVersion
      })
    )
  )

/** Reads a finish from a link fragment (with or without its `#`). */
export const decodeSliceWalletRecoveryFinish = (
  fragment: string
): SliceWalletRecoveryFinish => {
  try {
    const value = JSON.parse(
      bytesToString(fromBase64Url(fragment.replace(/^#/, "").trim()))
    ) as { c?: unknown; o?: unknown; p?: unknown; v?: unknown }
    if (
      value.v !== finishVersion ||
      !Array.isArray(value.c) ||
      value.c.length === 0 ||
      value.c.length > 16 ||
      !value.c.every(
        (chainId) => Number.isSafeInteger(chainId) && (chainId as number) > 0
      ) ||
      typeof value.p !== "string" ||
      !/^0x[0-9a-fA-F]{8}$/.test(value.p)
    )
      throw new Error("Not a finish.")
    const userOperation = parseSliceWalletReplayableUserOperation(value.o)
    if (userOperation.signature === "0x") throw new Error("Unsigned.")
    return {
      chainIds: value.c as number[],
      permissionId: value.p as Hex,
      userOperation
    }
  } catch {
    throw new Error(
      "This finish link is damaged. Ask for the link again and open it whole."
    )
  }
}
