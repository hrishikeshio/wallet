import {
  type Address,
  getAddress,
  type Hex,
  isAddress,
  isAddressEqual,
  isHex,
  type LocalAccount,
  nonceManager
} from "viem"
import { toWebAuthnAccount } from "viem/account-abstraction"
import { privateKeyToAccount } from "viem/accounts"
import { createSliceWalletKernelAccount } from "../account"
import { registerRecoveredSliceWalletCredential } from "../ceremony/recoveryClient"
import { createSliceWalletCeremonyKernelAccount } from "../ceremony/rootAccountClient"
import { encodeWebAuthnValidatorSignature } from "../execution/kernelPasskey/webAuthn"
import { encodeKernelCalls } from "../kernel/execution"
import { sliceWalletDevelopmentChainIds } from "../protocol/chains"
import {
  assertSliceWalletAccountIndex,
  buildRecoveryPermissionInitConfig,
  createSliceWalletRecoveryKeyGuardians,
  encodeSliceWalletRecoveryGuardianSignature,
  getSliceWalletRecoveryApprovalTypedData,
  getSliceWalletRecoveryFinalizationTypedData,
  isSameSliceWalletRecoveryGuardians,
  normalizeSliceWalletRecoveryGuardians,
  resolveSliceWalletRecoveryAccount,
  type SliceKernelInstall,
  type SliceWalletRecoveryGuardians
} from "../protocol/index"
import {
  resolveSliceWalletDeployment,
  sliceWalletKernelV4Ep09R1DeploymentProfileId,
  splitKernelNonce
} from "../protocol/kernel"
import {
  attachSliceWalletRecoverySignature,
  buildRecoveryNoOpCall,
  buildRecoveryRotationCalls,
  buildRecoveryUserOperation,
  getRecoveryState,
  prepareSliceWalletRecoveryExecution,
  prepareSliceWalletRecoveryProposal,
  sliceWalletRecoveryOperationGas
} from "../recovery"
import { parseSliceWalletRecoveryCode } from "../recoveryCode"
import { getSliceWalletCredentialIdHash } from "../registry"
import { createSliceWalletRotationCheckpoints } from "../rotation/checkpoint"
import { getSliceWalletAccountCreation } from "../rotation/creation"
import {
  appendSliceWalletRotationEntry,
  getSliceWalletRotationNextNonce
} from "../rotation/log"
import {
  encodeSliceWalletChangeCallData,
  getSliceWalletReplayableOperationHash,
  prepareSliceWalletReplayableOperationGroups
} from "../rotation/operation"
import { reconstructSliceWalletRotationLog } from "../rotation/reconstruct"
import {
  parseSliceWalletReplayableUserOperation,
  serializeSliceWalletReplayableUserOperation
} from "../rotation/serialization"
import { syncSliceWalletRotationLog } from "../rotation/sync"
import type {
  CreateSliceWalletRecoveryRuntimeParameters,
  SliceWalletPendingIdHandoff,
  SliceWalletPendingRecovery,
  SliceWalletRecoveredRoot,
  SliceWalletRecoveryChain,
  SliceWalletRecoveryChainStatus,
  SliceWalletRecoveryProposalState,
  SliceWalletRecoveryRequestState,
  SliceWalletRecoveryRuntime,
  SliceWalletRecoverySession,
  SliceWalletRecoverySessionCredential,
  SliceWalletRecoverySessionRequest
} from "../types/recoveryRuntime"
import type {
  SliceWalletReplayableOperationGroup,
  SliceWalletReplayableUserOperation,
  SliceWalletRotationEntry,
  SliceWalletRotationLog
} from "../types/rotation"
import { connectSliceWalletRecoveryChain } from "./chain"
import {
  readSliceWalletRecoveryCompletion,
  recordSliceWalletRecoveryCompletion,
  verifySliceWalletRecoveredRoot
} from "./completion"
import {
  SliceWalletRecoveryCancelledError,
  type SliceWalletRecoveryIncompleteChain,
  SliceWalletRecoveryIncompleteError
} from "./errors"
import {
  assertSliceWalletRecoveryProposalCallData,
  invalidateSliceWalletRecoveredRootAuthorizations
} from "./execution"
import {
  createSliceWalletRecoveryNotice,
  createSliceWalletRecoveryUnavailableNotice
} from "./flow"
import { combineSliceWalletRecoveryTiming } from "./progress"
import {
  checkpointSliceWalletRecoveryRequest,
  loadSliceWalletRecoverySession,
  retryExpiredRegistryChallenge,
  saveSliceWalletRecoverySession,
  sliceWalletRecoverySessionStorageKey
} from "./session"
import { createSliceWalletRecoveryWalletSigner } from "./wallet"

/** Retry journals, kept beside the session so a reload resumes each step. */
export const sliceWalletRecoveryStorageKeys = {
  pendingIdHandoff: (account: Address) =>
    `slice-wallet-id-handoff:${account.toLowerCase()}`,
  recoveredRoot: (account: Address) =>
    `slice-wallet-recovered-root:${account.toLowerCase()}`
}

export const restoreSliceWalletPendingRecovery = ({
  account,
  accountIndex,
  session
}: {
  account: Address
  accountIndex: number
  session: SliceWalletRecoverySession | null
}): SliceWalletPendingRecovery | null => {
  const sibling = session?.accounts.find(
    (candidate) => candidate.accountIndex === accountIndex
  )
  if (
    sibling?.request === undefined ||
    sibling.phase === "verified" ||
    sibling.account.toLowerCase() !== account.toLowerCase()
  ) {
    return null
  }
  return {
    account,
    credentialId: sibling.temporaryCredential.credentialId,
    credentialPublicKey: sibling.temporaryCredential.credentialPublicKey,
    proposal: sibling.request.proposal
  }
}

export const parseSliceWalletRecoveredRoot = (
  value: string | null
): SliceWalletRecoveredRoot | null => {
  if (value === null) return null
  try {
    const parsed = JSON.parse(value) as Partial<SliceWalletRecoveredRoot>
    if (
      (parsed.invalidatedEpoch !== undefined &&
        (!Number.isSafeInteger(parsed.invalidatedEpoch) ||
          parsed.invalidatedEpoch < 1)) ||
      !isAddress(parsed.account ?? "") ||
      typeof parsed.credentialId !== "string" ||
      parsed.credentialId.length === 0 ||
      !isHex(parsed.credentialPublicKey ?? "", { strict: true })
    ) {
      return null
    }
    return parsed as SliceWalletRecoveredRoot
  } catch {
    return null
  }
}

const parsePendingIdHandoff = (
  value: string | null
): SliceWalletPendingIdHandoff | null => {
  if (value === null) return null
  try {
    const parsed = JSON.parse(value) as Partial<SliceWalletPendingIdHandoff>
    if (
      !isAddress(parsed.account ?? "") ||
      typeof parsed.credentialId !== "string" ||
      parsed.credentialId.length === 0 ||
      !isHex(parsed.credentialIdHash ?? "", { strict: true }) ||
      !isHex(parsed.credentialPublicKey ?? "", { strict: true }) ||
      (parsed.phase !== "registered" && parsed.phase !== "rotated")
    ) {
      return null
    }
    if (parsed.rotation !== undefined)
      parseSliceWalletReplayableUserOperation(parsed.rotation)
    return parsed as SliceWalletPendingIdHandoff
  } catch {
    return null
  }
}

const isDevelopmentChain = (chainId: number) =>
  (sliceWalletDevelopmentChainIds as readonly number[]).includes(chainId)

/** Names in a sentence: "Ethereum, OP Mainnet and Base". */
const formatChainNames = (names: readonly string[]) =>
  names.length <= 1
    ? (names[0] ?? "")
    : `${names.slice(0, -1).join(", ")} and ${names.at(-1)}`

/** A replayable operation as the log's entry: one operation for every chain. */
const toEntry = (
  userOperation: SliceWalletReplayableUserOperation
): SliceWalletRotationEntry => ({
  callData: userOperation.callData,
  nonce: userOperation.nonce,
  operations: [{ group: "all", userOperation }]
})

const isSigned = (userOperation: SliceWalletReplayableUserOperation) =>
  userOperation.signature !== "0x"

/**
 * Recovery by the account's guardians, on every chain the account lives on
 * at once: the authorization chain, where its sign-ins are verified and
 * recorded, then every other chain of its environment, deployed where
 * missing.
 *
 * A recovery is two replayable operations of the recovery permission, each
 * signed once for every chain: the creation records a timelocked proposal
 * of the root's rotation, and the execution runs it once the delay passed.
 * Both charge the account nothing; the payer (the recovery key itself, or
 * a key the host keeps in the page) sends every transaction, replays any of
 * the account's earlier changes a chain lacks, and deploys the account
 * where it has no code. A step is done only once every chain ran it.
 *
 * The recovery key stays in this closure: never persisted or posted. The
 * session journals the request (its passkey, nonce and operations, then
 * their signatures) before anything is signed or sent, so a retry resumes
 * it with the same hashes.
 *
 * Zero-fee operations need a payer that sends `handleOps` itself: a
 * proposal recorded on some chains only holds back Slice ID's later changes
 * on the others (they pay through a bundler, which can't include it) until
 * someone sends it there. Recovery always sends it everywhere.
 */
export const createSliceWalletRecoveryRuntime = async ({
  approve,
  authorizations,
  connect,
  createReplacementCredential,
  handoff,
  rpId,
  source,
  storage,
  walletChainId
}: CreateSliceWalletRecoveryRuntimeParameters): Promise<SliceWalletRecoveryRuntime> => {
  let account: Address
  let accountIndex: number
  let factoryVersion: string
  let guardianAddress: Address
  let guardianSigner: LocalAccount
  let payer: LocalAccount
  let recoveryGuardians: SliceWalletRecoveryGuardians
  let initialConfig: readonly SliceKernelInstall[]
  let registeredRootCredential: {
    credentialIdHash: Hex
    publicKey: Hex
  }
  if (source.kind === "wallet") {
    const identity = source.account
    if (!source.allowedChainIds.includes(identity.chainId)) {
      throw new Error(`Recovery is not enabled for chain ${identity.chainId}.`)
    }
    // A deployed account: its creation, read from the chain, is exact. The
    // account has the same address, created the same way, on every chain.
    account = getAddress(identity.account)
    accountIndex = assertSliceWalletAccountIndex(identity.accountIndex)
    factoryVersion = resolveSliceWalletDeployment({
      chainId: identity.chainId,
      factoryVersion: identity.factoryVersion
    }).profile.id
    initialConfig = identity.initConfig
    guardianAddress = getAddress(source.signerAddress)
    guardianSigner = createSliceWalletRecoveryWalletSigner({
      address: guardianAddress,
      chain: connect(authorizations.chainId).chain,
      provider: source.provider
    }).account
    payer = source.payer
    recoveryGuardians = identity.recoveryGuardians
    registeredRootCredential = {
      credentialIdHash: identity.credentialIdHash,
      publicKey: identity.credentialPublicKey
    }
  } else {
    const code = parseSliceWalletRecoveryCode(source.recoveryCode)
    if (!source.allowedChainIds.includes(code.chainId)) {
      throw new Error(`Recovery is not enabled for chain ${code.chainId}.`)
    }
    accountIndex = assertSliceWalletAccountIndex(
      source.accountIndex ?? code.accountIndex
    )
    factoryVersion = sliceWalletKernelV4Ep09R1DeploymentProfileId
    guardianSigner = privateKeyToAccount(code.recoveryPrivateKey)
    // Sends are sequential (a deployment, then each operation); the nonce
    // manager keeps them ordered even when the RPC answers from a cache.
    payer = privateKeyToAccount(code.recoveryPrivateKey, { nonceManager })
    guardianAddress = guardianSigner.address
    const keyGuardians = createSliceWalletRecoveryKeyGuardians(guardianAddress)
    const credential = {
      credentialIdHash: code.credentialIdHash,
      publicKey: code.credentialPublicKey
    }
    const resolved = await resolveSliceWalletRecoveryAccount({
      account: code.account,
      accountIndex: code.accountIndex,
      chainId: code.chainId,
      credential,
      factoryVersion,
      index: BigInt(accountIndex),
      recoveryGuardians: keyGuardians
    })
    account = resolved.account
    initialConfig = resolved.initConfig
    recoveryGuardians = keyGuardians
    registeredRootCredential = credential
  }
  if (!isAddressEqual(guardianSigner.address, guardianAddress)) {
    throw new Error("The recovery signer does not match its private key.")
  }
  const guardians = normalizeSliceWalletRecoveryGuardians(recoveryGuardians)
  const ownWeight =
    guardians.guardians.find(({ address }) =>
      isAddressEqual(address, guardianAddress)
    )?.weight ?? 0
  /** The requester reaches the threshold alone: no approvals to collect. */
  const alone = ownWeight >= guardians.threshold

  // Every chain of the authorization chain's environment, the authorization
  // chain first: one replayable operation never spans development and
  // production chains.
  const development = isDevelopmentChain(authorizations.chainId)
  if (isDevelopmentChain(walletChainId) !== development) {
    throw new Error("The wallet chain is in another environment.")
  }
  const chainIds = [
    ...new Set([
      authorizations.chainId,
      ...source.allowedChainIds.filter(
        (chainId) => isDevelopmentChain(chainId) === development
      ),
      walletChainId
    ])
  ]

  // The recovery permission and the rotation it runs are the same bytes on
  // every chain: Slice's contracts share their addresses.
  const permissions = await Promise.all(
    chainIds.map((chainId) =>
      buildRecoveryPermissionInitConfig({
        chainId,
        factoryVersion,
        recoveryGuardians
      })
    )
  )
  const [{ initConfig: recoveryInit, permissionId }] = permissions as [
    (typeof permissions)[number],
    ...typeof permissions
  ]
  if (permissions.some((candidate) => candidate.permissionId !== permissionId))
    throw new Error("The recovery permission differs between networks.")
  const createdWithRecovery = recoveryInit.every((install) =>
    initialConfig.some(
      (candidate) =>
        candidate.moduleType === install.moduleType &&
        isAddressEqual(candidate.module, install.module) &&
        candidate.moduleData.toLowerCase() ===
          install.moduleData.toLowerCase() &&
        candidate.internalData.toLowerCase() ===
          install.internalData.toLowerCase()
    )
  )
  const creation = getSliceWalletAccountCreation({
    account,
    chainId: authorizations.chainId,
    credential: registeredRootCredential,
    factoryVersion,
    index: BigInt(accountIndex),
    initConfig: initialConfig
  })
  // This browser's checkpoints of each chain's history, beside the session:
  // a later step reads only what the chains ran since.
  const checkpoints = createSliceWalletRotationCheckpoints({ account, storage })

  const chains = await Promise.all(
    chainIds.map((chainId) =>
      connectSliceWalletRecoveryChain({
        account,
        chainId,
        connect,
        createdWithRecovery,
        factoryVersion,
        payer,
        permissionId
      })
    )
  )
  const [authorizationChain] = chains as [
    SliceWalletRecoveryChain,
    ...SliceWalletRecoveryChain[]
  ]
  const walletChain = chains.find(({ chainId }) => chainId === walletChainId)
  if (walletChain === undefined) {
    throw new Error("Recovery needs the wallet chain to run on.")
  }
  const { signerModule } = authorizationChain
  if (
    chains.some((chain) => !isAddressEqual(chain.signerModule, signerModule))
  ) {
    throw new Error("The guardian signer differs between networks.")
  }
  const nameOf = (chainId: number) =>
    chains.find((chain) => chain.chainId === chainId)?.chain.name ??
    `chain ${chainId}`
  const signerKind = source.kind === "wallet" ? "wallet" : "key"
  const sessionSigner =
    source.kind === "wallet" ? { signer: "wallet" as const } : {}

  const rotationCalls = (credential: {
    credentialIdHash: Hex
    publicKey: Hex
  }) => {
    const callData = chainIds.map((chainId) =>
      encodeKernelCalls(
        buildRecoveryRotationCalls(credential, { chainId, factoryVersion })
      )
    )
    if (callData.some((candidate) => candidate !== callData[0]))
      throw new Error("The root's rotation differs between networks.")
    return buildRecoveryRotationCalls(credential, {
      chainId: authorizationChain.chainId,
      factoryVersion
    })
  }

  // The session: one request per account, journaled before it's signed.
  const keys = {
    pendingIdHandoff: sliceWalletRecoveryStorageKeys.pendingIdHandoff(account),
    recoveredRoot: sliceWalletRecoveryStorageKeys.recoveredRoot(account)
  }
  const loadSession = () =>
    loadSliceWalletRecoverySession({
      chainIds,
      credentialIdHash: registeredRootCredential.credentialIdHash,
      credentialPublicKey: registeredRootCredential.publicKey,
      guardianAddress,
      storage
    })
  const loadRecoveredRoot = () =>
    parseSliceWalletRecoveredRoot(storage.getItem(keys.recoveredRoot))
  const loadPending = () =>
    restoreSliceWalletPendingRecovery({
      account,
      accountIndex,
      session: loadSession()
    })
  const loadCheckpoint = () =>
    loadSession()?.accounts.find(
      (candidate) =>
        candidate.accountIndex === accountIndex &&
        candidate.account.toLowerCase() === account.toLowerCase()
    )
  /** The session that recorded this account's request. */
  const requireSession = () => {
    const session = loadSession()
    const checkpoint = session?.accounts.find(
      (candidate) => candidate.accountIndex === accountIndex
    )
    if (session === null || checkpoint === undefined) {
      throw new Error("The recovery checkpoint does not match this account.")
    }
    if (checkpoint.account.toLowerCase() !== account.toLowerCase()) {
      throw new Error(
        "The saved recovery checkpoint belongs to another account."
      )
    }
    return session
  }
  const updateCheckpoint = (
    update: Partial<
      Pick<
        SliceWalletRecoverySession["accounts"][number],
        "invalidatedEpoch" | "phase" | "request"
      >
    >
  ) => {
    const session = requireSession()
    saveSliceWalletRecoverySession(storage, {
      ...session,
      accounts: session.accounts.map((candidate) =>
        candidate.accountIndex === accountIndex
          ? { ...candidate, ...update }
          : candidate
      )
    })
  }
  /** Forgets this account's request; the session goes with its last one. */
  const dropRequest = () => {
    const session = loadSession()
    if (session === null) return
    const accounts = session.accounts.filter(
      (candidate) => candidate.accountIndex !== accountIndex
    )
    if (accounts.length === 0)
      storage.removeItem(sliceWalletRecoverySessionStorageKey)
    else saveSliceWalletRecoverySession(storage, { ...session, accounts })
  }

  /** The journaled request, its operations parsed back. */
  type StoredRequest = {
    configurationEpoch: bigint
    creation: SliceWalletReplayableUserOperation
    credential: SliceWalletRecoverySessionCredential
    execution: SliceWalletReplayableUserOperation
    proposal: SliceWalletRecoverySessionRequest["proposal"]
  }
  const loadRequest = (): StoredRequest | null => {
    const checkpoint = loadCheckpoint()
    if (checkpoint?.request === undefined || checkpoint.phase === "verified")
      return null
    return {
      configurationEpoch: BigInt(checkpoint.request.configurationEpoch),
      creation: parseSliceWalletReplayableUserOperation(
        checkpoint.request.creation
      ),
      credential: checkpoint.temporaryCredential,
      execution: parseSliceWalletReplayableUserOperation(
        checkpoint.request.execution
      ),
      proposal: checkpoint.request.proposal
    }
  }
  const saveRequestSignatures = (stored: StoredRequest) =>
    updateCheckpoint({
      request: {
        configurationEpoch: stored.configurationEpoch.toString(),
        creation: serializeSliceWalletReplayableUserOperation(stored.creation),
        execution: serializeSliceWalletReplayableUserOperation(
          stored.execution
        ),
        proposal: stored.proposal
      }
    })

  /** Where the request stands on one chain, read from it. */
  const readRequestState = async (
    chain: SliceWalletRecoveryChain,
    stored: StoredRequest,
    blockTimestamp: bigint
  ): Promise<{
    proposal: SliceWalletRecoveryProposalState
    request: SliceWalletRecoveryRequestState
  }> => {
    const [proposal, sequence] = await Promise.all([
      getRecoveryState({
        account,
        callData: stored.proposal.callData,
        client: chain.publicClient,
        nonce: BigInt(stored.proposal.nonce),
        permissionId: stored.proposal.permissionId
      }),
      chain.readRecoverySequence()
    ])
    const creationSequence = splitKernelNonce(stored.creation.nonce).sequence
    const executionSequence = splitKernelNonce(stored.execution.nonce).sequence
    const request = ((): SliceWalletRecoveryRequestState => {
      if (proposal.status === "executed") return "executed"
      if (proposal.status === "cancelled") return "cancelled"
      if (proposal.status === "pending") {
        // The execution's nonce burned: it can never run.
        if (sequence > executionSequence) return "cancelled"
        if (proposal.validUntil !== 0n && blockTimestamp > proposal.validUntil)
          return "expired"
        return blockTimestamp > proposal.validAfter ? "executable" : "proposed"
      }
      // The sequence passed the creation with no proposal recorded: burned.
      return sequence > creationSequence ? "cancelled" : "requested"
    })()
    return { proposal, request }
  }
  const readRequestStates = (stored: StoredRequest) =>
    Promise.all(
      chains.map(async (chain) => {
        const block = await chain.publicClient.getBlock()
        return {
          blockTimestamp: block.timestamp,
          chain,
          ...(await readRequestState(chain, stored, block.timestamp))
        }
      })
    )

  /**
   * The account's log from every chain's history, with this browser's own
   * signed operations after it where they continue it. An operation whose
   * nonce another one took is returned as `superseded`. Any chain whose
   * history can't be read whole, or that follows another history, stops
   * the step: nothing is sent.
   */
  const resolveLog = async (
    own: readonly SliceWalletReplayableUserOperation[]
  ) => {
    const rebuilt = await reconstructSliceWalletRotationLog({
      account,
      chains: chains.map(({ chainId, publicClient }) => ({
        chainId,
        client: publicClient
      })),
      checkpoints,
      creation
    })
    if (rebuilt.unreadable.length > 0)
      throw new SliceWalletRecoveryIncompleteError(
        "Recovery can’t read the account’s history on every network.",
        rebuilt.unreadable.map(({ chainId, reason }) => ({
          chainId,
          chainName: nameOf(chainId),
          error: reason,
          status: "failed"
        }))
      )
    const apart = rebuilt.chains.filter(({ status }) => status !== "behind")
    if (apart.length > 0)
      throw new SliceWalletRecoveryIncompleteError(
        "The account’s history differs between networks.",
        apart.map(({ chainId, status }) => ({
          chainId,
          chainName: nameOf(chainId),
          error: `it ran ${status === "ahead" ? "more than" : "another history than"} the other networks`,
          status: "diverged"
        }))
      )
    let log: SliceWalletRotationLog = rebuilt.log
    let superseded = false
    for (const userOperation of own) {
      const known = log.entries.find(
        ({ nonce }) => nonce === userOperation.nonce
      )
      if (known !== undefined) {
        if (
          known.callData.toLowerCase() !== userOperation.callData.toLowerCase()
        )
          superseded = true
        continue
      }
      try {
        log = appendSliceWalletRotationEntry(log, toEntry(userOperation))
      } catch {
        superseded = true
      }
    }
    return { histories: rebuilt.histories, log, superseded }
  }

  /** Sends the log everywhere; done only once every chain ran all of it. */
  const syncEverywhere = async (
    lead: string,
    { histories, log }: Awaited<ReturnType<typeof resolveLog>>
  ) => {
    const outcomes = await syncSliceWalletRotationLog({
      histories,
      log,
      targets: chains.map(({ chainId, payer: chainPayer, publicClient }) => ({
        chainId,
        client: publicClient,
        payer: chainPayer
      }))
    })
    const incomplete = outcomes.flatMap(
      (outcome): SliceWalletRecoveryIncompleteChain[] =>
        outcome.status !== "synced"
          ? [
              {
                chainId: outcome.chainId,
                chainName: nameOf(outcome.chainId),
                ...(outcome.error === undefined
                  ? {}
                  : { error: outcome.error }),
                status: outcome.status
              }
            ]
          : (outcome.reverted?.length ?? 0) > 0
            ? [
                {
                  chainId: outcome.chainId,
                  chainName: nameOf(outcome.chainId),
                  error: "an operation ran but its calls reverted",
                  status: "reverted"
                }
              ]
            : []
    )
    if (incomplete.length > 0)
      throw new SliceWalletRecoveryIncompleteError(lead, incomplete)
  }

  /**
   * Deploys the account wherever it has no code, from the payer, so every
   * chain's guardians can be read while they approve. Done only once every
   * chain has it.
   */
  const deployEverywhere = async () => {
    const missing = await Promise.all(
      chains.map(async (chain) => {
        if (await chain.readDeployed()) return null
        try {
          if (chain.payer.deploy === undefined)
            throw new Error("Its payer can't deploy the account.")
          await chain.payer.deploy(creation)
          return null
        } catch (error) {
          // Someone else's deployment of the same creation counts.
          if (await chain.readDeployed().catch(() => false)) return null
          return {
            chainId: chain.chainId,
            chainName: chain.chain.name,
            error: error instanceof Error ? error.message : String(error),
            status: "undeployed" as const
          }
        }
      })
    )
    const failed = missing.filter((chain) => chain !== null)
    if (failed.length > 0)
      throw new SliceWalletRecoveryIncompleteError(
        "Recovery couldn’t set the account up on every network.",
        failed
      )
  }

  /** One of the request's operations, as the group its signers sign. */
  const toGroup = (
    userOperation: SliceWalletReplayableUserOperation
  ): SliceWalletReplayableOperationGroup => {
    const unsigned = { ...userOperation, signature: "0x" as Hex }
    return {
      chainIds,
      group: "all",
      hash: getSliceWalletReplayableOperationHash(unsigned),
      userOperation: unsigned
    }
  }

  /**
   * Signs the request's unsigned operations: the requester finalizes alone
   * when its weight reaches the threshold; otherwise `approve` collects the
   * other guardians' approvals and calls the requester's `finalize` last.
   * The signatures join the journal before anything is sent.
   */
  const signRequest = async (stored: StoredRequest): Promise<StoredRequest> => {
    const creationGroup = isSigned(stored.creation)
      ? undefined
      : toGroup(stored.creation)
    const executionGroup = toGroup(stored.execution)
    if (creationGroup === undefined && isSigned(stored.execution)) return stored
    const finalize = (
      typedData: Parameters<LocalAccount["signTypedData"]>[0]
    ) => guardianSigner.signTypedData(typedData)
    let signatures: { creation?: Hex; execution: Hex }
    if (alone) {
      const signerSignature = async (
        group: SliceWalletReplayableOperationGroup
      ) => {
        const finalizationTypedData =
          getSliceWalletRecoveryFinalizationTypedData({
            configurationEpoch: stored.configurationEpoch,
            replayable: true,
            signerModule,
            userOperationHash: group.hash
          })
        return encodeSliceWalletRecoveryGuardianSignature({
          approvalTypedData: getSliceWalletRecoveryApprovalTypedData({
            configurationEpoch: stored.configurationEpoch,
            operation: group.userOperation,
            permissionId,
            signerModule
          }),
          approvals: [],
          finalization: {
            guardian: guardianAddress,
            signature: await finalize(finalizationTypedData)
          },
          finalizationTypedData,
          recoveryGuardians: guardians
        })
      }
      signatures = {
        ...(creationGroup === undefined
          ? {}
          : { creation: await signerSignature(creationGroup) }),
        execution: await signerSignature(executionGroup)
      }
    } else {
      if (approve === undefined)
        throw createSliceWalletRecoveryNotice(
          "This guardian can’t recover the account alone: the other guardians must approve."
        )
      // Approving guardians check every chain's guardians: each chain needs
      // the account before they're asked.
      await deployEverywhere()
      signatures = await approve({
        finalize,
        groups: {
          ...(creationGroup === undefined ? {} : { creation: creationGroup }),
          execution: executionGroup
        },
        proposal: {
          callData: stored.proposal.callData,
          nonce: BigInt(stored.proposal.nonce)
        },
        request: {
          account,
          accountIndex,
          chainIds,
          configurationEpoch: stored.configurationEpoch,
          factoryVersion,
          finalizer: guardianAddress,
          permissionId,
          recoveryGuardians: guardians,
          replacement: {
            credentialIdHash: stored.credential.credentialIdHash,
            publicKey: stored.credential.credentialPublicKey
          }
        }
      })
      if (creationGroup !== undefined && signatures.creation === undefined)
        throw new Error("The guardians’ approvals didn’t cover the proposal.")
    }
    const signed: StoredRequest = {
      ...stored,
      creation:
        creationGroup === undefined || signatures.creation === undefined
          ? stored.creation
          : attachSliceWalletRecoverySignature({
              signerSignature: signatures.creation,
              userOperation: creationGroup.userOperation
            }),
      execution: attachSliceWalletRecoverySignature({
        signerSignature: signatures.execution,
        userOperation: executionGroup.userOperation
      })
    }
    saveRequestSignatures(signed)
    return signed
  }

  const cancelledReason = (
    states: readonly { request: SliceWalletRecoveryRequestState }[]
  ) =>
    states.some(({ request }) => request === "cancelled")
      ? ("cancelled" as const)
      : states.some(({ request }) => request === "expired")
        ? ("expired" as const)
        : null

  /** Signs what's unsigned, then records the proposal on every chain. */
  const sendRequest = async (
    stored: StoredRequest
  ): Promise<SliceWalletPendingRecovery> => {
    const signed = await signRequest(stored)
    const resolved = await resolveLog([signed.creation])
    if (resolved.superseded)
      throw new SliceWalletRecoveryCancelledError("cancelled")
    await syncEverywhere("Recovery hasn’t started on every network.", resolved)
    const states = await readRequestStates(signed)
    const reason = cancelledReason(states)
    if (reason !== null) throw new SliceWalletRecoveryCancelledError(reason)
    const missing = states.filter(({ request }) => request === "requested")
    if (missing.length > 0)
      throw new SliceWalletRecoveryIncompleteError(
        "Recovery hasn’t started on every network.",
        missing.map(({ chain }) => ({
          chainId: chain.chainId,
          chainName: chain.chain.name,
          error: "the proposal isn’t recorded there",
          status: "failed"
        }))
      )
    updateCheckpoint({ phase: "rotation_proposed" })
    const pending = loadPending()
    if (pending === null)
      throw new Error("The recovery proposal was not recorded.")
    return pending
  }

  /** A new request: every chain brought up to date first, then prepared. */
  const startRequest = async (): Promise<SliceWalletPendingRecovery> => {
    const deployed = await Promise.all(
      chains.map((chain) => chain.readDeployed())
    )
    const configs = await Promise.all(
      chains.map((chain, index) => chain.readConfig(deployed[index] ?? false))
    )
    // Recovery set up nowhere: nothing is sent, no passkey created.
    if (!configs.some(({ initialized }) => initialized))
      throw createSliceWalletRecoveryUnavailableNotice(
        chains.map(({ chain }) => chain.name)
      )
    if (!alone && approve === undefined)
      throw createSliceWalletRecoveryNotice(
        "This guardian can’t recover the account alone: the other guardians must approve."
      )
    // Every chain's payer is checked first, so no passkey is created for a
    // recovery that can't be paid for: a deployment where the account has
    // no code, then the proposal.
    for (const [index, chain] of chains.entries())
      await chain.assertFunded(deployed[index] ? 1 : 2)
    // Every chain runs the account's changes first: a chain behind gets the
    // ones it lacks (deployed where missing), so recovery is the same there.
    const current = await resolveLog([])
    await syncEverywhere(
      "Recovery couldn’t bring every network up to date.",
      current
    )
    const readied = await Promise.all(
      chains.map(async (chain) => {
        if (!(await chain.readDeployed()))
          // No code and no change to replay: the creation's own recovery.
          return {
            chain,
            config: await chain.readConfig(false),
            epoch: 1n,
            guardians: createdWithRecovery ? guardians : null
          }
        const [config, epoch, installed] = await Promise.all([
          chain.readConfig(true),
          chain.readConfigurationEpoch(),
          chain.readGuardians()
        ])
        return { chain, config, epoch, guardians: installed }
      })
    )
    const unavailable = readied.filter(({ config }) => !config.initialized)
    if (unavailable.length > 0)
      throw createSliceWalletRecoveryUnavailableNotice(
        unavailable.map(({ chain }) => chain.chain.name)
      )
    const foreign = readied.filter(
      ({ guardians: installed }) =>
        installed === null ||
        !isSameSliceWalletRecoveryGuardians(installed, guardians)
    )
    if (foreign.length > 0)
      throw createSliceWalletRecoveryNotice(
        `The account’s guardians on ${formatChainNames(
          foreign.map(({ chain }) => chain.chain.name)
        )} aren’t the ones this recovery is for.`
      )
    const [{ epoch: configurationEpoch }] = readied as [
      (typeof readied)[number],
      ...typeof readied
    ]
    if (readied.some(({ epoch }) => epoch !== configurationEpoch))
      throw createSliceWalletRecoveryNotice(
        "The account’s guardians were set up again on some networks only. Open Slice ID to bring every network up to date, then try again."
      )
    const credential = await createReplacementCredential({
      account,
      accountIndex
    })
    const replacement = {
      credentialIdHash: getSliceWalletCredentialIdHash(credential.id),
      publicKey: credential.publicKey
    }
    const { groups, proposal } = prepareSliceWalletRecoveryProposal({
      account,
      calls: rotationCalls(replacement),
      chainIds,
      log: current.log,
      permissionId
    })
    const executions = prepareSliceWalletRecoveryExecution({
      account,
      chainIds,
      proposal
    })
    const [creationGroup] = groups
    const [executionGroup] = executions
    if (
      groups.length !== 1 ||
      executions.length !== 1 ||
      creationGroup === undefined ||
      executionGroup === undefined
    )
      throw new Error("A recovery operation must serve every network at once.")
    const request: SliceWalletRecoverySessionRequest = {
      configurationEpoch: configurationEpoch.toString(),
      creation: serializeSliceWalletReplayableUserOperation(
        creationGroup.userOperation
      ),
      execution: serializeSliceWalletReplayableUserOperation(
        executionGroup.userOperation
      ),
      proposal: {
        callData: proposal.callData,
        nonce: proposal.nonce.toString(),
        permissionId
      }
    }
    // Journaled before anyone signs: a retry asks for the same hashes.
    checkpointSliceWalletRecoveryRequest({
      account,
      accountIndex,
      credential: {
        credentialId: credential.id,
        credentialIdHash: replacement.credentialIdHash,
        credentialPublicKey: replacement.publicKey
      },
      request,
      session:
        loadSession() ??
        ({
          accounts: [],
          chainIds,
          credentialIdHash: registeredRootCredential.credentialIdHash,
          credentialPublicKey: registeredRootCredential.publicKey,
          guardianAddress,
          idCredential: null,
          ...sessionSigner
        } satisfies SliceWalletRecoverySession),
      storage
    })
    const stored = loadRequest()
    if (stored === null) throw new Error("The recovery request was not saved.")
    return sendRequest(stored)
  }

  const readAuthorizationEpoch = () =>
    authorizations.readEpoch(authorizationChain.publicClient, account)
  const readRootPublicKeys = () =>
    Promise.all(chains.map((chain) => chain.readRootPublicKey()))
  const verifyRoot = (publicKey: Hex) =>
    verifySliceWalletRecoveredRoot({ publicKey, readRootPublicKeys })
  const createRecoveredRootAccount = (
    chain: SliceWalletRecoveryChain,
    recoveredRoot: SliceWalletRecoveredRoot
  ) =>
    createSliceWalletKernelAccount({
      address: account,
      chainId: chain.chainId,
      client: chain.publicClient,
      credential: {
        id: recoveredRoot.credentialId,
        publicKey: recoveredRoot.credentialPublicKey
      },
      factoryVersion,
      rpId
    })
  /** The recovered passkey's signature over a replayable hash. */
  const signWithRecoveredRoot = async (
    recoveredRoot: SliceWalletRecoveredRoot,
    hash: Hex
  ) =>
    encodeWebAuthnValidatorSignature(
      await toWebAuthnAccount({
        credential: {
          id: recoveredRoot.credentialId,
          publicKey: recoveredRoot.credentialPublicKey
        },
        rpId
      }).sign({ hash })
    )
  /** The recovered root, with any requested sign-out confirmed onchain. */
  const requireRecoveredRoot = async (action: string) => {
    const recoveredRoot = loadRecoveredRoot()
    if (recoveredRoot === null) {
      throw new Error(`Execute recovery before ${action}.`)
    }
    requireSession()
    if (
      recoveredRoot.invalidatedEpoch !== undefined &&
      (await readAuthorizationEpoch()) < recoveredRoot.invalidatedEpoch
    ) {
      throw new Error(
        "The requested app authorization invalidation is not yet confirmed."
      )
    }
    return recoveredRoot
  }
  /** Persists the verified root before removing the retry journals. */
  const recordCompletion = (
    recoveredRoot: SliceWalletRecoveredRoot,
    credential: {
      credentialId: string
      credentialIdHash: Hex
      credentialPublicKey: Hex
    }
  ) => {
    recordSliceWalletRecoveryCompletion({
      account,
      accountIndex,
      credential,
      invalidatedEpoch: recoveredRoot.invalidatedEpoch,
      session: requireSession(),
      storage
    })
    storage.removeItem(keys.pendingIdHandoff)
    storage.removeItem(keys.recoveredRoot)
  }

  return {
    account,
    accountIndex,
    authorizationChainId: authorizationChain.chainId,
    chainIds,
    completeInPlace: async (register) => {
      const recoveredRoot = await requireRecoveredRoot("finishing it")
      if (!(await verifyRoot(recoveredRoot.credentialPublicKey))) {
        throw new Error("The recovered passkey is not yet the account's root.")
      }
      // Slice ID checks the root where sign-ins are verified.
      const root = await createRecoveredRootAccount(
        authorizationChain,
        recoveredRoot
      )
      await retryExpiredRegistryChallenge(() =>
        register({
          account,
          accountIndex,
          chainId: authorizationChain.chainId,
          credential: {
            id: recoveredRoot.credentialId,
            publicKey: recoveredRoot.credentialPublicKey
          },
          factoryVersion,
          recoveryGuardians,
          recoveryPermissionId: permissionId,
          signMessage: (message) => root.signMessage({ message })
        })
      )
      recordCompletion(recoveredRoot, {
        credentialId: recoveredRoot.credentialId,
        credentialIdHash: getSliceWalletCredentialIdHash(
          recoveredRoot.credentialId
        ),
        credentialPublicKey: recoveredRoot.credentialPublicKey
      })
    },
    execute: async () => {
      let stored = loadRequest()
      const pending = loadPending()
      if (stored === null || pending === null)
        throw new Error("No local recovery proposal exists.")
      const replacement = {
        credentialIdHash: getSliceWalletCredentialIdHash(pending.credentialId),
        publicKey: pending.credentialPublicKey
      }
      await assertSliceWalletRecoveryProposalCallData({
        encodeCalls: async (calls) => encodeKernelCalls(calls),
        proposedCallData: stored.proposal.callData,
        rotationCalls: rotationCalls(replacement)
      })
      // Every chain is checked before anything is sent: the rotations land
      // together, or none is sent.
      const states = await readRequestStates(stored)
      const reason = cancelledReason(states)
      if (reason !== null) throw new SliceWalletRecoveryCancelledError(reason)
      for (const { chain, request } of states)
        if (request !== "executable" && request !== "executed")
          throw new Error(
            `The recovery proposal on ${chain.chain.name} is not executable yet or has expired.`
          )
      if (states.some(({ request }) => request !== "executed")) {
        // Signed with the proposal; asked for again only when it wasn't.
        if (!isSigned(stored.execution)) stored = await signRequest(stored)
        const resolved = await resolveLog([stored.execution])
        if (resolved.superseded)
          throw new SliceWalletRecoveryCancelledError("cancelled")
        await syncEverywhere(
          "Recovery hasn’t finished on every network.",
          resolved
        )
        const after = await readRequestStates(stored)
        const behind = after.filter(({ request }) => request !== "executed")
        if (behind.length > 0)
          throw new SliceWalletRecoveryIncompleteError(
            "Recovery hasn’t finished on every network.",
            behind.map(({ chain, request }) => ({
              chainId: chain.chainId,
              chainName: chain.chain.name,
              error: `the recovery is ${request} there`,
              status: "failed"
            }))
          )
      }
      storage.setItem(
        keys.recoveredRoot,
        JSON.stringify({
          account,
          credentialId: pending.credentialId,
          credentialPublicKey: pending.credentialPublicKey
        } satisfies SliceWalletRecoveredRoot)
      )
      updateCheckpoint({ phase: "rotation_executed" })
    },
    factoryVersion,
    getSignedExecution: () => {
      const stored = loadRequest()
      return stored !== null && isSigned(stored.execution)
        ? stored.execution
        : null
    },
    getStatus: async () => {
      const stored = loadRequest()
      const pending = loadPending()
      const recoveredRoot = loadRecoveredRoot()
      const replacementKey =
        recoveredRoot?.credentialPublicKey ?? pending?.credentialPublicKey
      const read = await Promise.all(
        chains.map(async (chain) => {
          const [deployed, block, balance, funding] = await Promise.all([
            chain.readDeployed(),
            chain.publicClient.getBlock(),
            chain.publicClient.getBalance({ address: payer.address }),
            chain.getFunding()
          ])
          const [config, recovered, state] = await Promise.all([
            chain.readConfig(deployed),
            replacementKey === undefined || !deployed
              ? false
              : verifySliceWalletRecoveredRoot({
                  publicKey: replacementKey,
                  readRootPublicKeys: async () => [
                    await chain.readRootPublicKey()
                  ]
                }),
            stored === null
              ? null
              : readRequestState(chain, stored, block.timestamp)
          ])
          return {
            balance,
            blockTimestamp: block.timestamp,
            chain,
            config,
            deployed,
            funding,
            recovered,
            state
          }
        })
      )
      // A chain without the account gets recovery from the log when the
      // payer deploys it: as set up wherever the account has it.
      const reference = read.find(
        ({ config, deployed }) => deployed && config.initialized
      )?.config
      const chainStatuses = read.map(
        ({
          balance,
          blockTimestamp,
          chain,
          config,
          deployed,
          funding,
          recovered,
          state
        }): SliceWalletRecoveryChainStatus => ({
          authorization: chain.chainId === authorizationChain.chainId,
          balance,
          blockTimestamp,
          chainId: chain.chainId,
          chainName: chain.chain.name,
          config:
            !deployed && !config.initialized && reference !== undefined
              ? reference
              : config,
          deployed,
          funding,
          proposal: state?.proposal ?? null,
          recovered,
          request: state?.request ?? null
        })
      )
      const completion = await readSliceWalletRecoveryCompletion({
        account,
        accountIndex,
        invalidatedEpoch: recoveredRoot?.invalidatedEpoch,
        readAuthorizationEpoch,
        readRootPublicKeys,
        session: loadSession()
      })
      const timing = combineSliceWalletRecoveryTiming(chainStatuses)
      return {
        ...completion,
        ...timing,
        cancelled: chainStatuses.some(({ request }) => request === "cancelled"),
        chains: chainStatuses,
        config: {
          delaySec: timing.config.delaySec,
          initialized: chainStatuses.every(({ config }) => config.initialized)
        },
        guardianAddress,
        payerAddress: payer.address,
        pending,
        recoveredRoot: completion.completed ? null : recoveredRoot,
        signer: signerKind
      }
    },
    handoffToId: async () => {
      if (handoff === undefined) {
        throw new Error("This recovery has no Slice ID handoff.")
      }
      const ceremonyMode = handoff.ceremonyMode ?? "popup"
      const recoveredRoot = await requireRecoveredRoot(
        "moving the root to Slice ID"
      )
      let pendingHandoff = parsePendingIdHandoff(
        storage.getItem(keys.pendingIdHandoff)
      )
      const savePendingHandoff = (next: SliceWalletPendingIdHandoff) => {
        pendingHandoff = next
        storage.setItem(keys.pendingIdHandoff, JSON.stringify(next))
      }
      if (pendingHandoff === null) {
        // Slice ID checks the current root where sign-ins are verified.
        const currentRoot = await createRecoveredRootAccount(
          authorizationChain,
          recoveredRoot
        )
        const registered = await retryExpiredRegistryChallenge(() =>
          registerRecoveredSliceWalletCredential({
            account,
            accountIndex,
            ceremonyBroker: handoff.ceremonyBroker,
            ceremonyMode,
            chainId: authorizationChain.chainId,
            document: handoff.document,
            factoryVersion,
            recoveryGuardians,
            recoveryPermissionId: permissionId,
            signMessage: (message) => currentRoot.signMessage({ message }),
            window: handoff.window
          })
        )
        savePendingHandoff({
          account,
          credentialId: registered.credentialId,
          credentialIdHash: registered.registry.credentialIdHash,
          credentialPublicKey: registered.registry.publicKey,
          phase: "registered"
        })
      }
      if (pendingHandoff === null)
        throw new Error("The Slice ID handoff was not saved.")
      const idCredential = {
        credentialIdHash: pendingHandoff.credentialIdHash,
        publicKey: pendingHandoff.credentialPublicKey
      }
      if (pendingHandoff.phase === "registered") {
        // The recovered passkey hands the root over on every chain with one
        // signature: a root change like any other, in the account's log,
        // ending with the account's record of it.
        let rotation =
          pendingHandoff.rotation === undefined
            ? null
            : parseSliceWalletReplayableUserOperation(pendingHandoff.rotation)
        if (rotation === null) {
          const { log } = await resolveLog([])
          const nonce = getSliceWalletRotationNextNonce({
            authority: { kind: "root" },
            entries: log.entries
          })
          const [group] = prepareSliceWalletReplayableOperationGroups({
            account,
            callData: encodeSliceWalletChangeCallData({
              calls: rotationCalls(idCredential),
              nonce
            }),
            chainGas: chainIds.map((chainId) => ({
              chainId,
              gas: sliceWalletRecoveryOperationGas
            })),
            groupOf: () => "all",
            nonce
          })
          if (group === undefined)
            throw new Error("The handover needs an operation.")
          rotation = {
            ...group.userOperation,
            signature: await signWithRecoveredRoot(recoveredRoot, group.hash)
          }
          savePendingHandoff({
            ...pendingHandoff,
            rotation: serializeSliceWalletReplayableUserOperation(rotation)
          })
        }
        const resolved = await resolveLog([rotation])
        if (resolved.superseded) {
          // Another root change took its nonce: a retry signs it again.
          const { rotation: _dropped, ...rest } = pendingHandoff
          savePendingHandoff(rest)
          throw new Error(
            "The account changed while handing it over. Try again to hand it over."
          )
        }
        await syncEverywhere(
          "The handover to Slice ID hasn’t reached every network.",
          resolved
        )
        if (!(await verifyRoot(idCredential.publicKey)))
          throw new Error("The Slice ID root handoff is not yet confirmed.")
        savePendingHandoff({ ...pendingHandoff, phase: "rotated" })
      }
      // The Slice ID passkey proves it signs through its own ceremony, on
      // the wallet chain, where Slice ID signs operations.
      const idRoot = await createSliceWalletCeremonyKernelAccount({
        address: account,
        ceremonyBroker: handoff.ceremonyBroker,
        ceremonyMode,
        chainId: walletChain.chainId,
        client: walletChain.publicClient,
        credential: idCredential,
        document: handoff.document,
        factoryVersion,
        window: handoff.window
      })
      await walletChain.assertFunded()
      await walletChain.submit(
        await buildRecoveryUserOperation({
          account: idRoot,
          calls: [buildRecoveryNoOpCall()],
          chainId: walletChain.chainId,
          gas: sliceWalletRecoveryOperationGas
        })
      )
      if (!(await verifyRoot(idCredential.publicKey))) {
        throw new Error("The Slice ID root handoff is not yet confirmed.")
      }
      recordCompletion(recoveredRoot, pendingHandoff)
    },
    invalidateAuthorizations: async () => {
      const recoveredRoot = loadRecoveredRoot()
      if (recoveredRoot === null) {
        throw new Error(
          "Execute recovery before invalidating app authorizations."
        )
      }
      // Sign-ins are recorded on the authorization chain, where recovery
      // made the recovered passkey the root.
      const root = await createRecoveredRootAccount(
        authorizationChain,
        recoveredRoot
      )
      await authorizationChain.assertFunded()
      const invalidatedEpoch =
        await invalidateSliceWalletRecoveredRootAuthorizations({
          chainId: authorizationChain.chainId,
          gas: sliceWalletRecoveryOperationGas,
          invalidationCall: authorizations.invalidationCall,
          readAuthorizationEpoch,
          rootAccount: root,
          submit: (userOperation) => authorizationChain.submit(userOperation)
        })
      storage.setItem(
        keys.recoveredRoot,
        JSON.stringify({ ...recoveredRoot, invalidatedEpoch })
      )
      updateCheckpoint({ invalidatedEpoch })
      return invalidatedEpoch
    },
    propose: async ({ restart = false } = {}) => {
      const stored = loadRequest()
      if (stored === null) return startRequest()
      const states = await readRequestStates(stored)
      const reason = cancelledReason(states)
      const recorded = states.some(({ request }) => request !== "requested")
      if (reason === null && !(restart && !recorded)) return sendRequest(stored)
      // A request that can't go ahead, or never left this browser, is
      // dropped only when asked: guardians may be approving it.
      if (!restart)
        throw new SliceWalletRecoveryCancelledError(reason ?? "cancelled")
      dropRequest()
      return startRequest()
    },
    walletChainId: walletChain.chainId
  }
}
