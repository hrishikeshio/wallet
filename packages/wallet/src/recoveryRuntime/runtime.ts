import {
  type Address,
  getAddress,
  type Hex,
  isAddress,
  isAddressEqual,
  isHex,
  type LocalAccount,
  size,
  type TypedDataDefinition,
  zeroAddress
} from "viem"
import { registerRecoveredSliceWalletCredential } from "../ceremony/recoveryClient"
import { createSliceWalletCeremonyKernelAccount } from "../ceremony/rootAccountClient"
import { encodeKernelCalls } from "../kernel/execution"
import { sliceWalletDevelopmentChainIds } from "../protocol/chains"
import {
  assertSliceWalletAccountIndex,
  buildRecoveryPermissionInitConfig,
  createSliceWalletRecoveryGuardians,
  encodeSliceWalletRecoveryGuardianSignature,
  encodeSliceWalletSecp256k1Approval,
  getSliceWalletCompositeKeyDigest,
  getSliceWalletOwnerId,
  getSliceWalletRecoveryApprovalTypedData,
  getSliceWalletRecoveryConfigurationHash,
  getSliceWalletRecoveryFinalizationTypedData,
  getSliceWalletRecoveryGuardianId,
  getSliceWalletRecoveryPermissionGeneration,
  normalizeSliceWalletRecoveryGuardians,
  resolveSliceWalletRecoveryAccount,
  type SliceKernelInstall,
  type SliceWalletRecoveryGuardians,
  sliceRecoveryTimelockDelaySec,
  sliceRecoveryTimelockExpirationSec
} from "../protocol/index"
import {
  getKernelEntryPointNonce,
  resolveSliceWalletDeployment,
  sliceWalletKernelV4Ep09R1DeploymentProfileId,
  splitKernelNonce
} from "../protocol/kernel"
import {
  createSliceWalletRootSalt,
  encodeSliceWalletRootApproval,
  getSliceWalletRootApprovalHash,
  getSliceWalletRootInstallHash
} from "../protocol/weightedRoot"
import {
  attachSliceWalletRecoverySignature,
  buildRecoveryNoOpCall,
  buildRecoveryRotationCalls,
  buildRecoveryUserOperation,
  getRecoveryConfig,
  getSliceWalletRecoveryNonceKey,
  sliceWalletRecoveryOperationGas
} from "../recovery"
import { signSliceWalletRecoveryPasskeyTypedData } from "../recoveryApprovals"
import { parseSliceWalletRecoveryCode } from "../recoveryCode"
import { createSliceWalletRecoveryCodeSigner } from "../recoveryCodeKeys"
import { getSliceWalletRecoveryRequestOperations } from "../recoveryRequest"
import { getSliceWalletCredentialIdHash } from "../registry"
import {
  createSliceWalletLocalRootSigner,
  createSliceWalletRegisteredKernelAccount
} from "../rootValidator"
import { getSliceWalletAccountCreation } from "../rotation/creation"
import { getSliceWalletReplayableOperationHash } from "../rotation/operation"
import {
  parseSliceWalletReplayableUserOperation,
  serializeSliceWalletReplayableUserOperation
} from "../rotation/serialization"
import type { SliceWalletRecoveryReplacement } from "../types/recoveryRequest"
import type {
  CreateSliceWalletRecoveryRuntimeParameters,
  SliceWalletPendingIdHandoff,
  SliceWalletPendingRecovery,
  SliceWalletRecoveredRoot,
  SliceWalletRecoveryChain,
  SliceWalletRecoveryChainInclusion,
  SliceWalletRecoveryChainStatus,
  SliceWalletRecoveryConfig,
  SliceWalletRecoveryLeftOutChain,
  SliceWalletRecoveryLeftOutReason,
  SliceWalletRecoveryProposalState,
  SliceWalletRecoveryRequestState,
  SliceWalletRecoveryRuntime,
  SliceWalletRecoverySession,
  SliceWalletRecoverySessionRequest,
  SliceWalletRecoveryStanding,
  SliceWalletRecoveryTemporaryCredential
} from "../types/recoveryRuntime"
import type {
  SliceWalletReplayableOperation,
  SliceWalletReplayableUserOperation
} from "../types/rotation"
import { connectSliceWalletRecoveryChain } from "./chain"
import {
  readSliceWalletRecoveryCompletion,
  recordSliceWalletRecoveryCompletion,
  verifySliceWalletRecoveredRoot
} from "./completion"
import {
  drawSliceWalletRecoveryRequestKeys,
  readSliceWalletRecoveryContext,
  readSliceWalletRecoveryRequestContext,
  selectSliceWalletRecoveryRequestKey
} from "./context"
import {
  SliceWalletRecoveryCancelledError,
  type SliceWalletRecoveryIncompleteChain,
  SliceWalletRecoveryIncompleteError
} from "./errors"
import {
  assertSliceWalletRecoveryProposalCallData,
  invalidateSliceWalletRecoveredRootAuthorizations
} from "./execution"
import { createSliceWalletRecoveryNotice } from "./flow"
import { resumeSliceWalletRecoveryHandoff } from "./handoff"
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
    sibling?.requests === undefined ||
    sibling.phase === "verified" ||
    sibling.account.toLowerCase() !== account.toLowerCase()
  ) {
    return null
  }
  return {
    account,
    credentialId: sibling.temporaryCredential.credentialId,
    credentialPublicKey: sibling.temporaryCredential.credentialPublicKey,
    rootSalt: sibling.temporaryCredential.rootSalt,
    proposals: sibling.requests.map(({ chainIds, proposal }) => ({
      ...proposal,
      chainIds
    }))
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
      !isHex(parsed.credentialPublicKey ?? "", { strict: true }) ||
      !isHex(parsed.rootSalt ?? "", { strict: true }) ||
      size(parsed.rootSalt as Hex) !== 32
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
      !isHex(parsed.rootSalt ?? "", { strict: true }) ||
      size(parsed.rootSalt as Hex) !== 32 ||
      (parsed.proofReceipt !== undefined &&
        (!Number.isSafeInteger(parsed.proofReceipt?.chainId) ||
          parsed.proofReceipt.chainId <= 0 ||
          !Number.isSafeInteger(parsed.proofReceipt.blockNumber) ||
          parsed.proofReceipt.blockNumber <= 0)) ||
      (parsed.phase !== "registered" && parsed.phase !== "rotated")
    ) {
      return null
    }
    if (parsed.rotations !== undefined) {
      if (!Array.isArray(parsed.rotations) || parsed.rotations.length > 16)
        return null
      const covered = new Set<number>()
      for (const rotation of parsed.rotations) {
        if (!Array.isArray(rotation.chainIds) || rotation.chainIds.length === 0)
          return null
        for (const chainId of rotation.chainIds) {
          if (
            !Number.isSafeInteger(chainId) ||
            chainId <= 0 ||
            covered.has(chainId) ||
            covered.size >= 16
          )
            return null
          covered.add(chainId)
        }
        const operation = parseSliceWalletReplayableUserOperation(
          rotation.userOperation
        )
        if (
          !isHex(rotation.installHash ?? "", { strict: true }) ||
          size(rotation.installHash) !== 32 ||
          !isAddressEqual(operation.sender, parsed.account as Address) ||
          operation.signature === "0x"
        )
          return null
      }
    }
    return parsed as SliceWalletPendingIdHandoff
  } catch {
    return null
  }
}

const isDevelopmentChain = (chainId: number) =>
  (sliceWalletDevelopmentChainIds as readonly number[]).includes(chainId)

/** The standard timelock a counterfactual account's creation installs. */
const standardConfig: SliceWalletRecoveryConfig = {
  delaySec: sliceRecoveryTimelockDelaySec,
  expirationSec: sliceRecoveryTimelockExpirationSec,
  guardian: zeroAddress,
  initialized: true
}

/**
 * Why a recovery doesn't run on a chain, for the person: what is different
 * there and what it means. `subject` is what recovers: "this recovery key",
 * "this wallet" or "these wallets".
 */
export const describeSliceWalletRecoveryLeftOutChain = ({
  authorization,
  chainName,
  createdWithRecovery = true,
  reason,
  subject
}: {
  /** Sign-ins are recorded on this chain. */
  authorization: boolean
  chainName: string
  /** The account's creation installs a recovery method, though not this one. */
  createdWithRecovery?: boolean
  reason: SliceWalletRecoveryLeftOutReason
  subject: string
}) => {
  const capitalized = `${subject.charAt(0).toUpperCase()}${subject.slice(1)}`
  const note =
    reason === "other-recovery"
      ? `On ${chainName} the account’s recovery isn’t set to ${subject}, so it can’t be recovered there this way. Nothing changes on ${chainName}.`
      : reason === "created-otherwise"
        ? createdWithRecovery
          ? `The account isn’t set up on ${chainName} yet, and it would start there with the recovery method it was created with. ${capitalized} can’t recover the account on ${chainName}; it is still protected by the recovery method set when the account was created.`
          : `The account isn’t set up on ${chainName} yet, and it was created without a recovery method, so ${subject} can’t recover it on ${chainName}.`
        : reason === "creation-unknown"
          ? `The account isn’t set up on ${chainName} yet, and it can’t be set up there from its address alone. Nothing is done on ${chainName}.`
          : reason === "unreadable"
            ? `${chainName} couldn’t be reached, so nothing is done there for now. Try again to include it.`
            : `${capitalized} could recover the account on ${chainName}, but this recovery had already started without it. Start another recovery afterwards to include it.`
  return authorization
    ? `${note} Slice ID checks sign-ins on ${chainName}: until the account is recovered there, the new passkey can’t sign in.`
    : note
}

const isSigned = (userOperation: SliceWalletReplayableUserOperation) =>
  userOperation.signature !== "0x"

/**
 * Recovery by the account's guardians, on every chain where they are its
 * recovery: the authorization chain, where its sign-ins are verified and
 * recorded, and every other chain of its environment, deployed where
 * missing when its creation is known.
 *
 * Each chain's current state decides, read with one bounded call: which
 * generation of the guardians' recovery permission the account holds there,
 * and its timelock. A chain where these guardians
 * aren't the account's recovery, one the account can't be deployed on from
 * what is at hand, and one that doesn't answer are each left out and
 * reported with their reason (`leftOut`); the others go ahead.
 *
 * Each request runs on a nonce key of its own, unused on every chain it
 * covers, so its proposal is at sequence 0 and its execution at 1 there:
 * one signed proposal and one signed execution serve every chain that holds
 * the same permission id, whatever each went through before, and no other
 * request's operations can take their place. One thing can still ask for
 * more signatures: both operations name the permission id, in their nonce
 * and in the proposal they record, and every guardian approval names the
 * configuration hash, which the id's generation decides, so chains that
 * hold the guardians under another generation take a request of their own.
 * Both
 * operations charge the account nothing. The EOA payer sends them directly
 * and deploys missing accounts from their authenticated creation data.
 * A step is done only once every chain the recovery runs on ran its
 * operation.
 *
 * The recovery key stays in this closure: never persisted or posted. The
 * session journals the request (its passkey, nonce and operations, then
 * their signatures) before anything is signed or sent, so a retry resumes
 * it with the same hashes.
 *
 * Zero-fee operations need a payer that sends `handleOps` itself. A signed
 * proposal may be submitted by anyone with an EOA payer; the timelock and
 * cancellation window apply independently on each chain.
 */
export const createSliceWalletRecoveryRuntime = async ({
  approve,
  authorizations,
  connect,
  createReplacementCredential,
  handoff,
  signOwner,
  source,
  storage,
  walletChainId
}: CreateSliceWalletRecoveryRuntimeParameters): Promise<SliceWalletRecoveryRuntime> => {
  let account: Address
  let accountIndex: number
  let factoryVersion: string
  /** The requester's guardian id: it signs last. */
  let guardianAddress: Address
  /**
   * The requester's approval of a recovery's `WeightedUserOperation`, in
   * WeightedSigner's packed form.
   */
  let finalize: (typedData: TypedDataDefinition) => Promise<Hex>
  /** Slice ID's origin, where a passkey requester signs. */
  let idOrigin: string | undefined
  let payer: LocalAccount
  let recoveryGuardians: SliceWalletRecoveryGuardians
  /**
   * How the account was created: its first passkey and installs. Null when
   * a wallet or a passkey guardian recovers it by its address alone.
   */
  let origin: {
    credential: { credentialIdHash: Hex; publicKey: Hex }
    initConfig: readonly SliceKernelInstall[]
  } | null
  if (source.kind !== "code") {
    account = getAddress(source.account)
    payer = source.payer
    if (source.kind === "wallet") {
      guardianAddress = getAddress(source.signerAddress)
      const wallet = createSliceWalletRecoveryWalletSigner({
        address: guardianAddress,
        chain: connect(authorizations.chainId).chain,
        provider: source.provider
      }).account
      finalize = async (typedData) =>
        encodeSliceWalletSecp256k1Approval(
          await wallet.signTypedData(typedData)
        )
      recoveryGuardians =
        source.recoveryGuardians ??
        createSliceWalletRecoveryGuardians({
          keys: [{ address: guardianAddress, kind: "wallet" }],
          threshold: 1
        })
    } else {
      const { publicKey, sign } = source
      guardianAddress = getSliceWalletOwnerId(publicKey)
      finalize = (typedData) =>
        signSliceWalletRecoveryPasskeyTypedData({
          publicKey,
          sign,
          typedData: typedData as Parameters<
            typeof signSliceWalletRecoveryPasskeyTypedData
          >[0]["typedData"]
        })
      idOrigin = source.idOrigin
      recoveryGuardians =
        source.recoveryGuardians ??
        createSliceWalletRecoveryGuardians({
          keys: [{ kind: "passkey", publicKey }],
          threshold: 1
        })
    }
    if (source.creation === undefined) {
      // The account's own number isn't known: only registering the new
      // passkey with Slice ID reads it, and the registry tells it then.
      accountIndex = 0
      factoryVersion = sliceWalletKernelV4Ep09R1DeploymentProfileId
      origin = null
    } else {
      accountIndex = assertSliceWalletAccountIndex(source.creation.accountIndex)
      factoryVersion = resolveSliceWalletDeployment({
        chainId: authorizations.chainId,
        factoryVersion: source.creation.factoryVersion
      }).profile.id
      origin = {
        credential: {
          credentialIdHash: source.creation.credentialIdHash,
          publicKey: source.creation.credentialPublicKey
        },
        initConfig: source.creation.initConfig
      }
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
    // The code's composite key signs; its secp256k1 key also pays.
    const signer = await createSliceWalletRecoveryCodeSigner({
      leanSphincs: source.leanSphincs,
      recoverySeed: code.recoverySeed
    })
    payer = signer.account
    guardianAddress = getSliceWalletRecoveryGuardianId({
      address: signer.account.address,
      kind: "recovery-code",
      leanSphincs: signer.leanSphincsKey
    })
    finalize = (typedData) =>
      signer.approve(typedData as Parameters<typeof signer.approve>[0])
    const credential = {
      credentialIdHash: code.credentialIdHash,
      publicKey: code.credentialPublicKey
    }
    // The code carries its account's whole guardian set, itself among them.
    const resolved = await resolveSliceWalletRecoveryAccount({
      account: code.account,
      accountIndex: code.accountIndex,
      chainId: code.chainId,
      credential,
      factoryVersion,
      index: BigInt(accountIndex),
      ...(code.initConfig === undefined ? {} : { initConfig: code.initConfig }),
      recoveryGuardians: code.recoveryGuardians
    })
    account = resolved.account
    recoveryGuardians = code.recoveryGuardians
    origin = { credential, initConfig: resolved.initConfig }
  }
  const guardians = normalizeSliceWalletRecoveryGuardians(recoveryGuardians)
  const ownWeight =
    guardians.guardians.find(({ address }) =>
      isAddressEqual(address, guardianAddress)
    )?.weight ?? 0
  if (ownWeight === 0)
    throw createSliceWalletRecoveryNotice(
      "This wallet isn’t one of the recovery wallets given for this account."
    )
  /** The requester reaches the threshold alone: no approvals to collect. */
  const alone = ownWeight >= guardians.threshold
  /** What recovers, in a sentence: "this wallet can’t recover…". */
  const subject =
    source.kind === "code"
      ? "this recovery key"
      : guardians.guardians.length > 1
        ? source.kind === "wallet"
          ? "these wallets"
          : "these guardians"
        : source.kind === "wallet"
          ? "this wallet"
          : "this passkey"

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

  // What the account's creation installs for these guardians: the first
  // generation of their recovery permission, the same bytes on every chain,
  // since Slice's contracts share their addresses.
  const permissions = await Promise.all(
    chainIds.map((chainId) =>
      buildRecoveryPermissionInitConfig({
        chainId,
        factoryVersion,
        recoveryGuardians
      })
    )
  )
  const [{ initConfig: recoveryInit, permissionId: creationPermissionId }] =
    permissions as [(typeof permissions)[number], ...typeof permissions]
  if (
    permissions.some(
      (candidate) => candidate.permissionId !== creationPermissionId
    )
  )
    throw new Error("The recovery permission differs between networks.")
  // A creation that doesn't derive the account is no creation: the account
  // is then recovered where it lives, and deployed nowhere.
  const creation = ((known) => {
    if (known === null) return null
    try {
      return getSliceWalletAccountCreation({
        account,
        chainId: authorizations.chainId,
        credential: known.credential,
        factoryVersion,
        index: BigInt(accountIndex),
        initConfig: known.initConfig
      })
    } catch (error) {
      if (source.kind === "code") throw error
      return null
    }
  })(origin)
  if (creation === null) origin = null
  const createdWithRecovery =
    origin === null
      ? null
      : recoveryInit.every((install) =>
          (origin?.initConfig ?? []).some(
            (candidate) =>
              candidate.moduleType === install.moduleType &&
              isAddressEqual(candidate.module, install.module) &&
              candidate.moduleData.toLowerCase() ===
                install.moduleData.toLowerCase() &&
              candidate.internalData.toLowerCase() ===
                install.internalData.toLowerCase()
          )
        )

  const chains = chainIds.map((chainId) =>
    connectSliceWalletRecoveryChain({
      account,
      chainId,
      connect,
      factoryVersion,
      payer
    })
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
  /**
   * The configuration hash a permission of these guardians holds: its
   * generation's, which every approval of its request binds. Throws for an
   * id that isn't these guardians' recovery, such as one a saved journal
   * names.
   */
  const configurationOf = (permissionId: Hex) => {
    const generation = getSliceWalletRecoveryPermissionGeneration({
      chainId: authorizationChain.chainId,
      factoryVersion,
      permissionId,
      recoveryGuardians: guardians
    })
    if (generation === null)
      throw new Error("The saved request isn't this account's recovery.")
    return getSliceWalletRecoveryConfigurationHash({
      generation,
      recoveryGuardians: guardians
    })
  }
  const signerKind = source.kind === "code" ? "key" : source.kind
  const sessionSigner = source.kind === "code" ? {} : { signer: source.kind }

  /** The calls making `replacement` the root under its salt, the same on every chain. */
  const rotationCalls = ({
    credentialIdHash,
    publicKey,
    salt
  }: SliceWalletRecoveryReplacement) => {
    const root = { credential: { credentialIdHash, publicKey }, salt }
    const callData = chainIds.map((chainId) =>
      encodeKernelCalls(
        buildRecoveryRotationCalls(root, { chainId, factoryVersion })
      )
    )
    if (callData.some((candidate) => candidate !== callData[0]))
      throw new Error("The root's rotation differs between networks.")
    return buildRecoveryRotationCalls(root, {
      chainId: authorizationChain.chainId,
      factoryVersion
    })
  }

  // The session: one request per account, journaled before it's signed.
  const keys = {
    pendingIdHandoff: sliceWalletRecoveryStorageKeys.pendingIdHandoff(account),
    recoveredRoot: sliceWalletRecoveryStorageKeys.recoveredRoot(account)
  }
  // A recovery key's session is named by the passkey its accounts were
  // created with; a wallet's by its guardians and the one account it was
  // given, whether or not that account's creation is known.
  const sessionCredential =
    source.kind === "code" ? (origin?.credential ?? null) : null
  const loadSession = () =>
    loadSliceWalletRecoverySession({
      account,
      chainIds,
      credential: sessionCredential,
      guardianAddress,
      ...(sessionCredential === null ? { recoveryGuardians: guardians } : {}),
      storage
    })
  // A wallet that opens its recovery again by the account's address alone
  // takes the account's number from what it journaled the first time.
  if (source.kind !== "code" && origin === null) {
    try {
      accountIndex =
        loadSession()?.accounts.find(
          (candidate) =>
            candidate.account.toLowerCase() === account.toLowerCase()
        )?.accountIndex ?? accountIndex
    } catch {
      // Another recovery's session: every step that reads it says so.
    }
  }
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
        "invalidatedEpoch" | "phase" | "requests"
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

  /**
   * The journaled request as the chains that share a permission id run it,
   * its operations parsed back. Several only where chains hold the
   * guardians under different ids: operations of their own for each.
   */
  type StoredRequest = {
    chainIds: readonly number[]
    creation: SliceWalletReplayableUserOperation
    credential: SliceWalletRecoveryTemporaryCredential
    execution: SliceWalletReplayableUserOperation
    proposal: SliceWalletRecoverySessionRequest["proposal"]
  }
  const loadRequests = (): StoredRequest[] | null => {
    const checkpoint = loadCheckpoint()
    if (checkpoint?.requests === undefined || checkpoint.phase === "verified")
      return null
    return checkpoint.requests.map((request) => ({
      chainIds: request.chainIds,
      creation: parseSliceWalletReplayableUserOperation(request.creation),
      credential: checkpoint.temporaryCredential,
      execution: parseSliceWalletReplayableUserOperation(request.execution),
      proposal: request.proposal
    }))
  }
  const toSessionRequest = (
    request: Omit<StoredRequest, "credential">
  ): SliceWalletRecoverySessionRequest => ({
    chainIds: request.chainIds,
    creation: serializeSliceWalletReplayableUserOperation(request.creation),
    execution: serializeSliceWalletReplayableUserOperation(request.execution),
    proposal: request.proposal
  })
  const saveRequestSignatures = (stored: StoredRequest) => {
    const requests = loadRequests()
    if (requests === null)
      throw new Error("The recovery request was not saved.")
    updateCheckpoint({
      requests: requests.map((request) =>
        toSessionRequest(
          request.chainIds[0] === stored.chainIds[0] ? stored : request
        )
      )
    })
  }
  const forChain = (requests: readonly StoredRequest[], chainId: number) => {
    const request = requests.find((request) =>
      request.chainIds.includes(chainId)
    )
    if (request === undefined)
      throw new Error(`No recovery authorization for chain ${chainId}.`)
    return request
  }
  /** The chains a request covers: the ones the recovery runs on. */
  const coveredBy = (requests: readonly StoredRequest[]) =>
    chains.filter(({ chainId }) =>
      requests.some((request) => request.chainIds.includes(chainId))
    )
  /**
   * The chains the recovery ran on: its requests', or, once verified, the
   * ones its completion recorded.
   */
  const recoveryChains = () => {
    const requests = loadRequests()
    if (requests !== null) return coveredBy(requests)
    const verified = loadCheckpoint()?.verifiedChainIds
    return verified === undefined
      ? chains
      : chains.filter(({ chainId }) => verified.includes(chainId))
  }

  /**
   * Where these guardians stand on one chain, from its current state. A
   * chain that doesn't answer is its own answer: it never stops the others.
   */
  const readStanding = async (
    chain: SliceWalletRecoveryChain,
    requestKeys: readonly bigint[] = []
  ): Promise<
    SliceWalletRecoveryStanding | { error: string; kind: "unreadable" }
  > => {
    try {
      await chain.verify()
      return await readSliceWalletRecoveryContext({
        account,
        chain,
        createdWithRecovery,
        deployed: await chain.readDeployed(),
        expectedGuardians: guardians,
        factoryVersion,
        requestKeys
      })
    } catch (error) {
      return {
        error: error instanceof Error ? error.message : String(error),
        kind: "unreadable"
      }
    }
  }
  const leaveOut = (
    chain: SliceWalletRecoveryChain,
    reason: SliceWalletRecoveryLeftOutReason
  ): SliceWalletRecoveryLeftOutChain => {
    const authorization = chain.chainId === authorizationChain.chainId
    return {
      authorization,
      chainId: chain.chainId,
      chainName: chain.chain.name,
      note: describeSliceWalletRecoveryLeftOutChain({
        authorization,
        chainName: chain.chain.name,
        createdWithRecovery: (origin?.initConfig.length ?? 0) > 0,
        reason,
        subject
      }),
      reason
    }
  }

  /** Where the request stands on one chain, read from it. */
  const readRequestState = async (
    chain: SliceWalletRecoveryChain,
    stored: StoredRequest,
    blockTimestamp: bigint
  ): Promise<{
    proposal: SliceWalletRecoveryProposalState
    request: SliceWalletRecoveryRequestState
  }> => {
    const { proposal, sequence, configuration, active } =
      await readSliceWalletRecoveryRequestContext({
        account,
        chain,
        callData: stored.proposal.callData,
        nonce: BigInt(stored.proposal.nonce),
        permissionId: stored.proposal.permissionId
      })
    const creationSequence = splitKernelNonce(stored.creation.nonce).sequence
    const executionSequence = splitKernelNonce(stored.execution.nonce).sequence
    const configurationChanged =
      proposal.status !== "executed" &&
      (configuration.toLowerCase() !==
        configurationOf(stored.proposal.permissionId).toLowerCase() ||
        !active) &&
      (await chain.readDeployed())
    const request = ((): SliceWalletRecoveryRequestState => {
      if (proposal.status === "executed") return "executed"
      if (configurationChanged) return "cancelled"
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
  const readRequestStates = (requests: readonly StoredRequest[]) =>
    Promise.all(
      coveredBy(requests).map(async (chain) => {
        const block = await chain.publicClient.getBlock()
        return {
          blockTimestamp: block.timestamp,
          chain,
          ...(await readRequestState(
            chain,
            forChain(requests, chain.chainId),
            block.timestamp
          ))
        }
      })
    )

  /**
   * Sends each chain the request's operation, under the signature for its
   * permission id. Answers the chains it ran on with the block that holds
   * it, where the payer read one.
   */
  const sendOperations = async (
    requests: readonly StoredRequest[],
    phase: "creation" | "execution",
    lead: string
  ) => {
    const failed: SliceWalletRecoveryIncompleteChain[] = []
    const ran: SliceWalletRecoveryChainInclusion[] = []
    for (const chain of coveredBy(requests)) {
      const request = forChain(requests, chain.chainId)
      try {
        if (!(await chain.readDeployed())) {
          if (chain.payer.deploy === undefined || creation === null)
            throw new Error("Its payer can't deploy the account.")
          await chain.payer.deploy(creation)
        }
        const block = await chain.publicClient.getBlock()
        const state = await readRequestState(chain, request, block.timestamp)
        if (
          state.request === "executed" ||
          (phase === "creation" &&
            state.request !== "requested" &&
            state.request !== "cancelled" &&
            state.request !== "expired")
        )
          continue
        if (state.request === "cancelled" || state.request === "expired")
          throw new SliceWalletRecoveryCancelledError(state.request)
        const operation = request[phase]
        const nonce = await getKernelEntryPointNonce({
          account,
          client: chain.publicClient,
          key: operation.nonce >> 64n
        })
        if (nonce !== operation.nonce)
          throw new Error(
            "The recovery's authorization nonce changed; restart it."
          )
        const result = await chain.payer.submit(operation)
        if (!result.success)
          throw new Error("The recovery operation's calls reverted.")
        if (result.blockNumber !== undefined)
          ran.push({ blockNumber: result.blockNumber, chainId: chain.chainId })
      } catch (error) {
        failed.push({
          chainId: chain.chainId,
          chainName: chain.chain.name,
          status: "failed",
          error: error instanceof Error ? error.message : String(error)
        })
      }
    }
    if (failed.length !== 0)
      throw new SliceWalletRecoveryIncompleteError(lead, failed)
    return ran
  }

  /**
   * Deploys the account wherever a request runs and it has no code, from
   * the payer, so each of those chains' guardians can be read while they
   * approve. Done only once every one of them has it.
   */
  const deployEverywhere = async (requests: readonly StoredRequest[]) => {
    const missing = await Promise.all(
      coveredBy(requests).map(async (chain) => {
        if (await chain.readDeployed()) return null
        try {
          if (chain.payer.deploy === undefined || creation === null)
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
        "Recovery couldn’t set the account up on every network it runs on.",
        failed
      )
  }

  /** One of the request's operations, unsigned, with the hash its signers sign. */
  const toOperation = (
    userOperation: SliceWalletReplayableUserOperation,
    contextChainIds: readonly number[]
  ): SliceWalletReplayableOperation => {
    const unsigned = { ...userOperation, signature: "0x" as Hex }
    return {
      chainIds: contextChainIds,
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
  const signRequest = async (
    stored: StoredRequest,
    requests: readonly StoredRequest[]
  ): Promise<StoredRequest> => {
    // Browser storage is untrusted, including unsigned retry journals.
    // Rebuild both operations before the guardian key can sign either one,
    // for a permission that is these guardians' recovery and no other.
    const { permissionId } = stored.proposal
    const configuration = configurationOf(permissionId)
    const expected = getSliceWalletRecoveryRequestOperations({
      account,
      accountIndex,
      chainIds: stored.chainIds,
      configuration,
      factoryVersion,
      finalizer: guardianAddress,
      nonce: stored.creation.nonce,
      permissionId,
      replacement: {
        credentialIdHash: stored.credential.credentialIdHash,
        publicKey: stored.credential.credentialPublicKey,
        salt: stored.credential.rootSalt
      }
    })
    if (
      getSliceWalletReplayableOperationHash(stored.creation) !==
        expected.creation.hash ||
      getSliceWalletReplayableOperationHash(stored.execution) !==
        expected.execution.hash ||
      stored.proposal.callData.toLowerCase() !==
        expected.proposal.callData.toLowerCase() ||
      BigInt(stored.proposal.nonce) !== expected.proposal.nonce
    )
      throw new Error("The saved request isn't this account's recovery.")
    const creationOperation = isSigned(stored.creation)
      ? undefined
      : toOperation(stored.creation, stored.chainIds)
    const executionOperation = toOperation(stored.execution, stored.chainIds)
    if (creationOperation === undefined && isSigned(stored.execution))
      return stored
    let signatures: { creation?: Hex; execution: Hex }
    if (alone) {
      const signerSignature = async (
        operation: SliceWalletReplayableOperation
      ) => {
        const finalizationTypedData =
          getSliceWalletRecoveryFinalizationTypedData({
            configuration,
            replayable: true,
            signerModule,
            userOperationHash: operation.hash
          })
        return encodeSliceWalletRecoveryGuardianSignature({
          approvalTypedData: getSliceWalletRecoveryApprovalTypedData({
            configuration,
            operation: operation.userOperation,
            permissionId,
            signerModule
          }),
          approvals: [],
          finalization: {
            approval: await finalize(finalizationTypedData),
            guardian: guardianAddress
          },
          finalizationTypedData,
          ...(idOrigin === undefined ? {} : { idOrigin }),
          recoveryGuardians: guardians
        })
      }
      signatures = {
        ...(creationOperation === undefined
          ? {}
          : { creation: await signerSignature(creationOperation) }),
        execution: await signerSignature(executionOperation)
      }
    } else {
      if (approve === undefined)
        throw createSliceWalletRecoveryNotice(
          "This guardian can’t recover the account alone: the other guardians must approve."
        )
      // Approving guardians check the guardians on each chain the recovery
      // runs on: each needs the account before they're asked.
      await deployEverywhere(requests)
      signatures = await approve({
        finalize,
        operations: {
          ...(creationOperation === undefined
            ? {}
            : { creation: creationOperation }),
          execution: executionOperation
        },
        proposal: {
          callData: stored.proposal.callData,
          nonce: BigInt(stored.proposal.nonce)
        },
        request: {
          account,
          accountIndex,
          chainIds: stored.chainIds,
          scopeChainIds: coveredBy(requests).map(({ chainId }) => chainId),
          configuration,
          factoryVersion,
          finalizer: guardianAddress,
          permissionId,
          recoveryGuardians: guardians,
          replacement: {
            credentialIdHash: stored.credential.credentialIdHash,
            publicKey: stored.credential.credentialPublicKey,
            salt: stored.credential.rootSalt
          }
        }
      })
      if (creationOperation !== undefined && signatures.creation === undefined)
        throw new Error("The guardians’ approvals didn’t cover the proposal.")
    }
    const signed: StoredRequest = {
      ...stored,
      creation:
        creationOperation === undefined || signatures.creation === undefined
          ? stored.creation
          : attachSliceWalletRecoverySignature({
              signerSignature: signatures.creation,
              userOperation: creationOperation.userOperation
            }),
      execution: attachSliceWalletRecoverySignature({
        signerSignature: signatures.execution,
        userOperation: executionOperation.userOperation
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

  /**
   * Signs what's unsigned, then records the proposal on every chain the
   * recovery runs on.
   */
  const sendRequest = async (
    requests: readonly StoredRequest[]
  ): Promise<SliceWalletPendingRecovery> => {
    const signed: StoredRequest[] = []
    for (const request of requests)
      signed.push(await signRequest(request, requests))
    await sendOperations(
      signed,
      "creation",
      "Recovery hasn’t started on every network."
    )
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

  /**
   * The requests that bring `targets` into the recovery, beside the ones it
   * already has: one for each permission id among them. Chains that hold
   * the same id share a nonce key unused on all of them, and so the same two
   * operations and approvals; another id (another generation of the
   * guardians' permission) takes a key and operations of its own. A chain
   * joins a request of its id that is already there, when that request's
   * key is unused on it: the request's signatures name no chain. Every key
   * is chosen before the replacement passkey is asked for.
   */
  const coverChains = async ({
    existing,
    getReplacement,
    requestKeys,
    targets
  }: {
    existing: readonly Omit<StoredRequest, "credential">[]
    /**
     * The passkey the recovery installs, asked for only once every new
     * request has its nonce key: none is created for a recovery that can't
     * be prepared.
     */
    getReplacement: () => Promise<SliceWalletRecoveryReplacement>
    requestKeys: readonly bigint[]
    targets: readonly {
      chain: SliceWalletRecoveryChain
      standing: Extract<SliceWalletRecoveryStanding, { kind: "recoverable" }>
    }[]
  }) => {
    const requests = existing.map((request) => ({ ...request }))
    const planned: {
      chainIds: number[]
      nonce: bigint
      permissionId: Hex
    }[] = []
    const byPermission = new Map<string, typeof targets>()
    for (const target of targets) {
      const id = target.standing.permissionId.toLowerCase()
      byPermission.set(id, [...(byPermission.get(id) ?? []), target])
    }
    for (const group of byPermission.values()) {
      const [first] = group
      if (first === undefined) continue
      const { permissionId } = first.standing
      const known = requests.find(
        (request) =>
          request.proposal.permissionId.toLowerCase() ===
          permissionId.toLowerCase()
      )
      let nonce: bigint
      let joining = group
      if (known === undefined) {
        const requestKey = selectSliceWalletRecoveryRequestKey({
          candidates: requestKeys,
          chains: group.map(({ standing }) => standing)
        })
        if (requestKey === null)
          throw createSliceWalletRecoveryNotice(
            "Recovery couldn’t pick a new request number. Try again."
          )
        nonce =
          getSliceWalletRecoveryNonceKey({ permissionId, requestKey }) << 64n
      } else {
        // The id's request has its key already: only chains where that key
        // is unused can run its operations.
        nonce = known.creation.nonce
        const sequences = await Promise.all(
          group.map(({ chain }) =>
            getKernelEntryPointNonce({
              account,
              client: chain.publicClient,
              key: nonce >> 64n
            })
          )
        )
        joining = group.filter((_target, index) => sequences[index] === nonce)
      }
      const chainIds = joining.map(({ chain }) => chain.chainId)
      if (known === undefined) planned.push({ chainIds, nonce, permissionId })
      else
        requests[requests.indexOf(known)] = {
          ...known,
          chainIds: [...known.chainIds, ...chainIds]
        }
    }
    if (planned.length === 0) return requests
    const replacement = await getReplacement()
    for (const { chainIds, nonce, permissionId } of planned) {
      const request = getSliceWalletRecoveryRequestOperations({
        account,
        accountIndex,
        chainIds,
        configuration: configurationOf(permissionId),
        factoryVersion,
        finalizer: guardianAddress,
        nonce,
        permissionId,
        replacement
      })
      requests.push({
        chainIds,
        creation: request.creation.userOperation,
        execution: request.execution.userOperation,
        proposal: {
          callData: request.proposal.callData,
          nonce: request.proposal.nonce.toString(),
          permissionId
        }
      })
    }
    return requests
  }

  /** The chains among `candidates` these guardians recover the account on. */
  const readTargets = async (
    candidates: readonly SliceWalletRecoveryChain[],
    requestKeys: readonly bigint[]
  ) => {
    const standings = await Promise.all(
      candidates.map((chain) => readStanding(chain, requestKeys))
    )
    return {
      leftOut: candidates.flatMap((chain, index) => {
        const standing = standings[index]
        return standing === undefined || standing.kind === "recoverable"
          ? []
          : [leaveOut(chain, standing.kind)]
      }),
      targets: candidates.flatMap((chain, index) => {
        const standing = standings[index]
        return standing?.kind === "recoverable" ? [{ chain, standing }] : []
      })
    }
  }

  /**
   * How a wallet's account was created is known to this page alone, from a
   * lookup, where a recovery key carries it in its backup. So a wallet's
   * recovery sets the account up wherever it runs before it journals
   * anything: a later visit, which opens it by the account's address, finds
   * it deployed on every chain of its requests. Deploying it changes
   * nothing about it: anyone may, and it starts as it was created.
   */
  const deployForWallet = async (
    targets: readonly {
      chain: SliceWalletRecoveryChain
      standing: Extract<SliceWalletRecoveryStanding, { kind: "recoverable" }>
    }[]
  ) => {
    if (source.kind === "code") return
    const failed: SliceWalletRecoveryIncompleteChain[] = []
    for (const { chain, standing } of targets) {
      if (standing.deployed) continue
      try {
        if (chain.payer.deploy === undefined || creation === null)
          throw new Error("Its payer can't deploy the account.")
        await chain.payer.deploy(creation)
      } catch (error) {
        // Someone else's deployment of the same creation counts.
        if (await chain.readDeployed().catch(() => false)) continue
        failed.push({
          chainId: chain.chainId,
          chainName: chain.chain.name,
          error: error instanceof Error ? error.message : String(error),
          status: "undeployed"
        })
      }
    }
    if (failed.length > 0)
      throw new SliceWalletRecoveryIncompleteError(
        "Recovery couldn’t set the account up on every network it runs on.",
        failed
      )
  }

  /**
   * Prepares the recovery from live state, replaying no history: one
   * request for the chains these guardians recover the account on, more
   * only where they hold it under another id. A chain
   * they don't recover it on, or that doesn't answer, is left out.
   */
  const startRequest = async (): Promise<SliceWalletPendingRecovery> => {
    if (!alone && approve === undefined)
      throw createSliceWalletRecoveryNotice(
        "This guardian can’t recover the account alone: the other guardians must approve."
      )
    // Current RPC state is authority. Histories need not coincide: the
    // request takes a nonce key no chain has used, read with the rest.
    const requestKeys = drawSliceWalletRecoveryRequestKeys()
    const { leftOut, targets } = await readTargets(chains, requestKeys)
    // Recoverable nowhere: nothing is sent, no passkey created.
    if (targets.length === 0)
      throw createSliceWalletRecoveryNotice(
        `This account can’t be recovered with ${subject}. ${leftOut
          .map(({ note }) => note)
          .join(" ")}`
      )
    // Every chain's payer is checked first, so no passkey is created for a
    // recovery that can't be paid for: a deployment where the account has
    // no code, then the proposal.
    for (const { chain, standing } of targets)
      await chain.assertFunded(standing.deployed ? 1 : 2)
    await deployForWallet(targets)
    let credential: SliceWalletRecoveryTemporaryCredential | undefined
    const requests = await coverChains({
      existing: [],
      getReplacement: async () => {
        const created = await createReplacementCredential({
          account,
          accountIndex
        })
        credential = {
          credentialId: created.id,
          credentialIdHash: getSliceWalletCredentialIdHash(created.id),
          credentialPublicKey: created.publicKey,
          rootSalt: createSliceWalletRootSalt()
        }
        return {
          credentialIdHash: credential.credentialIdHash,
          publicKey: credential.credentialPublicKey,
          salt: credential.rootSalt
        }
      },
      requestKeys,
      targets
    })
    if (credential === undefined)
      throw new Error("The recovery's passkey was not created.")
    // Journaled before anyone signs: a retry asks for the same hashes.
    checkpointSliceWalletRecoveryRequest({
      account,
      accountIndex,
      credential,
      requests: requests.map(toSessionRequest),
      session:
        loadSession() ??
        ({
          accounts: [],
          chainIds,
          ...(sessionCredential === null
            ? { recoveryGuardians: guardians }
            : {
                credentialIdHash: sessionCredential.credentialIdHash,
                credentialPublicKey: sessionCredential.publicKey
              }),
          guardianAddress,
          idCredential: null,
          ...sessionSigner
        } satisfies SliceWalletRecoverySession),
      storage
    })
    const stored = loadRequests()
    if (stored === null) throw new Error("The recovery request was not saved.")
    return sendRequest(stored)
  }

  /**
   * Until the recovery has started on every chain it runs on, each retry
   * reads the chains it was left out of again: one that answers now, and
   * where these guardians recover the account, comes in. Guardians who
   * approve a request approve its chains as their link names them, so a
   * request that still collects approvals takes no new chain.
   */
  const includeLeftOut = async (
    stored: readonly StoredRequest[]
  ): Promise<readonly StoredRequest[]> => {
    const covered = coveredBy(stored)
    const others = chains.filter((chain) => !covered.includes(chain))
    const [first] = stored
    if (
      others.length === 0 ||
      first === undefined ||
      loadCheckpoint()?.phase !== "requested" ||
      (!alone &&
        stored.some(
          (request) =>
            !isSigned(request.creation) || !isSigned(request.execution)
        ))
    )
      return stored
    const requestKeys = drawSliceWalletRecoveryRequestKeys()
    const { targets } = await readTargets(others, requestKeys)
    if (targets.length === 0) return stored
    for (const { chain, standing } of targets)
      await chain.assertFunded(standing.deployed ? 1 : 2)
    await deployForWallet(targets)
    const requests = await coverChains({
      existing: stored,
      getReplacement: async () => ({
        credentialIdHash: first.credential.credentialIdHash,
        publicKey: first.credential.credentialPublicKey,
        salt: first.credential.rootSalt
      }),
      requestKeys,
      targets
    })
    updateCheckpoint({ requests: requests.map(toSessionRequest) })
    return loadRequests() ?? stored
  }

  const readAuthorizationEpoch = () =>
    authorizations.readEpoch(authorizationChain.publicClient, account)
  /** The root on each chain the recovery ran on: the ones it verifies. */
  const readRoots = (owners: readonly Address[]) =>
    Promise.all(recoveryChains().map((chain) => chain.readRoot(owners)))
  /**
   * The authorization chain, once the recovery made its passkey the root
   * there: Slice ID checks sign-ins on it, and every app is signed out on
   * it. A recovery that was left out of it can't do either.
   */
  const requireAuthorizationChain = () => {
    if (!recoveryChains().includes(authorizationChain))
      throw createSliceWalletRecoveryNotice(
        `This recovery didn’t run on ${authorizationChain.chain.name}, where Slice ID checks sign-ins, so the new passkey can’t be used with Slice ID yet. Recover the account on ${authorizationChain.chain.name} to finish.`
      )
    return authorizationChain
  }
  /** The guardians' permission as the authorization chain holds it. */
  const authorizationPermissionId = () =>
    (loadRequests() ?? []).find((request) =>
      request.chainIds.includes(authorizationChain.chainId)
    )?.proposal.permissionId ?? creationPermissionId
  const verifyRoot = (publicKey: Hex) =>
    verifySliceWalletRecoveredRoot({ publicKey, readRoots })
  /**
   * The recovered passkey's account on `chain`. Its root's install hash is
   * the one the recovery installed, the passkey alone under its salt:
   * signing reads nothing before the passkey's prompt.
   */
  const createRecoveredRootAccount = (
    chain: SliceWalletRecoveryChain,
    recoveredRoot: SliceWalletRecoveredRoot
  ) =>
    createSliceWalletRegisteredKernelAccount({
      address: account,
      chainId: chain.chainId,
      client: chain.publicClient,
      credential: {
        credentialIdHash: getSliceWalletCredentialIdHash(
          recoveredRoot.credentialId
        ),
        publicKey: recoveredRoot.credentialPublicKey
      },
      factoryVersion,
      rootSigner: createSliceWalletLocalRootSigner({
        chainId: chain.chainId,
        client: chain.publicClient,
        factoryVersion,
        publicKey: recoveredRoot.credentialPublicKey,
        rootInstallHash: getSliceWalletRootInstallHash({
          owners: [{ publicKey: recoveredRoot.credentialPublicKey }],
          salt: recoveredRoot.rootSalt
        }),
        sign: signOwner(recoveredRoot.credentialId)
      })
    })
  /**
   * The recovered owner's approval of a replayable operation, Kernel's
   * `hash` of it, under the root's `installHash`: both of its keys, in one
   * prompt of its passkey.
   */
  const signWithRecoveredRoot = async (
    recoveredRoot: SliceWalletRecoveredRoot,
    {
      hash,
      installHash,
      userOperation
    }: {
      hash: Hex
      installHash: Hex
      userOperation: { callData: Hex; nonce: bigint; sender: Address }
    }
  ) => {
    const publicKey = recoveredRoot.credentialPublicKey
    const challenge = getSliceWalletCompositeKeyDigest({
      hash: getSliceWalletRootApprovalHash({
        chainId: authorizationChain.chainId,
        hash,
        installHash,
        nonce: userOperation.nonce,
        validator: resolveSliceWalletDeployment({
          chainId: authorizationChain.chainId,
          factoryVersion
        }).rootValidator
      })
    })
    return encodeSliceWalletRootApproval({
      ...(await signOwner(recoveredRoot.credentialId)(challenge)),
      challenge,
      publicKey
    })
  }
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
      chainIds: recoveryChains().map(({ chainId }) => chainId),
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
        requireAuthorizationChain(),
        recoveredRoot
      )
      await retryExpiredRegistryChallenge(() =>
        register({
          account,
          accountIndex: origin === null ? null : accountIndex,
          chainId: authorizationChain.chainId,
          credential: {
            id: recoveredRoot.credentialId,
            publicKey: recoveredRoot.credentialPublicKey
          },
          factoryVersion,
          recoveryGuardians,
          recoveryPermissionId: authorizationPermissionId(),
          rootSalt: recoveredRoot.rootSalt,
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
      let stored = loadRequests()
      const pending = loadPending()
      if (stored === null || pending === null)
        throw new Error("No local recovery proposal exists.")
      const replacement = {
        credentialIdHash: getSliceWalletCredentialIdHash(pending.credentialId),
        publicKey: pending.credentialPublicKey,
        salt: pending.rootSalt
      }
      await assertSliceWalletRecoveryProposalCallData({
        encodeCalls: async (calls) => encodeKernelCalls(calls),
        proposedCallData: stored[0]?.proposal.callData ?? "0x",
        rotationCalls: rotationCalls(replacement)
      })
      // Check every proposal before sending. Inclusion can still be partial;
      // the journal resumes only the chains that have not executed.
      const states = await readRequestStates(stored)
      const reason = cancelledReason(states)
      if (reason !== null) throw new SliceWalletRecoveryCancelledError(reason)
      for (const { chain, request } of states)
        if (request !== "executable" && request !== "executed")
          throw new Error(
            `The recovery proposal on ${chain.chain.name} is not executable yet or has expired.`
          )
      let executed: readonly SliceWalletRecoveryChainInclusion[] = []
      if (states.some(({ request }) => request !== "executed")) {
        const signed: StoredRequest[] = []
        for (const request of stored)
          signed.push(await signRequest(request, stored))
        stored = signed
        executed = await sendOperations(
          stored,
          "execution",
          "Recovery hasn’t finished on every network."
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
          credentialPublicKey: pending.credentialPublicKey,
          rootSalt: pending.rootSalt
        } satisfies SliceWalletRecoveredRoot)
      )
      updateCheckpoint({ phase: "rotation_executed" })
      return executed
    },
    factoryVersion,
    getSignedExecutions: () =>
      (loadRequests() ?? []).flatMap((request) =>
        isSigned(request.execution)
          ? [{ chainIds: request.chainIds, userOperation: request.execution }]
          : []
      ),
    getStatus: async () => {
      const stored = loadRequests()
      const pending = loadPending()
      const recoveredRoot = loadRecoveredRoot()
      const verifiedChainIds = loadCheckpoint()?.verifiedChainIds
      const replacementKey =
        recoveredRoot?.credentialPublicKey ??
        pending?.credentialPublicKey ??
        loadCheckpoint()?.verifiedRootPublicKey
      // The chains the recovery runs on: its requests', or the ones a
      // verified one ran on. Before any request, each chain's standing
      // tells; a chain outside them is read for why it is left out.
      const ran =
        stored !== null
          ? coveredBy(stored)
          : verifiedChainIds === undefined
            ? null
            : chains.filter(({ chainId }) => verifiedChainIds.includes(chainId))
      const standings = await Promise.all(
        chains.map((chain) =>
          ran?.includes(chain) ? null : readStanding(chain)
        )
      )
      const leftOut = chains.flatMap((chain, index) => {
        const standing = standings[index]
        if (standing === null || standing === undefined) return []
        if (standing.kind !== "recoverable")
          return [leaveOut(chain, standing.kind)]
        return ran === null ? [] : [leaveOut(chain, "not-included")]
      })
      const read = await Promise.all(
        chains.flatMap((chain, index) => {
          const standing = standings[index]
          if (leftOut.some(({ chainId }) => chainId === chain.chainId))
            return []
          const request =
            stored === null || standing !== null
              ? null
              : forChain(stored, chain.chainId)
          return [
            (async () => {
              const [deployed, block, balance, funding] = await Promise.all([
                chain.readDeployed(),
                chain.publicClient.getBlock(),
                chain.publicClient.getBalance({ address: payer.address }),
                chain.getFunding()
              ])
              const [config, recovered, state] = await Promise.all([
                // A request names the permission to read; before one, a
                // recoverable chain holds the standard timelock.
                request === null || !deployed
                  ? standardConfig
                  : getRecoveryConfig({
                      account,
                      client: chain.publicClient,
                      permissionId: request.proposal.permissionId
                    }),
                replacementKey === undefined || !deployed
                  ? false
                  : verifySliceWalletRecoveredRoot({
                      publicKey: replacementKey,
                      readRoots: async (owners) => [
                        await chain.readRoot(owners)
                      ]
                    }),
                request === null
                  ? null
                  : readRequestState(chain, request, block.timestamp)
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
            })()
          ]
        })
      )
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
          config,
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
        readRoots,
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
          initialized:
            chainStatuses.length > 0 &&
            chainStatuses.every(({ config }) => config.initialized)
        },
        guardianAddress,
        leftOut,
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
          requireAuthorizationChain(),
          recoveredRoot
        )
        // A new root: a new salt, which Slice ID keeps with the passkey: with
        // it, the install hash the handover installs, which its approvals
        // bind.
        const rootSalt = createSliceWalletRootSalt()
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
            recoveryPermissionId: authorizationPermissionId(),
            rootSalt,
            signMessage: (message) => currentRoot.signMessage({ message }),
            window: handoff.window
          })
        )
        savePendingHandoff({
          account,
          credentialId: registered.credentialId,
          credentialIdHash: registered.registry.credentialIdHash,
          credentialPublicKey: registered.registry.publicKey,
          phase: "registered",
          rootSalt
        })
      }
      if (pendingHandoff === null)
        throw new Error("The Slice ID handoff was not saved.")
      const idCredential = {
        credentialIdHash: pendingHandoff.credentialIdHash,
        publicKey: pendingHandoff.credentialPublicKey,
        salt: pendingHandoff.rootSalt
      }
      // The Slice ID passkey proves it signs through its own ceremony, on
      // the wallet chain, where Slice ID signs operations, or on the
      // authorization chain when the recovery was left out of that one.
      const proofChain = recoveryChains().includes(walletChain)
        ? walletChain
        : requireAuthorizationChain()
      if (pendingHandoff.phase === "registered") {
        let record = pendingHandoff
        await resumeSliceWalletRecoveryHandoff({
          account,
          callData: encodeKernelCalls(rotationCalls(idCredential)),
          chains: recoveryChains(),
          onInclusion: (chainId, blockNumber) => {
            if (chainId !== proofChain.chainId) return
            record = {
              ...record,
              proofReceipt: { chainId, blockNumber: Number(blockNumber) }
            }
            savePendingHandoff(record)
          },
          publicKey: idCredential.publicKey,
          recoveredPublicKey: recoveredRoot.credentialPublicKey,
          rotations: record.rotations,
          save: (rotations) => {
            record = { ...record, rotations }
            savePendingHandoff(record)
          },
          sign: (operation) => signWithRecoveredRoot(recoveredRoot, operation)
        })
        if (!(await verifyRoot(idCredential.publicKey)))
          throw new Error("The Slice ID root handoff is not yet confirmed.")
        savePendingHandoff({ ...record, phase: "rotated" })
      }
      const idRoot = await createSliceWalletCeremonyKernelAccount({
        address: account,
        ...(pendingHandoff.proofReceipt?.chainId !== proofChain.chainId
          ? {}
          : { afterBlock: pendingHandoff.proofReceipt.blockNumber }),
        ceremonyBroker: handoff.ceremonyBroker,
        ceremonyMode,
        chainId: proofChain.chainId,
        client: proofChain.publicClient,
        credential: idCredential,
        document: handoff.document,
        factoryVersion,
        window: handoff.window
      })
      await proofChain.assertFunded()
      await proofChain.submit(
        await buildRecoveryUserOperation({
          account: idRoot,
          calls: [buildRecoveryNoOpCall()],
          chainId: proofChain.chainId,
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
        requireAuthorizationChain(),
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
      const saved = loadRequests()
      if (saved === null) return startRequest()
      const stored = await includeLeftOut(saved)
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
