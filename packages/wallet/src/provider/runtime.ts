import {
  type Address,
  bytesToHex,
  createPublicClient,
  type Hex,
  http,
  isAddressEqual,
  type SignableMessage
} from "viem"
import {
  createBundlerClient,
  type SmartAccount
} from "viem/account-abstraction"
import { createSliceWalletRegistryClient } from "../browserRegistry"
import {
  connectSliceWalletAccount,
  prewarmSliceWalletAccount,
  requestSliceWalletCeremonyExtension
} from "../ceremony/accountClient"
import { createAccountSurfaceCache } from "../ceremony/accountSurface"
import { createSliceWalletCeremonyBroker } from "../ceremony/broker"
import { authorizeSliceWalletSessions } from "../ceremony/client"
import { parseSliceWalletFrameSession } from "../ceremony/protocol"
import { createSliceWalletCeremonyKernelAccount } from "../ceremony/rootAccountClient"
import { readSliceWalletManagementOfferAuthorization } from "../ceremony/rootSignerClient"
import { createRootSurfaceCache } from "../ceremony/rootSurface"
import { isSliceWalletExecutionKeyRemovedError } from "../execution/utils/slicePermissionErrors"
import { acquireSignerFrame } from "../frame/client"
import { signSliceWalletGrantRevocationProofs } from "../frame/grantRevocationProofs"
import { createSliceWalletPermissionAccount } from "../permissionAccount"
import {
  assertSliceWalletAuthorityDeployment,
  buildSliceWalletPermissionRevocationCalls,
  getSliceWalletChainManifest,
  getSliceWalletP256SignerId,
  isSameSliceWalletRecoveryGuardians,
  type SliceWalletFrameSession,
  type SliceWalletPermissionAuthorization,
  type WalletCall,
  type WalletPolicyDescriptor
} from "../protocol/index"
import {
  resolveSliceWalletDeploymentProfileId,
  SliceWalletDeploymentProfileError
} from "../protocol/kernel"
import {
  assertWalletCallsMatchPolicy,
  deserializeWalletPolicyDescriptor,
  getWalletPermissionId,
  getWalletPermissionValidAfter,
  getWalletPolicyHash,
  serializeWalletPolicyDescriptor
} from "../protocol/policy"
import { SliceWalletRegistryRequestError } from "../registry"
import type {
  SliceWalletCeremonyBroker,
  SliceWalletCeremonyExtensionInput,
  SliceWalletExtensionRoute,
  SliceWalletGenericPermission,
  SliceWalletPendingCeremony,
  SliceWalletPermissionGrant,
  SliceWalletProviderValue,
  SliceWalletRegistryCredential,
  SliceWalletRegistryCredentialLookup,
  SliceWalletRootSurfaceCache,
  SliceWalletSignerFrameClient
} from "../types"
import type { SliceWalletRequestPaymasterService } from "../types/bundler"
import type {
  SliceWalletProviderChainConfig,
  SliceWalletProviderConfig,
  StoredGenericGrant,
  StoredGenericGrantRotation
} from "../types/providerInternal"
import { createSliceWalletAccountBundler } from "./accountBundler"
import {
  assertSliceWalletDeployedCredentialIdentity,
  assertSliceWalletRegistryAccountIdentity,
  readSliceWalletCredentialOwnership
} from "./accountIdentity"
import { createSliceWalletCallTracker } from "./callTracker"
import {
  invalidProviderRequest,
  SliceWalletGrantRevocationUnconfirmedError,
  SliceWalletProviderRpcError,
  unauthorizedProviderRequest
} from "./errors"
import { revokeSliceWalletGrantState } from "./grantRevocation"
import { getSliceWalletGrantLimits } from "./protocol"
import { forwardSliceWalletRpc, forwardSliceWalletRpcThrough } from "./rpc"
import {
  clearStoredSliceWalletAccount,
  clearStoredSliceWalletGrant,
  clearStoredSliceWalletGrantRotation,
  readStoredSliceWalletAccount,
  readStoredSliceWalletCall,
  readStoredSliceWalletGrant,
  readStoredSliceWalletGrantRotation,
  storedSliceWalletGrantsMatch,
  writeStoredSliceWalletAccount,
  writeStoredSliceWalletGrant,
  writeStoredSliceWalletGrantRotation
} from "./storage"
import { sendAgainOnUsedNonce } from "./usedNonceResend"

type RootAccount = Awaited<
  ReturnType<typeof createSliceWalletCeremonyKernelAccount>
>

type ActiveWallet = {
  credential: SliceWalletRegistryCredentialLookup
  rootAccount: RootAccount
}

/** Runs a failed replacement's cleanup, keeping both errors if it fails too. */
const cleanUpFailedReplacement = async <Failure>(
  error: Failure,
  cleanup: () => Promise<void>
) => {
  try {
    await cleanup()
  } catch (cleanupError) {
    throw new AggregateError(
      [
        error instanceof Error
          ? error
          : new Error("Wallet permission replacement failed."),
        cleanupError instanceof Error
          ? cleanupError
          : new Error("Pending wallet permission cleanup failed.")
      ],
      "Wallet permission replacement and pending-key cleanup both failed."
    )
  }
}

/**
 * Replaces this browser's grant: authorizes the new one (it installs itself
 * on first use), journals it, revokes the previous one, then commits the new
 * one. Declining any step before the commit abandons the replacement and
 * leaves the previous grant as it was. A failure after the revocation, or a
 * revocation whose outcome is unknown, keeps the journal for the next request.
 */
export const executeSliceWalletGenericGrantReplacement = async <
  Authorization,
  Result
>({
  abandonPrepared,
  authorize,
  commit,
  disablePredecessor,
  discardPending,
  persistPrepared
}: {
  abandonPrepared: () => Promise<void>
  authorize: () => Promise<Authorization>
  commit: (authorization: Authorization) => Promise<Result>
  disablePredecessor: () => Promise<void>
  discardPending: () => Promise<void>
  persistPrepared: (authorization: Authorization) => Promise<void>
}) => {
  let prepared = false
  let disabled = false
  try {
    const authorization = await authorize()
    await persistPrepared(authorization)
    prepared = true
    await disablePredecessor()
    disabled = true
    return await commit(authorization)
  } catch (error) {
    if (disabled || error instanceof SliceWalletGrantRevocationUnconfirmedError)
      throw error
    await cleanUpFailedReplacement(
      error,
      prepared ? abandonPrepared : discardPending
    )
    throw error
  }
}

const genericGrantRotationPhaseOrder: Record<
  StoredGenericGrantRotation["phase"],
  number
> = {
  prepared: 0,
  "predecessor-disabled": 1,
  "frame-committed": 2,
  "active-grant-committed": 3
}

export const resumeSliceWalletGenericGrantReplacement = async ({
  abandonPrepared,
  clearJournal,
  disablePredecessor,
  ensureFrameCommitted,
  initialRotation,
  persistActiveGrant,
  setPhase,
  verifyFinalized
}: {
  abandonPrepared: (rotation: StoredGenericGrantRotation) => Promise<void>
  clearJournal: (rotation: StoredGenericGrantRotation) => Promise<void>
  disablePredecessor: (rotation: StoredGenericGrantRotation) => Promise<void>
  ensureFrameCommitted: (rotation: StoredGenericGrantRotation) => Promise<void>
  initialRotation: StoredGenericGrantRotation
  persistActiveGrant: (rotation: StoredGenericGrantRotation) => Promise<void>
  setPhase: (
    rotation: StoredGenericGrantRotation,
    phase: StoredGenericGrantRotation["phase"]
  ) => Promise<StoredGenericGrantRotation>
  verifyFinalized: (rotation: StoredGenericGrantRotation) => Promise<void>
}) => {
  let rotation = initialRotation
  if (
    genericGrantRotationPhaseOrder[rotation.phase] <
    genericGrantRotationPhaseOrder["predecessor-disabled"]
  ) {
    try {
      await disablePredecessor(rotation)
    } catch (error) {
      // Nothing is irreversible yet: a declined revocation drops the
      // replacement and leaves the previous grant as it was.
      if (error instanceof SliceWalletGrantRevocationUnconfirmedError)
        throw error
      await cleanUpFailedReplacement(error, () => abandonPrepared(rotation))
      throw error
    }
    rotation = await setPhase(rotation, "predecessor-disabled")
  }
  await ensureFrameCommitted(rotation)
  if (
    genericGrantRotationPhaseOrder[rotation.phase] <
    genericGrantRotationPhaseOrder["frame-committed"]
  ) {
    rotation = await setPhase(rotation, "frame-committed")
  }
  await persistActiveGrant(rotation)
  if (
    genericGrantRotationPhaseOrder[rotation.phase] <
    genericGrantRotationPhaseOrder["active-grant-committed"]
  ) {
    rotation = await setPhase(rotation, "active-grant-committed")
  }
  await verifyFinalized(rotation)
  await clearJournal(rotation)
  return rotation
}

type SliceWalletChainRuntimeConfig = Omit<
  SliceWalletProviderConfig,
  "chains" | "defaultChainId"
> &
  SliceWalletProviderChainConfig & {
    ceremonyBroker: SliceWalletCeremonyBroker
    getAccountGeneration: () => number
    getConnectSignal?: () => AbortSignal
    /** Only the active chain keeps a hidden root dialog between requests. */
    isActiveChain?: () => boolean
  }

const getBrowserDependencies = (
  config: Pick<SliceWalletProviderConfig, "document" | "storage" | "window">
) => {
  const browserWindow = config.window ?? globalThis.window
  const browserDocument = config.document ?? globalThis.document
  if (browserWindow === undefined || browserDocument === undefined) {
    throw new Error("Slice Wallet provider requires a browser environment.")
  }
  let storage: Storage | null = config.storage ?? null
  if (config.storage === undefined) {
    try {
      storage = browserWindow.localStorage
    } catch {
      storage = null
    }
  }
  return { browserDocument, browserWindow, storage }
}

const getExtensionRoute = (
  config: Pick<SliceWalletProviderConfig, "origin">,
  window: Window
): SliceWalletExtensionRoute | undefined => {
  if (
    config.origin === undefined ||
    window.location?.protocol !== "chrome-extension:"
  ) {
    return undefined
  }
  return {
    channel: "chromium-extension",
    id: window.crypto.randomUUID(),
    origin: config.origin,
    version: 1
  }
}

const toFrameSession = (grant: StoredGenericGrant): SliceWalletFrameSession => {
  const policy = deserializeWalletPolicyDescriptor(grant.policy)
  if (
    getWalletPermissionId(policy, grant.signerId).toLowerCase() !==
      grant.permissionId.toLowerCase() ||
    getSliceWalletP256SignerId(grant.publicKey).toLowerCase() !==
      grant.signerId.toLowerCase()
  ) {
    throw new Error("Stored wallet grant does not match its signer or policy.")
  }
  return {
    account: grant.account,
    chainId: grant.chainId,
    expiresAt: grant.expiresAt,
    grantKind: "generic",
    permissionId: grant.permissionId,
    policy,
    publicKey: grant.publicKey,
    signerId: grant.signerId
  }
}

const toPublicGrant = (
  grant: StoredGenericGrant
): SliceWalletPermissionGrant => ({
  account: grant.account,
  chainId: grant.chainId,
  createdAt: grant.createdAt,
  expiresAt: grant.expiresAt,
  permissionId: grant.permissionId,
  permissions: grant.permissions,
  ...getSliceWalletGrantLimits(
    grant.permissions,
    deserializeWalletPolicyDescriptor(grant.policy)
  ),
  version: "1"
})

const sessionMatchesGrant = (
  session: SliceWalletFrameSession,
  grant: StoredGenericGrant
) =>
  session.grantKind === "generic" &&
  session.chainId === grant.chainId &&
  isAddressEqual(session.account, grant.account) &&
  session.expiresAt === grant.expiresAt &&
  session.permissionId.toLowerCase() === grant.permissionId.toLowerCase() &&
  session.publicKey.toLowerCase() === grant.publicKey.toLowerCase() &&
  session.signerId.toLowerCase() === grant.signerId.toLowerCase() &&
  getWalletPolicyHash(session.policy) ===
    getWalletPolicyHash(deserializeWalletPolicyDescriptor(grant.policy))

const createSliceWalletChainRuntime = (
  config: SliceWalletChainRuntimeConfig,
  dependencies: {
    acquireFrame?: typeof acquireSignerFrame
    connectAccount?: typeof connectSliceWalletAccount
    createRootSurface?: () => SliceWalletRootSurfaceCache
  } = {}
) => {
  if (config.requireAdmittedChain === true) {
    getSliceWalletChainManifest(config.chain.id)
  }
  const { browserDocument, browserWindow, storage } =
    getBrowserDependencies(config)
  const fetchImpl = config.fetch ?? fetch
  // The app's own transport when it hands one (wagmi's), else the RPC URL.
  const publicClient = createPublicClient({
    chain: config.chain,
    transport:
      config.rpcTransport ?? http(config.rpcUrl, { fetchFn: fetchImpl })
  })
  const receiptClient = createBundlerClient({
    chain: config.chain,
    client: publicClient,
    transport: http(config.bundlerUrl, { fetchFn: fetchImpl })
  })
  let activeWallet: ActiveWallet | null = null
  // The store-management key offered with a root operation in flight, by
  // the operation's lowercased call data.
  const managementOffers = new Map<string, SliceWalletFrameSession>()
  let hydrationPromise: Promise<ActiveWallet | null> | null = null
  let framePromise: Promise<SliceWalletSignerFrameClient> | null = null
  let destroyed = false
  const surfaceCache = createAccountSurfaceCache()
  const rootSurface = (
    dependencies.createRootSurface ?? createRootSurfaceCache
  )()

  const rootSurfaceInput = (account: Address) => ({
    account,
    brokerAvailable: config.ceremonyBroker !== undefined,
    chainId: config.chain.id,
    document: browserDocument,
    ...(config.ceremonyMode === undefined ? {} : { mode: config.ceremonyMode }),
    window: browserWindow
  })
  /**
   * Keeps one hidden root dialog for the current wallet, on the active chain
   * only, so its next root request just activates it.
   */
  const keepRootSurface = () => {
    if (destroyed || activeWallet === null) return
    if (config.isActiveChain?.() === false) {
      rootSurface.destroy()
      return
    }
    rootSurface.warm(rootSurfaceInput(activeWallet.rootAccount.address), {
      idle: true
    })
  }
  /** Starts a root request's dialog before its bundler preparation. */
  const warmRootSurface = (wallet: ActiveWallet) => {
    if (!destroyed)
      rootSurface.warm(rootSurfaceInput(wallet.rootAccount.address))
  }
  /**
   * Runs one root-authority operation. Its dialog starts loading now, while
   * bundler and paymaster preparation run, and a spare replaces it afterward.
   */
  const withRootAuthority = async <Result>(
    wallet: ActiveWallet,
    operation: () => Promise<Result>
  ) => {
    warmRootSurface(wallet)
    try {
      return await operation()
    } finally {
      keepRootSurface()
    }
  }

  const createRootAccount = async (
    credential: SliceWalletRegistryCredential
  ) => {
    const { address, initConfig } =
      await assertSliceWalletRegistryAccountIdentity({
        chainId: config.chain.id,
        client: publicClient,
        credential
      })
    return createSliceWalletCeremonyKernelAccount({
      address,
      ceremonyBroker: config.ceremonyBroker,
      ceremonyMode: config.ceremonyMode,
      chainId: config.chain.id,
      client: publicClient,
      credential: {
        credentialIdHash: credential.credentialIdHash,
        publicKey: credential.publicKey
      },
      document: browserDocument,
      factoryVersion: credential.factoryVersion,
      index: BigInt(credential.accountIndex),
      ...(initConfig === undefined ? {} : { initConfig }),
      ...(config.prepareRootRequest === undefined
        ? {}
        : { prepareRootRequest: config.prepareRootRequest }),
      readManagementOffer: ({ userOperation }) =>
        managementOffers.get(userOperation.callData.toLowerCase()) ?? null,
      // A revocation of this app's grants carries each one's proof, signed
      // by its key in the signer frame: no prompt, no request.
      signGrantRevocationProofs: async ({ callData, permissionIds }) =>
        signSliceWalletGrantRevocationProofs({
          account: address,
          callData,
          chainId: config.chain.id,
          frame: await getFrame(),
          grantKinds: ["generic"],
          permissionIds
        }),
      surfaceCache: rootSurface,
      window: browserWindow
    })
  }

  const toActiveWallet = async (
    credential: SliceWalletRegistryCredentialLookup
  ) => {
    const rootAccount = await createRootAccount(credential)
    return { credential, rootAccount }
  }

  const hydrate = async () => {
    if (activeWallet !== null) return activeWallet
    if (hydrationPromise !== null) return hydrationPromise
    const generation = config.getAccountGeneration()
    let pending!: Promise<ActiveWallet | null>
    pending = (async () => {
      const metadata = readStoredSliceWalletAccount(storage)
      if (metadata === null) return null
      const clearInvalidSnapshot = () => {
        if (
          config.getAccountGeneration() === generation &&
          hydrationPromise === pending
        ) {
          clearStoredSliceWalletAccount(storage)
          clearStoredSliceWalletGrant(
            storage,
            config.chain.id,
            metadata.accountAddress
          )
          clearStoredSliceWalletGrantRotation(
            storage,
            config.chain.id,
            metadata.accountAddress
          )
        }
      }
      const activate = async (
        credential: SliceWalletRegistryCredentialLookup
      ) => {
        const resolved = await toActiveWallet(credential)
        if (
          config.getAccountGeneration() !== generation ||
          hydrationPromise !== pending
        ) {
          return null
        }
        activeWallet = resolved
        keepRootSurface()
        return resolved
      }
      try {
        const credential = await createSliceWalletRegistryClient({
          ...(config.fetch === undefined ? {} : { fetch: config.fetch })
        }).lookupCredential({
          accountAddress: metadata.accountAddress,
          credentialIdHash: metadata.credentialIdHash
        })
        if (
          credential === null ||
          !isAddressEqual(credential.accountAddress, metadata.accountAddress) ||
          credential.accountIndex !== metadata.accountIndex ||
          credential.credentialIdHash.toLowerCase() !==
            metadata.credentialIdHash.toLowerCase() ||
          credential.publicKey.toLowerCase() !==
            metadata.publicKey.toLowerCase() ||
          resolveSliceWalletDeploymentProfileId(credential.factoryVersion) !==
            metadata.factoryVersion ||
          credential.recoveryPermissionId?.toLowerCase() !==
            metadata.recoveryPermissionId?.toLowerCase() ||
          (credential.recoveryGuardians === null) !==
            (metadata.recoveryGuardians === null) ||
          (credential.recoveryGuardians !== null &&
            metadata.recoveryGuardians !== null &&
            !isSameSliceWalletRecoveryGuardians(
              credential.recoveryGuardians,
              metadata.recoveryGuardians
            )) ||
          credential.registrationKind !== metadata.registrationKind
        ) {
          clearInvalidSnapshot()
          return null
        }
        return activate(credential)
      } catch (error) {
        if (error instanceof SliceWalletDeploymentProfileError) throw error
        if (
          error instanceof SliceWalletRegistryRequestError &&
          error.status < 500
        ) {
          clearInvalidSnapshot()
          return null
        }
        try {
          await assertSliceWalletRegistryAccountIdentity({
            chainId: config.chain.id,
            client: publicClient,
            credential: metadata
          })
        } catch {
          clearInvalidSnapshot()
          return null
        }
        let code: Hex | undefined
        try {
          code = await publicClient.getCode({
            address: metadata.accountAddress
          })
        } catch {
          return null
        }
        if (code !== undefined && code !== "0x") {
          let root: Awaited<
            ReturnType<typeof readSliceWalletCredentialOwnership>
          >
          try {
            root = await readSliceWalletCredentialOwnership({
              account: metadata.accountAddress,
              chainId: config.chain.id,
              client: publicClient,
              credential: metadata
            })
          } catch {
            return null
          }
          try {
            assertSliceWalletDeployedCredentialIdentity({
              credential: metadata,
              root
            })
          } catch {
            clearInvalidSnapshot()
            return null
          }
        }
        try {
          // The registry didn't answer: its network fee setting reads unset.
          return await activate({ ...metadata, networkFees: null })
        } catch {
          clearInvalidSnapshot()
          return null
        }
      }
    })().finally(() => {
      if (
        config.getAccountGeneration() === generation &&
        hydrationPromise === pending
      ) {
        hydrationPromise = null
      }
    })
    hydrationPromise = pending
    return pending
  }

  const requireActiveWallet = async () => {
    const wallet = await hydrate()
    if (wallet === null) throw unauthorizedProviderRequest()
    return wallet
  }

  const getFrame = async () => {
    if (framePromise !== null) return framePromise
    const generation = config.getAccountGeneration()
    let pending!: Promise<SliceWalletSignerFrameClient>
    pending = (dependencies.acquireFrame ?? acquireSignerFrame)({
      ...(config.origin === undefined ? {} : { appOrigin: config.origin }),
      document: browserDocument,
      // A trusted environment's own frame; otherwise Slice ID's.
      ...(config.signerFrameUrl === undefined
        ? {}
        : { frameUrl: config.signerFrameUrl }),
      window: browserWindow
    }).catch((error) => {
      if (
        config.getAccountGeneration() === generation &&
        framePromise === pending
      ) {
        framePromise = null
      }
      throw error
    })
    framePromise = pending
    return pending
  }

  const createAccountBundler = (
    account: SmartAccount,
    paymasterService?: SliceWalletRequestPaymasterService,
    accountPaysFees = false
  ) =>
    createSliceWalletAccountBundler({
      account,
      accountPaysFees,
      transportForUrl: (url) => http(url, { fetchFn: fetchImpl }),
      bundlerUrl: config.bundlerUrl,
      chain: config.chain,
      client: publicClient,
      ...(config.fetchSponsorshipRequest === undefined
        ? {}
        : { fetchSponsorshipRequest: config.fetchSponsorshipRequest }),
      ...(config.paymasterUrl === undefined
        ? {}
        : { defaultPaymasterUrl: config.paymasterUrl }),
      ...(paymasterService === undefined ? {} : { paymasterService })
    })

  /** Null while the operation has no receipt. */
  const readUserOperationReceipt = (hash: Hex) =>
    receiptClient.getUserOperationReceipt({ hash }).catch((error) => {
      if (
        error instanceof Error &&
        error.name === "UserOperationReceiptNotFoundError"
      )
        return null
      throw error
    })

  const waitForSuccessfulUserOperation = async (hash: Hex) => {
    const receipt = await receiptClient.waitForUserOperationReceipt({ hash })
    if (!receipt.success) {
      throw new SliceWalletProviderRpcError(
        -32000,
        receipt.reason ?? "Wallet user operation reverted."
      )
    }
    return receipt
  }

  let accountSelection = 0
  const chooseAccount = async (
    extension?: SliceWalletCeremonyExtensionInput,
    appLogo = extension?.appLogo ?? config.appLogo,
    allowWalletSelection = extension?.allowWalletSelection ?? false
  ) => {
    const generation = config.getAccountGeneration()
    const signal = config.getConnectSignal?.()
    const selection = ++accountSelection
    const isCurrent = () =>
      config.getAccountGeneration() === generation &&
      accountSelection === selection
    const signerReady = getFrame().then(() => undefined)
    void signerReady.catch(() => undefined)
    const extensionRoute = getExtensionRoute(config, browserWindow)
    // Extension popups can use their opener's signer as soon as the channel
    // connects. Preserve that contract; hosted dialogs use the readiness gate.
    if (extensionRoute !== undefined) await signerReady
    const connected = await (
      dependencies.connectAccount ?? connectSliceWalletAccount
    )({
      ...(allowWalletSelection ? { allowWalletSelection: true } : {}),
      ...(appLogo === undefined ? {} : { appLogo }),
      ceremonyBroker: config.ceremonyBroker,
      ceremonyMode: config.ceremonyMode,
      chainId: config.chain.id,
      signerReady,
      surfaceCache,
      signal,
      onReady: config.onConnectReady,
      document: browserDocument,
      ...(extensionRoute === undefined ? {} : { extensionRoute }),
      ...(config.fetch === undefined ? {} : { fetch: config.fetch }),
      ...(extension === undefined ? {} : { extension }),
      window: browserWindow
    })
    // The registry's record builds the account, its factory recovery
    // included: the connection carries nothing else about recovery.
    const wallet = await toActiveWallet(connected)
    signal?.throwIfAborted()
    if (!isCurrent()) {
      throw new Error("Wallet account selection was superseded.")
    }
    return { connected, wallet }
  }

  const commitAccount = ({
    connected,
    wallet
  }: Awaited<ReturnType<typeof chooseAccount>>) => {
    activeWallet = wallet
    keepRootSurface()
    writeStoredSliceWalletAccount(storage, {
      accountAddress: connected.accountAddress,
      accountIndex: connected.accountIndex,
      createdAt: connected.createdAt,
      credentialIdHash: connected.credentialIdHash,
      factoryVersion: connected.factoryVersion,
      name: connected.name,
      publicKey: connected.publicKey,
      recoveryGuardians: connected.recoveryGuardians,
      recoveryPermissionId: connected.recoveryPermissionId,
      registrationKind: connected.registrationKind
    })
    return wallet
  }

  const connect = async (appLogo?: string, allowWalletSelection = false) => {
    const signal = config.getConnectSignal?.()
    if (allowWalletSelection)
      return commitAccount(await chooseAccount(undefined, appLogo, true))
    const hydrated = await hydrate()
    signal?.throwIfAborted()
    if (hydrated !== null) {
      const lockState = await (await getFrame()).request({
        method: "getAccountLockState",
        params: { account: hydrated.rootAccount.address }
      })
      signal?.throwIfAborted()
      if (lockState === "unlocked") return hydrated
      return commitAccount(await chooseAccount(undefined, appLogo))
    }
    if (readStoredSliceWalletAccount(storage) !== null) {
      throw new Error(
        "Slice Wallet account hydration is temporarily unavailable."
      )
    }
    return commitAccount(await chooseAccount(undefined, appLogo))
  }

  const connectWithExtension = async (
    extension: SliceWalletCeremonyExtensionInput
  ) => {
    const selection = await chooseAccount(extension)
    const wallet = commitAccount(selection)
    return { extension: selection.connected.extension, wallet }
  }

  const lockAccount = async (account: `0x${string}`) => {
    await (await getFrame()).request({
      method: "lockAccount",
      params: { account }
    })
  }

  const requestExtension = async (
    extension: SliceWalletCeremonyExtensionInput
  ) => {
    const signal = config.getConnectSignal?.()
    const wallet = await requireActiveWallet()
    // Hydration after a reload restores metadata without mounting the signer.
    // The consent ceremony needs that frame to complete its unlock handshake.
    const signerReady = getFrame().then(() => undefined)
    void signerReady.catch(() => undefined)
    const extensionRoute = getExtensionRoute(config, browserWindow)
    if (extensionRoute !== undefined) await signerReady
    return requestSliceWalletCeremonyExtension({
      ...((extension.appLogo ?? config.appLogo) === undefined
        ? {}
        : { appLogo: extension.appLogo ?? config.appLogo }),
      account: wallet.rootAccount.address,
      signerReady,
      signal,
      onReady: config.onConnectReady,
      ceremonyBroker: config.ceremonyBroker,
      ceremonyMode: config.ceremonyMode,
      chainId: config.chain.id,
      document: browserDocument,
      ...(extensionRoute === undefined ? {} : { extensionRoute }),
      ...(config.fetch === undefined ? {} : { fetch: config.fetch }),
      extension,
      window: browserWindow
    })
  }

  const hydrateGrant = async () => {
    try {
      assertSliceWalletAuthorityDeployment({
        authority: "generic",
        chainId: config.chain.id
      })
    } catch {
      return null
    }
    const wallet = await requireActiveWallet()
    const rotation = readStoredSliceWalletGrantRotation(
      storage,
      config.chain.id,
      wallet.rootAccount.address
    )
    if (
      rotation !== null &&
      genericGrantRotationPhaseOrder[rotation.phase] >=
        genericGrantRotationPhaseOrder["predecessor-disabled"]
    ) {
      try {
        await finishRotation(await getFrame(), rotation)
      } catch {
        // The predecessor is already disabled. Fall back to root authority
        // until rotation recovery can finish.
        return null
      }
    }
    const stored = readStoredSliceWalletGrant(
      storage,
      config.chain.id,
      wallet.rootAccount.address
    )
    if (
      stored === null ||
      stored.chainId !== config.chain.id ||
      !isAddressEqual(stored.account, wallet.rootAccount.address)
    ) {
      return null
    }
    const expected = toFrameSession(stored)
    const result = await (await getFrame()).request({
      method: "getSession",
      params: {
        account: stored.account,
        chainId: stored.chainId,
        grantKind: "generic"
      }
    })
    if (result === null || typeof result !== "object") {
      clearStoredSliceWalletGrant(
        storage,
        config.chain.id,
        wallet.rootAccount.address
      )
      return null
    }
    const session = parseSliceWalletFrameSession(result)
    if (
      session.permissionId.toLowerCase() !==
        expected.permissionId.toLowerCase() ||
      session.publicKey.toLowerCase() !== expected.publicKey.toLowerCase() ||
      session.signerId.toLowerCase() !== expected.signerId.toLowerCase() ||
      getWalletPolicyHash(session.policy) !==
        getWalletPolicyHash(expected.policy)
    ) {
      clearStoredSliceWalletGrant(
        storage,
        config.chain.id,
        wallet.rootAccount.address
      )
      return null
    }
    return { session, stored }
  }

  /**
   * Forgets a grant whose key its account no longer holds, here and in the
   * signer frame, unless another grant has replaced it since.
   */
  const retireGenericGrant = async (grant: StoredGenericGrant) => {
    const current = readStoredSliceWalletGrant(
      storage,
      grant.chainId,
      grant.account
    )
    if (
      current === null ||
      current.permissionId.toLowerCase() !== grant.permissionId.toLowerCase()
    )
      return
    clearStoredSliceWalletGrant(storage, grant.chainId, grant.account)
    await (await getFrame())
      .request({
        method: "clearSession",
        params: {
          account: grant.account,
          chainId: grant.chainId,
          grantKind: "generic"
        }
      })
      .catch(() => undefined)
  }

  const sendCallsWithBestAuthority = async (
    calls: readonly WalletCall[],
    paymasterService?: SliceWalletRequestPaymasterService,
    management?: SliceWalletFrameSession
  ) => {
    const wallet = await requireActiveWallet()
    const sendFrom = (account: SmartAccount, accountPaysFees = false) =>
      sendAgainOnUsedNonce({
        account,
        chainId: config.chain.id,
        client: publicClient,
        readReceipt: readUserOperationReceipt,
        send: (signer) =>
          createAccountBundler(
            signer,
            paymasterService,
            accountPaysFees
          ).sendUserOperation({
            calls
          })
      })
    const sendWithRootAuthority = () =>
      withRootAuthority(wallet, async () => {
        const send = () => sendFrom(wallet.rootAccount)
        if (management === undefined) return send()
        // The root ceremony offers `management` with this operation alone.
        const offerKey = (
          await wallet.rootAccount.encodeCalls(calls)
        ).toLowerCase()
        managementOffers.set(offerKey, management)
        try {
          return await send()
        } finally {
          if (managementOffers.get(offerKey) === management)
            managementOffers.delete(offerKey)
        }
      })
    const grant = await hydrateGrant()
    if (grant === null) return sendWithRootAuthority()
    try {
      assertWalletCallsMatchPolicy(calls, grant.session.policy)
    } catch {
      return sendWithRootAuthority()
    }
    const permissionAccount = await createSliceWalletPermissionAccount({
      address: wallet.rootAccount.address,
      accountIndex: BigInt(wallet.credential.accountIndex),
      client: publicClient,
      credential: {
        credentialIdHash: wallet.credential.credentialIdHash,
        publicKey: wallet.credential.publicKey
      },
      enableNonce: BigInt(grant.stored.enableNonce),
      enableSignature: grant.stored.enableSignature,
      factoryVersion: wallet.credential.factoryVersion,
      frameClient: await getFrame(),
      getCounterfactualFactoryArgs: () =>
        wallet.rootAccount.getCounterfactualFactoryArgs(),
      mode: "generic",
      onExecutionKeyRemoved: () => retireGenericGrant(grant.stored),
      session: grant.session
    })
    // Where the grant lets the account pay, a failing app paymaster is dropped.
    const fee = grant.session.policy.feeLimit
    try {
      return await sendFrom(
        permissionAccount,
        fee !== undefined && "allowance" in fee
      )
    } catch (error) {
      // Nothing was signed with a removed key: the passkey authorizes it instead.
      if (!isSliceWalletExecutionKeyRemovedError(error)) throw error
      return sendWithRootAuthority()
    }
  }

  /**
   * Sends calls and waits for their receipt, offering `management`, the
   * signer frame's pending store-management key, should they go to the
   * passkey. When Slice ID enables the key in place of signing, nothing is
   * sent and the key's authorization returns instead. `onSubmitted` hears
   * of the operation once it is approved and sent.
   */
  const sendCallsOrAuthorizeManagement = async (
    calls: readonly WalletCall[],
    management?: SliceWalletFrameSession,
    onSubmitted?: (userOperationHash: Hex) => void
  ) => {
    let hash: Hex
    try {
      hash = await sendCallsWithBestAuthority(calls, undefined, management)
    } catch (error) {
      const authorization = readSliceWalletManagementOfferAuthorization(error)
      if (authorization === null) throw error
      return { authorization }
    }
    onSubmitted?.(hash)
    return { receipt: await waitForSuccessfulUserOperation(hash) }
  }

  const callTracker = createSliceWalletCallTracker({
    chainId: config.chain.id,
    crypto: browserWindow.crypto,
    getUserOperationReceipt: (hash) =>
      receiptClient.getUserOperationReceipt({ hash }),
    sendUserOperation: sendCallsWithBestAuthority,
    storage
  })

  /**
   * Uninstalls a grant where the account holds it, through the root window,
   * which takes an app's revocation of its own grants only. A grant never
   * used is not on the chain: deleting its key ends it, so it needs no
   * operation (a burn of the shared install-nonce key is Slice ID's alone).
   * Resolves whether the grant was installed, and so is now revoked onchain.
   */
  const uninstallGrant = async (stored: StoredGenericGrant) => {
    const wallet = await requireActiveWallet()
    const { calls, installed } =
      await buildSliceWalletPermissionRevocationCalls({
        account: wallet.rootAccount.address,
        client: publicClient,
        enableNonce: BigInt(stored.enableNonce),
        session: toFrameSession(stored)
      })
    if (!installed) return false
    const hash = await withRootAuthority(wallet, () =>
      createAccountBundler(wallet.rootAccount).sendUserOperation({ calls })
    )
    // Only a reverted receipt is definite: after any other failure the
    // submitted operation may still land.
    await waitForSuccessfulUserOperation(hash).catch((error) => {
      if (error instanceof SliceWalletProviderRpcError) throw error
      throw new SliceWalletGrantRevocationUnconfirmedError({ cause: error })
    })
    return true
  }

  const getPendingGenericSession = async () => {
    const wallet = await requireActiveWallet()
    const result = await (await getFrame()).request({
      method: "getPendingSession",
      params: {
        account: wallet.rootAccount.address,
        chainId: config.chain.id,
        grantKind: "generic"
      }
    })
    if (result === null || typeof result !== "object") return null
    const session = parseSliceWalletFrameSession(result)
    if (
      session.grantKind !== "generic" ||
      session.chainId !== config.chain.id ||
      !isAddressEqual(session.account, wallet.rootAccount.address)
    ) {
      throw new Error("Pending generic wallet session identity is invalid.")
    }
    return session
  }

  const getCurrentGenericSession = async () => {
    const wallet = await requireActiveWallet()
    const result = await (await getFrame()).request({
      method: "getSession",
      params: {
        account: wallet.rootAccount.address,
        chainId: config.chain.id,
        grantKind: "generic"
      }
    })
    if (result === null || typeof result !== "object") return null
    const session = parseSliceWalletFrameSession(result)
    if (
      session.grantKind !== "generic" ||
      session.chainId !== config.chain.id ||
      !isAddressEqual(session.account, wallet.rootAccount.address)
    ) {
      throw new Error("Committed generic wallet session identity is invalid.")
    }
    return session
  }

  const rotationsMatch = (
    left: StoredGenericGrantRotation,
    right: StoredGenericGrantRotation
  ) =>
    left.version === right.version &&
    left.phase === right.phase &&
    storedSliceWalletGrantsMatch(left.predecessor, right.predecessor) &&
    storedSliceWalletGrantsMatch(left.replacement, right.replacement)

  const persistRotation = (rotation: StoredGenericGrantRotation) => {
    if (!writeStoredSliceWalletGrantRotation(storage, rotation)) {
      throw new Error("Wallet permission rotation could not be persisted.")
    }
    const persisted = readStoredSliceWalletGrantRotation(
      storage,
      rotation.replacement.chainId,
      rotation.replacement.account
    )
    if (persisted === null || !rotationsMatch(persisted, rotation)) {
      throw new Error(
        "Wallet permission rotation persistence could not be verified."
      )
    }
    return persisted
  }

  const setRotationPhase = (
    rotation: StoredGenericGrantRotation,
    phase: StoredGenericGrantRotation["phase"]
  ) => persistRotation({ ...rotation, phase })

  const toStoredGrant = ({
    enableNonce,
    enableSignature,
    permissions,
    session
  }: {
    enableNonce: string
    enableSignature: Hex
    permissions: readonly SliceWalletGenericPermission[]
    session: SliceWalletFrameSession
  }): StoredGenericGrant => ({
    account: session.account,
    chainId: session.chainId,
    createdAt: Math.min(session.expiresAt - 1, session.policy.validAfter + 300),
    enableNonce: BigInt(enableNonce).toString(),
    enableSignature,
    expiresAt: session.expiresAt,
    permissionId: session.permissionId,
    permissions,
    policy: serializeWalletPolicyDescriptor(session.policy),
    publicKey: session.publicKey,
    signerId: session.signerId
  })

  const commitGrant = async (
    frame: SliceWalletSignerFrameClient,
    stored: StoredGenericGrant
  ) => {
    if (!writeStoredSliceWalletGrant(storage, stored)) {
      throw new Error("Wallet permission metadata could not be persisted.")
    }
    const persisted = readStoredSliceWalletGrant(
      storage,
      stored.chainId,
      stored.account
    )
    if (
      persisted === null ||
      !storedSliceWalletGrantsMatch(persisted, stored)
    ) {
      clearStoredSliceWalletGrant(storage, stored.chainId, stored.account)
      throw new Error("Wallet permission metadata could not be verified.")
    }
    try {
      await frame.request({
        method: "commitSession",
        params: {
          account: stored.account,
          chainId: stored.chainId,
          grantKind: "generic"
        }
      })
      const committed = await getCurrentGenericSession()
      if (committed === null || !sessionMatchesGrant(committed, stored)) {
        throw new Error("Wallet permission frame commit could not be verified.")
      }
    } catch (error) {
      clearStoredSliceWalletGrant(storage, stored.chainId, stored.account)
      throw error
    }
  }

  /** Whether a pending replacement grants exactly what is requested now. */
  const rotationMatchesRequest = (
    rotation: StoredGenericGrantRotation,
    permissions: readonly SliceWalletGenericPermission[],
    policy: WalletPolicyDescriptor
  ) => {
    const replacementPolicy = deserializeWalletPolicyDescriptor(
      rotation.replacement.policy
    )
    const requestedWithPinnedActivation = {
      ...policy,
      validAfter: replacementPolicy.validAfter
    }
    return (
      replacementPolicy.validUntil === policy.validUntil &&
      getWalletPolicyHash(replacementPolicy) ===
        getWalletPolicyHash(requestedWithPinnedActivation) &&
      JSON.stringify(rotation.replacement.permissions) ===
        JSON.stringify(permissions)
    )
  }

  const assertRotationMatchesGrant = (
    rotation: StoredGenericGrantRotation,
    activeGrant: StoredGenericGrant | null
  ) => {
    if (
      activeGrant !== null &&
      !storedSliceWalletGrantsMatch(activeGrant, rotation.predecessor) &&
      !storedSliceWalletGrantsMatch(activeGrant, rotation.replacement)
    ) {
      throw new Error(
        "Stored generic permission state does not match its rotation journal."
      )
    }
  }

  /**
   * Drops a replacement whose new key the signer frame no longer holds. A
   * replacement is used only after its journal clears, so it never installed,
   * and a key no one holds ends it. Past the revocation, the previous grant is
   * forgotten here and in the frame too.
   */
  const abandonUnavailableRotation = async (
    rotation: StoredGenericGrantRotation
  ) => {
    if (
      genericGrantRotationPhaseOrder[rotation.phase] >=
      genericGrantRotationPhaseOrder["predecessor-disabled"]
    ) {
      clearStoredSliceWalletGrant(
        storage,
        rotation.predecessor.chainId,
        rotation.predecessor.account
      )
      await (await getFrame()).request({
        method: "clearSession",
        params: {
          account: rotation.predecessor.account,
          chainId: rotation.predecessor.chainId,
          grantKind: "generic"
        }
      })
    }
    if (
      !clearStoredSliceWalletGrantRotation(
        storage,
        rotation.replacement.chainId,
        rotation.replacement.account
      )
    ) {
      throw new Error(
        "Wallet permission rotation journal could not be cleared."
      )
    }
  }

  /**
   * Drops a replacement that hasn't revoked its predecessor yet: its new key
   * leaves the frame and the journal is cleared, so the previous grant stays
   * active and the next request starts anew.
   */
  const abandonPreparedRotation = async (
    rotation: StoredGenericGrantRotation
  ) => {
    await (await getFrame()).request({
      method: "discardSession",
      params: {
        account: rotation.replacement.account,
        chainId: rotation.replacement.chainId,
        grantKind: "generic"
      }
    })
    if (
      !clearStoredSliceWalletGrantRotation(
        storage,
        rotation.replacement.chainId,
        rotation.replacement.account
      )
    ) {
      throw new Error(
        "Wallet permission rotation journal could not be cleared."
      )
    }
  }

  const getRotationSession = async (rotation: StoredGenericGrantRotation) => {
    const pending = await getPendingGenericSession()
    if (pending !== null) {
      if (!sessionMatchesGrant(pending, rotation.replacement)) {
        throw new Error(
          "Pending generic permission does not match its rotation journal."
        )
      }
      return pending
    }
    const committed = await getCurrentGenericSession()
    if (
      committed !== null &&
      sessionMatchesGrant(committed, rotation.replacement)
    ) {
      return committed
    }
    await abandonUnavailableRotation(rotation)
    return null
  }

  const ensureRotationFrameCommitted = async (
    frame: SliceWalletSignerFrameClient,
    rotation: StoredGenericGrantRotation
  ) => {
    const committed = await getCurrentGenericSession()
    if (
      committed !== null &&
      sessionMatchesGrant(committed, rotation.replacement)
    ) {
      return
    }
    const pending = await getPendingGenericSession()
    if (
      pending === null ||
      !sessionMatchesGrant(pending, rotation.replacement)
    ) {
      throw new Error(
        "Wallet permission frame state does not match its rotation journal."
      )
    }
    await frame.request({
      method: "commitSession",
      params: {
        account: rotation.replacement.account,
        chainId: rotation.replacement.chainId,
        grantKind: "generic"
      }
    })
    const verified = await getCurrentGenericSession()
    if (
      verified === null ||
      !sessionMatchesGrant(verified, rotation.replacement)
    ) {
      throw new Error("Wallet permission frame commit could not be verified.")
    }
  }

  const persistAndVerifyActiveGrant = (replacement: StoredGenericGrant) => {
    if (!writeStoredSliceWalletGrant(storage, replacement)) {
      throw new Error("Replacement wallet permission could not be persisted.")
    }
    const activeGrant = readStoredSliceWalletGrant(
      storage,
      replacement.chainId,
      replacement.account
    )
    if (
      activeGrant === null ||
      !storedSliceWalletGrantsMatch(activeGrant, replacement)
    ) {
      throw new Error(
        "Replacement wallet permission persistence could not be verified."
      )
    }
  }

  const finishRotation = async (
    frame: SliceWalletSignerFrameClient,
    initialRotation: StoredGenericGrantRotation
  ) => {
    const session = await getRotationSession(initialRotation)
    if (session === null) return null
    const finalized = await resumeSliceWalletGenericGrantReplacement({
      abandonPrepared: abandonPreparedRotation,
      clearJournal: async (pending) => {
        if (
          !clearStoredSliceWalletGrantRotation(
            storage,
            pending.replacement.chainId,
            pending.replacement.account
          )
        ) {
          throw new Error(
            "Wallet permission rotation journal could not be cleared."
          )
        }
      },
      disablePredecessor: async (pending) => {
        await uninstallGrant(pending.predecessor)
      },
      ensureFrameCommitted: (pending) =>
        ensureRotationFrameCommitted(frame, pending),
      initialRotation,
      persistActiveGrant: async (pending) => {
        persistAndVerifyActiveGrant(pending.replacement)
      },
      setPhase: async (pending, phase) => setRotationPhase(pending, phase),
      verifyFinalized: async (pending) => {
        const committed = await getCurrentGenericSession()
        const activeGrant = readStoredSliceWalletGrant(
          storage,
          pending.replacement.chainId,
          pending.replacement.account
        )
        if (
          committed === null ||
          !sessionMatchesGrant(committed, pending.replacement) ||
          activeGrant === null ||
          !storedSliceWalletGrantsMatch(activeGrant, pending.replacement)
        ) {
          throw new Error(
            "Wallet permission rotation finalization is incomplete."
          )
        }
      }
    })
    return toPublicGrant(finalized.replacement)
  }

  const revokeGrant = async (permissionId?: Hex) => {
    const account =
      activeWallet?.credential.accountAddress ??
      readStoredSliceWalletAccount(storage)?.accountAddress
    if (account === undefined) return
    const stored = readStoredSliceWalletGrant(storage, config.chain.id, account)
    const rotation = readStoredSliceWalletGrantRotation(
      storage,
      config.chain.id,
      account
    )
    const grants =
      rotation === null
        ? stored === null
          ? []
          : [stored]
        : [rotation.replacement, rotation.predecessor]
    if (grants.length === 0) return
    if (
      permissionId !== undefined &&
      !grants.some(
        (grant) =>
          grant.permissionId.toLowerCase() === permissionId.toLowerCase()
      )
    ) {
      throw invalidProviderRequest(
        "Permission id does not match this origin's grant."
      )
    }
    const primary = grants[0]
    if (primary === undefined) return
    await revokeSliceWalletGrantState({
      clearSession: async () => {
        const frame = await getFrame()
        const results = await Promise.allSettled([
          frame.request({
            method: "clearSession",
            params: {
              account: primary.account,
              chainId: primary.chainId,
              grantKind: "generic"
            }
          }),
          frame.request({
            method: "discardSession",
            params: {
              account: primary.account,
              chainId: primary.chainId,
              grantKind: "generic"
            }
          })
        ])
        const failures = results.flatMap((result) =>
          result.status === "rejected"
            ? [
                result.reason instanceof Error
                  ? result.reason
                  : new Error("Wallet signer frame cleanup failed.")
              ]
            : []
        )
        if (failures.length > 0) {
          throw new AggregateError(
            failures,
            "Wallet signer frame cleanup failed."
          )
        }
      },
      clearStored: () => {
        clearStoredSliceWalletGrant(storage, config.chain.id, primary.account)
        clearStoredSliceWalletGrantRotation(
          storage,
          config.chain.id,
          primary.account
        )
      },
      uninstall: async () => {
        const seen = new Set<string>()
        let revokedOnchain = true
        for (const grant of grants) {
          const id = grant.permissionId.toLowerCase()
          if (seen.has(id)) continue
          seen.add(id)
          const installed = await uninstallGrant(grant)
          revokedOnchain &&= installed
        }
        return revokedOnchain
      }
    })
  }

  const createGrant = async (
    {
      permissions,
      policy
    }: {
      permissions: readonly SliceWalletGenericPermission[]
      policy: WalletPolicyDescriptor
    },
    options: { reuseMatching?: boolean } = {}
  ): Promise<SliceWalletPermissionGrant> => {
    assertSliceWalletAuthorityDeployment({
      authority: "generic",
      chainId: config.chain.id
    })
    const wallet = await requireActiveWallet()
    let previous = readStoredSliceWalletGrant(
      storage,
      config.chain.id,
      wallet.rootAccount.address
    )
    const existingRotation = readStoredSliceWalletGrantRotation(
      storage,
      config.chain.id,
      wallet.rootAccount.address
    )
    if (existingRotation !== null) {
      assertRotationMatchesGrant(existingRotation, previous)
      if (rotationMatchesRequest(existingRotation, permissions, policy))
        return finishRotation(await getFrame(), existingRotation).then(
          (grant) =>
            grant ??
            createGrant(
              { permissions, policy },
              { ...options, reuseMatching: false }
            )
        )
      // Another replacement is pending. One that hasn't revoked its
      // predecessor yet is dropped; one past that is finished first. This
      // request then starts from what remains.
      if (existingRotation.phase === "prepared")
        await abandonPreparedRotation(existingRotation)
      else await finishRotation(await getFrame(), existingRotation)
      return createGrant({ permissions, policy }, options)
    }
    if (options.reuseMatching === true && previous !== null) {
      const previousPolicy = deserializeWalletPolicyDescriptor(previous.policy)
      const requestedWithPinnedActivation = {
        ...policy,
        validAfter: previousPolicy.validAfter
      }
      if (
        previousPolicy.validUntil === policy.validUntil &&
        getWalletPolicyHash(previousPolicy) ===
          getWalletPolicyHash(requestedWithPinnedActivation)
      ) {
        // Reused only while the signer frame holds its key; hydrating clears
        // a grant whose key is gone, and this request then replaces nothing.
        const held = await hydrateGrant()
        if (
          held !== null &&
          storedSliceWalletGrantsMatch(held.stored, previous)
        )
          return toPublicGrant(previous)
        previous = readStoredSliceWalletGrant(
          storage,
          config.chain.id,
          wallet.rootAccount.address
        )
      }
    }
    const frame = await getFrame()
    const pending = await getPendingGenericSession()
    if (pending !== null) {
      await frame.request({
        method: "discardSession",
        params: {
          account: pending.account,
          chainId: pending.chainId,
          grantKind: "generic"
        }
      })
    }
    // A grant starts when it is asked for, a rotation's too (its stored
    // policy keeps the first start): the signer frame refuses a rate-limited
    // grant that starts earlier (`assertWalletPolicyStartsAtApproval`).
    const result = await frame.request({
      method: "createSession",
      params: {
        policy: {
          ...policy,
          validAfter: Math.max(
            policy.validAfter,
            getWalletPermissionValidAfter()
          )
        }
      }
    })
    if (result === null || typeof result !== "object") {
      throw new Error("Slice signer frame did not create a permission session.")
    }
    const session = parseSliceWalletFrameSession(result)
    const authorize = async () => {
      const [authorization] = await authorizeSliceWalletSessions({
        ceremonyBroker: config.ceremonyBroker,
        ceremonyMode: config.ceremonyMode,
        document: browserDocument,
        sessions: [session],
        window: browserWindow
      })
      if (authorization === undefined) {
        throw new Error("Wallet ceremony returned no authorization.")
      }
      return authorization
    }
    const discardPending = async () => {
      await frame.request({
        method: "discardSession",
        params: {
          account: session.account,
          chainId: session.chainId,
          grantKind: "generic"
        }
      })
    }
    const persist = async ({
      enableNonce,
      enableSignature
    }: Pick<
      SliceWalletPermissionAuthorization,
      "enableNonce" | "enableSignature"
    >) => {
      const stored = toStoredGrant({
        enableNonce,
        enableSignature,
        permissions,
        session
      })
      await commitGrant(frame, stored)
      return toPublicGrant(stored)
    }
    if (
      previous !== null &&
      previous.permissionId.toLowerCase() !== session.permissionId.toLowerCase()
    ) {
      let rotation: StoredGenericGrantRotation | null = null
      return executeSliceWalletGenericGrantReplacement({
        abandonPrepared: async () => {
          if (rotation === null) {
            throw new Error("Wallet permission rotation was not prepared.")
          }
          await abandonPreparedRotation(rotation)
        },
        authorize,
        commit: async () => {
          if (rotation === null) {
            throw new Error("Wallet permission rotation was not prepared.")
          }
          const grant = await finishRotation(frame, rotation)
          if (grant === null) {
            throw new Error(
              "New wallet permission key became unavailable during rotation."
            )
          }
          return grant
        },
        disablePredecessor: async () => {
          if (rotation === null) {
            throw new Error("Wallet permission rotation was not prepared.")
          }
          await uninstallGrant(previous)
          rotation = setRotationPhase(rotation, "predecessor-disabled")
        },
        discardPending,
        persistPrepared: async (authorization) => {
          const prepared = {
            phase: "prepared",
            predecessor: previous,
            replacement: toStoredGrant({
              enableNonce: authorization.enableNonce,
              enableSignature: authorization.enableSignature,
              permissions,
              session
            }),
            version: 1
          } satisfies StoredGenericGrantRotation
          try {
            rotation = persistRotation(prepared)
          } catch (error) {
            clearStoredSliceWalletGrantRotation(
              storage,
              prepared.replacement.chainId,
              prepared.replacement.account
            )
            throw error
          }
        }
      })
    }
    try {
      const authorization = await authorize()
      return await persist(authorization)
    } catch (error) {
      await discardPending()
      throw error
    }
  }

  const getGrants = async (): Promise<
    readonly SliceWalletPermissionGrant[]
  > => {
    // A pending replacement installs only on its first use, after it
    // commits: until then the stored grant is the only one.
    const grant = await hydrateGrant()
    return grant === null ? [] : [toPublicGrant(grant.stored)]
  }

  const rotateGrant = async (permissionId: Hex) => {
    assertSliceWalletAuthorityDeployment({
      authority: "generic",
      chainId: config.chain.id
    })
    const wallet = await requireActiveWallet()
    const stored = readStoredSliceWalletGrant(
      storage,
      config.chain.id,
      wallet.rootAccount.address
    )
    const rotation = readStoredSliceWalletGrantRotation(
      storage,
      config.chain.id,
      wallet.rootAccount.address
    )
    if (rotation !== null) {
      if (
        rotation.predecessor.permissionId.toLowerCase() !==
          permissionId.toLowerCase() &&
        rotation.replacement.permissionId.toLowerCase() !==
          permissionId.toLowerCase()
      ) {
        throw invalidProviderRequest(
          "Permission id does not match this origin's grant."
        )
      }
      return createGrant({
        permissions: rotation.replacement.permissions,
        policy: deserializeWalletPolicyDescriptor(rotation.replacement.policy)
      })
    }
    if (
      stored === null ||
      stored.permissionId.toLowerCase() !== permissionId.toLowerCase()
    ) {
      throw invalidProviderRequest(
        "Permission id does not match this origin's grant."
      )
    }
    const policy = deserializeWalletPolicyDescriptor(stored.policy)
    return createGrant({ permissions: stored.permissions, policy })
  }

  const signMessage = async (message: SignableMessage) => {
    const wallet = await requireActiveWallet()
    return withRootAuthority(wallet, () =>
      wallet.rootAccount.signMessage({ message })
    )
  }

  const signTypedData = async (typedDataJson: string) => {
    const wallet = await requireActiveWallet()
    const parsed = JSON.parse(typedDataJson) as SliceWalletProviderValue
    if (
      typeof parsed !== "object" ||
      parsed === null ||
      Array.isArray(parsed)
    ) {
      throw invalidProviderRequest("Typed data must be a JSON object.")
    }
    return withRootAuthority(wallet, () =>
      wallet.rootAccount.signTypedData(
        parsed as Parameters<RootAccount["signTypedData"]>[0]
      )
    )
  }

  return {
    chainId: config.chain.id,
    prewarmConnect: async (
      extension?: SliceWalletCeremonyExtensionInput,
      allowWalletSelection = false
    ) => {
      const signerReady = getFrame().then(() => undefined)
      void signerReady.catch(() => {})
      await prewarmSliceWalletAccount({
        surfaceCache,
        signerReady,
        extension,
        allowWalletSelection,
        appLogo: extension?.appLogo ?? config.appLogo,
        ceremonyBroker: config.ceremonyBroker,
        ceremonyMode: config.ceremonyMode,
        chainId: config.chain.id,
        document: browserDocument,
        extensionRoute: getExtensionRoute(config, browserWindow),
        window: browserWindow
      })
    },
    cancelPrewarm: () => surfaceCache.destroy(),
    chooseAccount,
    commitAccount,
    connect,
    connectWithExtension,
    createGrant,
    destroy: () => {
      accountSelection++
      destroyed = true
      surfaceCache.destroy()
      rootSurface.destroy()
      void framePromise?.then((frame) => frame.destroy()).catch(() => {})
      framePromise = null
      hydrationPromise = null
      activeWallet = null
    },
    forwardRpc: (
      method: string,
      params: SliceWalletProviderValue | undefined
    ) =>
      config.rpcTransport === undefined
        ? forwardSliceWalletRpc({
            fetch: fetchImpl,
            method,
            params,
            rpcUrl: config.rpcUrl
          })
        : forwardSliceWalletRpcThrough({
            chain: config.chain,
            method,
            params,
            transport: config.rpcTransport
          }),
    /**
     * The connected account's network fee setting, as the registry answered
     * it when the account connected or this page restored it: what its app
     * grants are composed from. Null while unset.
     */
    getNetworkFees: async () =>
      (await requireActiveWallet()).credential.networkFees,
    getAccounts: async () => {
      const wallet = await hydrate()
      if (wallet === null) return []
      const lockState = await (await getFrame()).request({
        method: "getAccountLockState",
        params: { account: wallet.rootAccount.address }
      })
      if (lockState === "locked") return []
      if (lockState !== "unlocked") {
        throw new Error("Slice wallet frame returned an invalid lock state.")
      }
      return [wallet.rootAccount.address]
    },
    hasCall: callTracker.hasCall,
    getCallsStatus: callTracker.getCallsStatus,
    getGrants,
    lockAccount,
    paymasterAvailable: config.paymasterUrl !== undefined,
    revokeGrant,
    requestExtension,
    rotateGrant,
    sendCalls: callTracker.sendCalls,
    sendCallsOrAuthorizeManagement,
    signMessage,
    signTypedData,
    /** Keeps or releases the hidden root dialog after this chain's activity changed. */
    syncRootSurface: keepRootSurface,
    waitForSuccessfulUserOperation
  }
}

type SliceWalletChainRuntime = ReturnType<typeof createSliceWalletChainRuntime>

export const createSliceWalletProviderRuntime = (
  config: SliceWalletProviderConfig,
  dependencies: {
    acquireFrame?: typeof acquireSignerFrame
    connectAccount?: typeof connectSliceWalletAccount
    createChainRuntime?: typeof createSliceWalletChainRuntime
    createRootSurface?: () => SliceWalletRootSurfaceCache
  } = {}
) => {
  const createChainRuntime =
    dependencies.createChainRuntime ??
    ((chainConfig: SliceWalletChainRuntimeConfig) =>
      createSliceWalletChainRuntime(chainConfig, {
        acquireFrame: dependencies.acquireFrame,
        connectAccount: dependencies.connectAccount,
        createRootSurface: dependencies.createRootSurface
      }))
  const ceremonyBroker = createSliceWalletCeremonyBroker()
  let connectAbort = new AbortController()
  let accountGeneration = 0
  const chainConfigs = new Map(
    config.chains.map((chainConfig) => [chainConfig.chain.id, chainConfig])
  )
  if (
    chainConfigs.size !== config.chains.length ||
    !chainConfigs.has(config.defaultChainId)
  ) {
    throw invalidProviderRequest(
      "Slice Wallet runtime requires unique chains and a configured default."
    )
  }

  const runtimes = new Map<number, SliceWalletChainRuntime>()
  let activeChainId = config.defaultChainId
  const getChainRuntime = (chainId = activeChainId) => {
    const chainConfig = chainConfigs.get(chainId)
    if (chainConfig === undefined) {
      throw new SliceWalletProviderRpcError(
        4902,
        `Slice Wallet chain ${chainId} is unsupported.`
      )
    }
    let runtime = runtimes.get(chainId)
    if (runtime === undefined) {
      runtime = createChainRuntime({
        ...config,
        ...chainConfig,
        ceremonyBroker,
        getAccountGeneration: () => accountGeneration,
        getConnectSignal: () => connectAbort.signal,
        isActiveChain: () => activeChainId === chainId
      })
      runtimes.set(chainId, runtime)
    }
    return runtime
  }
  const getCallRuntime = (id: string) => {
    const { storage } = getBrowserDependencies(config)
    const call = readStoredSliceWalletCall(storage, id)
    if (call !== null) return getChainRuntime(call.chainId)
    for (const runtime of runtimes.values()) {
      if (runtime.hasCall(id)) return runtime
    }
    return getChainRuntime(activeChainId)
  }
  const reservedCallIds = new Set<string>()
  const reserveCallId = (requestedId?: string) => {
    const { browserWindow, storage } = getBrowserDependencies(config)
    let id = requestedId
    if (id === undefined) {
      let generatedId: string
      do {
        const bytes = new Uint8Array(32)
        browserWindow.crypto.getRandomValues(bytes)
        generatedId = bytesToHex(bytes)
      } while (
        reservedCallIds.has(generatedId) ||
        readStoredSliceWalletCall(storage, generatedId) !== null ||
        [...runtimes.values()].some((runtime) => runtime.hasCall(generatedId))
      )
      id = generatedId
    }
    if (
      reservedCallIds.has(id) ||
      readStoredSliceWalletCall(storage, id) !== null ||
      [...runtimes.values()].some((runtime) => runtime.hasCall(id))
    ) {
      throw new SliceWalletProviderRpcError(
        5720,
        "Call id has already been used."
      )
    }
    reservedCallIds.add(id)
    return id
  }

  let switchQueue = Promise.resolve()
  const withSwitchMutex = async <Result>(operation: () => Promise<Result>) => {
    const previous = switchQueue
    let release = () => {}
    switchQueue = new Promise<void>((resolve) => {
      release = resolve
    })
    await previous
    try {
      return await operation()
    } finally {
      release()
    }
  }

  const destroyChainRuntimes = () => {
    for (const runtime of runtimes.values()) runtime.destroy()
    runtimes.clear()
  }

  const collectFailures = (
    results: readonly PromiseSettledResult<void>[],
    fallbackMessage: string
  ) => {
    const failures: Error[] = []
    for (const result of results) {
      if (result.status !== "rejected") continue
      failures.push(
        result.reason instanceof Error
          ? result.reason
          : new Error(fallbackMessage)
      )
    }
    return failures
  }

  /**
   * Opens the account chooser. With the app's session request, the chooser's
   * ceremony also returns its result, so the chosen account ends signed in
   * exactly as a connection does.
   */
  const switchAccount = (extension?: SliceWalletCeremonyExtensionInput) =>
    withSwitchMutex(async () => {
      accountGeneration += 1
      const generation = accountGeneration
      const { storage } = getBrowserDependencies(config)
      const snapshot = readStoredSliceWalletAccount(storage)
      if (snapshot === null)
        return extension === undefined
          ? { extension: undefined, wallet: await getChainRuntime().connect() }
          : getChainRuntime().connectWithExtension(extension)

      ceremonyBroker.cancel()
      destroyChainRuntimes()
      try {
        const runtime = getChainRuntime()
        const selection = await runtime.chooseAccount(extension)
        if (accountGeneration !== generation) {
          throw new Error("Wallet account switch was superseded.")
        }
        const commit = () => ({
          extension: selection.connected.extension,
          wallet: runtime.commitAccount(selection)
        })
        if (
          isAddressEqual(
            selection.connected.accountAddress,
            snapshot.accountAddress
          ) &&
          selection.connected.accountIndex === snapshot.accountIndex
        ) {
          return commit()
        }
        const revocationResults = await Promise.allSettled(
          [...chainConfigs.keys()].map((chainId) =>
            getChainRuntime(chainId).revokeGrant()
          )
        )
        const revocationFailures = collectFailures(
          revocationResults,
          "Wallet permission revocation failed during account switch."
        )
        if (revocationFailures.length > 0) {
          throw new AggregateError(
            revocationFailures,
            "Wallet permissions could not be revoked before switching accounts."
          )
        }
        for (const chainId of chainConfigs.keys()) {
          clearStoredSliceWalletGrant(storage, chainId, snapshot.accountAddress)
          clearStoredSliceWalletGrantRotation(
            storage,
            chainId,
            snapshot.accountAddress
          )
        }
        return commit()
      } catch (error) {
        destroyChainRuntimes()
        try {
          await getChainRuntime().connect()
        } catch (rollbackError) {
          throw new AggregateError(
            [error, rollbackError],
            "Wallet account switch failed and the previous account could not be rehydrated."
          )
        }
        throw error
      }
    })

  return {
    get chainId() {
      return activeChainId
    },
    prewarmConnect: (
      options: {
        chainId?: number
        extension?: SliceWalletCeremonyExtensionInput
        allowWalletSelection?: boolean
      } = {}
    ) =>
      getChainRuntime(options.chainId).prewarmConnect(
        options.extension,
        options.allowWalletSelection
      ),
    cancelPrewarm: () => {
      for (const runtime of runtimes.values()) runtime.cancelPrewarm()
    },
    connect: (appLogo?: string, allowWalletSelection?: boolean) =>
      getChainRuntime().connect(appLogo, allowWalletSelection),
    connectWithExtension: (extension: SliceWalletCeremonyExtensionInput) =>
      getChainRuntime().connectWithExtension(extension),
    requestExtension: (extension: SliceWalletCeremonyExtensionInput) =>
      getChainRuntime().requestExtension(extension),
    continueInPopup: () => ceremonyBroker.continueInPopup(),
    cancelPendingCeremony: () => {
      connectAbort.abort()
      connectAbort = new AbortController()
      ceremonyBroker.cancel()
      for (const runtime of runtimes.values()) runtime.cancelPrewarm()
    },
    createGrant: (
      ...args: Parameters<SliceWalletChainRuntime["createGrant"]>
    ) => getChainRuntime().createGrant(...args),
    destroy: () => {
      ceremonyBroker.cancel()
      accountGeneration += 1
      destroyChainRuntimes()
    },
    disconnect: async () => {
      ceremonyBroker.cancel()
      const { storage } = getBrowserDependencies(config)
      const account = readStoredSliceWalletAccount(storage)?.accountAddress
      const results =
        account === undefined
          ? []
          : await Promise.allSettled([
              (runtimes.values().next().value ?? getChainRuntime()).lockAccount(
                account
              )
            ])
      destroyChainRuntimes()
      clearStoredSliceWalletAccount(storage)
      const failures = collectFailures(
        results,
        "Wallet session lock failed unexpectedly."
      )
      if (failures.length > 0) {
        throw new AggregateError(
          failures,
          `${failures.length} wallet session lock${failures.length === 1 ? "" : "s"} failed during disconnect.`
        )
      }
    },
    forwardRpc: (...args: Parameters<SliceWalletChainRuntime["forwardRpc"]>) =>
      getChainRuntime().forwardRpc(...args),
    getAccounts: () => getChainRuntime().getAccounts(),
    getNetworkFees: () => getChainRuntime().getNetworkFees(),
    /**
     * The connected account's name in Slice ID, stored with it when it last
     * connected through Slice ID; null when unnamed or not connected.
     */
    getAccountName: () =>
      readStoredSliceWalletAccount(getBrowserDependencies(config).storage)
        ?.name ?? null,
    getCallsStatus: (id: string) => getCallRuntime(id).getCallsStatus(id),
    getChainRuntime,
    getGrants: () => getChainRuntime().getGrants(),
    paymasterAvailable: (chainId = activeChainId) =>
      getChainRuntime(chainId).paymasterAvailable,
    get pendingCeremony() {
      return ceremonyBroker.getPending()
    },
    get activePopup() {
      return ceremonyBroker.getActivePopup?.() ?? null
    },
    showCeremonyWindow: () => ceremonyBroker.focusActivePopup?.() ?? false,
    subscribeActivePopup: (
      listener: Parameters<
        NonNullable<SliceWalletCeremonyBroker["subscribeActivePopup"]>
      >[0]
    ) => ceremonyBroker.subscribeActivePopup?.(listener) ?? (() => undefined),
    subscribePendingCeremony: (
      listener: (pending: SliceWalletPendingCeremony | null) => void
    ) => ceremonyBroker.subscribe(listener),
    revokeGrant: (
      ...args: Parameters<SliceWalletChainRuntime["revokeGrant"]>
    ) => getChainRuntime().revokeGrant(...args),
    revokePermissions: async () => {
      ceremonyBroker.cancel()
      const { storage } = getBrowserDependencies(config)
      const account = readStoredSliceWalletAccount(storage)?.accountAddress
      const revocationResults = await Promise.allSettled(
        [...chainConfigs.keys()].map((chainId) =>
          getChainRuntime(chainId).revokeGrant()
        )
      )
      const lockResults =
        account === undefined
          ? []
          : await Promise.allSettled([
              getChainRuntime(activeChainId).lockAccount(account)
            ])
      const failures = [
        ...collectFailures(
          revocationResults,
          "Wallet permission revocation failed unexpectedly."
        ),
        ...collectFailures(
          lockResults,
          "Wallet session lock failed unexpectedly."
        )
      ]
      destroyChainRuntimes()
      if (failures.length > 0) {
        throw new AggregateError(
          failures,
          `${failures.length} wallet permission revocation${failures.length === 1 ? "" : "s"} failed.`
        )
      }
      clearStoredSliceWalletAccount(storage)
      return account !== undefined
    },
    rotateGrant: (
      ...args: Parameters<SliceWalletChainRuntime["rotateGrant"]>
    ) => getChainRuntime().rotateGrant(...args),
    sendCalls: async (
      calls: Parameters<SliceWalletChainRuntime["sendCalls"]>[0],
      requestedId?: Parameters<SliceWalletChainRuntime["sendCalls"]>[1],
      paymasterService?: Parameters<SliceWalletChainRuntime["sendCalls"]>[2],
      chainId = activeChainId
    ) => {
      const id = reserveCallId(requestedId)
      try {
        return await getChainRuntime(chainId).sendCalls(
          calls,
          id,
          paymasterService
        )
      } finally {
        reservedCallIds.delete(id)
      }
    },
    sendCallsOrAuthorizeManagement: (
      calls: Parameters<
        SliceWalletChainRuntime["sendCallsOrAuthorizeManagement"]
      >[0],
      chainId: number,
      management?: SliceWalletFrameSession,
      onSubmitted?: (userOperationHash: Hex) => void
    ) =>
      getChainRuntime(chainId).sendCallsOrAuthorizeManagement(
        calls,
        management,
        onSubmitted
      ),
    signMessage: (
      ...args: Parameters<SliceWalletChainRuntime["signMessage"]>
    ) => getChainRuntime().signMessage(...args),
    signTypedData: (
      ...args: Parameters<SliceWalletChainRuntime["signTypedData"]>
    ) => getChainRuntime().signTypedData(...args),
    supportedChainIds: Object.freeze([...chainConfigs.keys()]),
    switchAccount,
    switchChain: (chainId: number) => {
      const runtime = getChainRuntime(chainId)
      if (activeChainId === chainId) return
      ceremonyBroker.cancel()
      const previous = runtimes.get(activeChainId)
      activeChainId = chainId
      previous?.syncRootSurface()
      runtime.syncRootSurface()
    },
    waitForSuccessfulUserOperation: (hash: Hex, chainId = activeChainId) =>
      getChainRuntime(chainId).waitForSuccessfulUserOperation(hash)
  }
}
