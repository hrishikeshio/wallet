import {
  type Address,
  BaseError,
  bytesToHex,
  createPublicClient,
  type Hex,
  hexToBigInt,
  http,
  isAddressEqual,
  keccak256,
  RpcRequestError,
  type SignableMessage,
  toHex
} from "viem"
import {
  createBundlerClient,
  formatUserOperationRequest,
  getUserOperationHash,
  type SmartAccount,
  type UserOperation
} from "viem/account-abstraction"
import { getCode } from "viem/actions"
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
import { createRootSurfaceCache } from "../ceremony/rootSurface"
import { isSliceWalletExecutionKeyRemovedError } from "../execution/utils/slicePermissionErrors"
import { acquireSignerFrame } from "../frame/client"
import { createSliceWalletPermissionAccount } from "../permissionAccount"
import {
  assertSliceWalletAuthorityDeployment,
  buildSliceWalletPermissionInstallCalls,
  buildSliceWalletPermissionRevocationCalls,
  getSliceWalletChainManifest,
  getSliceWalletP256SignerId,
  isSameSliceWalletRecoveryGuardians,
  predictSliceWalletKernelAccountAddressFromInitConfig,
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
  getWalletPolicyHash,
  serializeWalletPolicyDescriptor
} from "../protocol/policy"
import { getSliceWalletRegistryRecoveryInitConfig } from "../recovery"
import { SliceWalletRegistryRequestError } from "../registry"
import {
  getSliceWalletRootValidatorPublicKey,
  parseSliceWalletUncompressedPublicKey
} from "../rootValidator"
import type {
  SliceWalletCeremonyBroker,
  SliceWalletCeremonyExtensionInput,
  SliceWalletExtensionRoute,
  SliceWalletGenericPermission,
  SliceWalletPendingCeremony,
  SliceWalletPermissionGrant,
  SliceWalletProviderValue,
  SliceWalletPublicClient,
  SliceWalletRegistryCredential,
  SliceWalletRootSurfaceCache,
  SliceWalletSignerFrameClient
} from "../types"
import type { SliceWalletRequestPaymasterService } from "../types/bundler"
import type {
  SliceWalletProviderChainConfig,
  SliceWalletProviderConfig,
  StoredGenericGrant,
  StoredGenericGrantInstallation,
  StoredGenericGrantRotation
} from "../types/providerInternal"
import { createSliceWalletAccountBundler } from "./accountBundler"
import { createSliceWalletCallTracker } from "./callTracker"
import {
  invalidProviderRequest,
  SliceWalletProviderRpcError,
  unauthorizedProviderRequest
} from "./errors"
import { revokeSliceWalletGrantState } from "./grantRevocation"
import { toSliceWalletGenericPermissions } from "./protocol"
import { forwardSliceWalletRpc } from "./rpc"
import {
  clearStoredSliceWalletAccount,
  clearStoredSliceWalletGrant,
  clearStoredSliceWalletGrantRotation,
  deserializeStoredGenericGrantInstallationUserOperation,
  readStoredSliceWalletAccount,
  readStoredSliceWalletCall,
  readStoredSliceWalletGrant,
  readStoredSliceWalletGrantRotation,
  serializeStoredGenericGrantInstallationUserOperation,
  storedSliceWalletGrantsMatch,
  writeStoredSliceWalletAccount,
  writeStoredSliceWalletGrant,
  writeStoredSliceWalletGrantRotation
} from "./storage"

type RootAccount = Awaited<
  ReturnType<typeof createSliceWalletCeremonyKernelAccount>
>

type ActiveWallet = {
  credential: SliceWalletRegistryCredential
  rootAccount: RootAccount
}

export const deriveSliceWalletRegistryAccountAddress = async ({
  chainId,
  client,
  credential
}: Parameters<typeof getSliceWalletRegistryRecoveryInitConfig>[0]) => {
  const effectiveChainId = chainId ?? client.chain?.id ?? 8453
  const initConfig = await getSliceWalletRegistryRecoveryInitConfig({
    chainId: effectiveChainId,
    client,
    credential
  })
  return {
    address: predictSliceWalletKernelAccountAddressFromInitConfig({
      chainId: effectiveChainId,
      credential: {
        credentialIdHash: credential.credentialIdHash,
        publicKey: credential.publicKey
      },
      factoryVersion: credential.factoryVersion,
      index: BigInt(credential.accountIndex),
      ...(initConfig === undefined ? {} : { initConfig })
    }),
    initConfig
  }
}

export const assertSliceWalletRegistryAccountIdentity = async (
  parameters: Parameters<typeof deriveSliceWalletRegistryAccountAddress>[0] & {
    client: SliceWalletPublicClient
  }
) => {
  const derived = await deriveSliceWalletRegistryAccountAddress(parameters)
  if (parameters.credential.registrationKind === "existing_account") {
    // A recovered root controls the original deployed address; its new key
    // cannot reproduce that address's counterfactual deployment inputs.
    const { client, credential } = parameters
    const code = await getCode(client, { address: credential.accountAddress })
    if (code === undefined || code === "0x") {
      throw new Error("A recovered Slice Wallet account must be deployed.")
    }
    assertSliceWalletDeployedRootIdentity({
      credential,
      currentRoot: await getSliceWalletRootValidatorPublicKey({
        account: credential.accountAddress,
        chainId: parameters.chainId ?? client.chain?.id ?? 8453,
        client,
        factoryVersion: credential.factoryVersion
      })
    })
    return { ...derived, address: credential.accountAddress }
  }
  if (!isAddressEqual(derived.address, parameters.credential.accountAddress)) {
    throw new Error("Slice Wallet registry account does not match its root.")
  }
  return derived
}

export const assertSliceWalletDeployedRootIdentity = ({
  credential,
  currentRoot
}: {
  credential: Pick<SliceWalletRegistryCredential, "publicKey">
  currentRoot: Awaited<ReturnType<typeof getSliceWalletRootValidatorPublicKey>>
}) => {
  const expectedRoot = parseSliceWalletUncompressedPublicKey(
    credential.publicKey
  )
  if (
    currentRoot === null ||
    currentRoot.x !== expectedRoot.x ||
    currentRoot.y !== expectedRoot.y
  ) {
    throw new Error("Deployed Slice Wallet root does not match local metadata.")
  }
}

export const executeSliceWalletGenericGrantReplacement = async <
  Authorization,
  Result
>({
  authorize,
  commit,
  disablePredecessor,
  discardPending,
  installReplacement,
  persistPrepared,
  verifyReplacement
}: {
  authorize: () => Promise<Authorization>
  commit: (authorization: Authorization) => Promise<Result>
  disablePredecessor: () => Promise<void>
  discardPending: () => Promise<void>
  installReplacement: () => Promise<void>
  persistPrepared: (authorization: Authorization) => Promise<void>
  verifyReplacement: () => Promise<void>
}) => {
  let prepared = false
  try {
    const authorization = await authorize()
    await persistPrepared(authorization)
    prepared = true
    await installReplacement()
    await verifyReplacement()
    await disablePredecessor()
    return await commit(authorization)
  } catch (error) {
    if (!prepared) {
      try {
        await discardPending()
      } catch (discardError) {
        throw new AggregateError(
          [
            error instanceof Error
              ? error
              : new Error("Wallet permission replacement failed."),
            discardError instanceof Error
              ? discardError
              : new Error("Pending wallet permission cleanup failed.")
          ],
          "Wallet permission replacement and pending-key cleanup both failed."
        )
      }
    }
    throw error
  }
}

const genericGrantRotationPhaseOrder: Record<
  StoredGenericGrantRotation["phase"],
  number
> = {
  prepared: 0,
  "transport-pending": 1,
  submitted: 2,
  installed: 3,
  "predecessor-disabled": 4,
  "frame-committed": 5,
  "active-grant-committed": 6
}

const definiteBundlerRejectionCodes = new Set([
  -32500, -32501, -32502, -32503, -32504, -32505, -32506, -32507
])
const maximumGenericGrantRebroadcastAttempts = 3

export const isSliceWalletDefiniteBundlerRejection = (error: Error) => {
  if (!(error instanceof BaseError)) return false
  const rpcError = error.walk(
    (cause) => cause instanceof RpcRequestError
  ) as RpcRequestError | null
  return (
    rpcError !== null &&
    definiteBundlerRejectionCodes.has(rpcError.code) &&
    !/(already known|already present|mempool|replacement underpriced|underpriced)/i.test(
      rpcError.details
    )
  )
}

export const getSliceWalletGenericGrantInstallationAction = ({
  currentNonce,
  finalizedBlockNumber,
  installed,
  receipt,
  rotation
}: {
  currentNonce: bigint | null
  finalizedBlockNumber: bigint | null
  installed: boolean
  receipt: { blockNumber: bigint; success: boolean } | null
  rotation: StoredGenericGrantRotation
}): "installed" | "rebroadcast" | "retry" | "submit" | "wait" => {
  if (installed) return "installed"
  if (rotation.installation === undefined) {
    return rotation.phase === "prepared" ? "submit" : "retry"
  }
  if (receipt === null) {
    if (currentNonce === null) return "wait"
    const recordedNonce = hexToBigInt(rotation.installation.nonce)
    if (currentNonce === recordedNonce) {
      return rotation.rebroadcastAttempts >=
        maximumGenericGrantRebroadcastAttempts
        ? "retry"
        : "rebroadcast"
    }
    return currentNonce > recordedNonce ? "retry" : "wait"
  }
  return finalizedBlockNumber !== null &&
    receipt.blockNumber <= finalizedBlockNumber
    ? "retry"
    : "wait"
}

export const broadcastSliceWalletGenericGrantInstallation = async ({
  installation,
  isDefiniteTransportRejection,
  resetAmbiguous,
  resetRejected,
  transport
}: {
  installation: StoredGenericGrantInstallation
  isDefiniteTransportRejection: (error: Error) => boolean
  resetAmbiguous?: () =>
    | Promise<StoredGenericGrantRotation>
    | StoredGenericGrantRotation
  resetRejected: () =>
    | Promise<StoredGenericGrantRotation>
    | StoredGenericGrantRotation
  transport: (installation: StoredGenericGrantInstallation) => Promise<Hex>
}) => {
  try {
    const transportedHash = await transport(installation)
    if (
      transportedHash.toLowerCase() !==
      installation.userOperationHash.toLowerCase()
    ) {
      throw new Error(
        "Bundler returned a mismatched wallet permission installation hash."
      )
    }
    return transportedHash
  } catch (error) {
    if (!(error instanceof Error)) throw error
    const definite = isDefiniteTransportRejection(error)
    const reset = definite ? resetRejected : resetAmbiguous
    if (reset === undefined) throw error
    try {
      await reset()
    } catch (persistenceError) {
      throw new AggregateError(
        [error, persistenceError],
        definite
          ? "Rejected wallet permission submission could not be reset."
          : "Ambiguous wallet permission rebroadcast could not be reset."
      )
    }
    throw error
  }
}

export const submitSliceWalletGenericGrantInstallation = async <Prepared>({
  initialRotation,
  isDefiniteTransportRejection,
  prepare,
  setPhase,
  sign,
  transport
}: {
  initialRotation: StoredGenericGrantRotation
  isDefiniteTransportRejection: (error: Error) => boolean
  prepare: () => Promise<Prepared>
  sign: (prepared: Prepared) => Promise<StoredGenericGrantInstallation>
  setPhase: (
    rotation: StoredGenericGrantRotation,
    phase: StoredGenericGrantRotation["phase"],
    installation?: StoredGenericGrantInstallation | null
  ) => Promise<StoredGenericGrantRotation> | StoredGenericGrantRotation
  transport: (installation: StoredGenericGrantInstallation) => Promise<Hex>
}) => {
  const installation = await sign(await prepare())
  let transportPending: StoredGenericGrantRotation
  try {
    transportPending = await setPhase(
      initialRotation,
      "transport-pending",
      installation
    )
  } catch (error) {
    try {
      await setPhase(initialRotation, "prepared", null)
    } catch (resetError) {
      throw new AggregateError(
        [error, resetError],
        "Wallet permission pre-transport state could not be reset."
      )
    }
    throw error
  }
  await broadcastSliceWalletGenericGrantInstallation({
    installation,
    isDefiniteTransportRejection,
    resetRejected: () => setPhase(transportPending, "prepared", null),
    transport
  })
  return {
    rotation: await setPhase(transportPending, "submitted", installation)
  }
}

const normalizePreparedGenericGrantInstallation = (
  userOperation: UserOperation<"0.9">
): UserOperation<"0.9"> => {
  const {
    authorization,
    factory,
    factoryData,
    paymaster,
    paymasterData,
    paymasterPostOpGasLimit,
    paymasterVerificationGasLimit,
    ...base
  } = userOperation
  if (authorization !== undefined) {
    throw new Error(
      "Generic permission installation does not support EIP-7702 authorization."
    )
  }
  if (
    paymaster !== undefined &&
    (paymasterPostOpGasLimit === undefined ||
      paymasterVerificationGasLimit === undefined)
  ) {
    throw new Error(
      "Prepared wallet permission installation paymaster fields are incomplete."
    )
  }
  return {
    ...base,
    ...(factory === undefined
      ? {}
      : { factory, factoryData: factoryData ?? "0x" }),
    ...(paymaster === undefined
      ? {}
      : {
          paymaster,
          paymasterData: paymasterData ?? "0x",
          paymasterPostOpGasLimit,
          paymasterVerificationGasLimit
        })
  }
}

export const resumeSliceWalletGenericGrantReplacement = async ({
  clearJournal,
  disablePredecessor,
  ensureFrameCommitted,
  ensureInstalled,
  initialRotation,
  persistActiveGrant,
  setPhase,
  verifyFinalized
}: {
  clearJournal: (rotation: StoredGenericGrantRotation) => Promise<void>
  disablePredecessor: (rotation: StoredGenericGrantRotation) => Promise<void>
  ensureFrameCommitted: (rotation: StoredGenericGrantRotation) => Promise<void>
  ensureInstalled: (
    rotation: StoredGenericGrantRotation
  ) => Promise<StoredGenericGrantRotation>
  initialRotation: StoredGenericGrantRotation
  persistActiveGrant: (rotation: StoredGenericGrantRotation) => Promise<void>
  setPhase: (
    rotation: StoredGenericGrantRotation,
    phase: StoredGenericGrantRotation["phase"]
  ) => Promise<StoredGenericGrantRotation>
  verifyFinalized: (rotation: StoredGenericGrantRotation) => Promise<void>
}) => {
  let rotation = await ensureInstalled(initialRotation)
  if (
    genericGrantRotationPhaseOrder[rotation.phase] <
    genericGrantRotationPhaseOrder["predecessor-disabled"]
  ) {
    await disablePredecessor(rotation)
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

export const getSliceWalletPendingGrantPermissions = ({
  pending,
  rotation
}: {
  pending: SliceWalletFrameSession
  rotation: StoredGenericGrantRotation | null
}): readonly SliceWalletGenericPermission[] =>
  rotation !== null && sessionMatchesGrant(pending, rotation.replacement)
    ? rotation.replacement.permissions
    : toSliceWalletGenericPermissions(pending.policy)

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
  const publicClient = createPublicClient({
    chain: config.chain,
    transport: http(config.rpcUrl, { fetchFn: fetchImpl })
  })
  const receiptClient = createBundlerClient({
    chain: config.chain,
    client: publicClient,
    transport: http(config.bundlerUrl, { fetchFn: fetchImpl })
  })
  let activeWallet: ActiveWallet | null = null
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
      surfaceCache: rootSurface,
      window: browserWindow
    })
  }

  const toActiveWallet = async (credential: SliceWalletRegistryCredential) => {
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
      const activate = async (credential: SliceWalletRegistryCredential) => {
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
          let currentRoot: Awaited<
            ReturnType<typeof getSliceWalletRootValidatorPublicKey>
          >
          try {
            currentRoot = await getSliceWalletRootValidatorPublicKey({
              account: metadata.accountAddress,
              chainId: config.chain.id,
              client: publicClient,
              factoryVersion: metadata.factoryVersion
            })
          } catch {
            return null
          }
          try {
            assertSliceWalletDeployedRootIdentity({
              credential: metadata,
              currentRoot
            })
          } catch {
            clearInvalidSnapshot()
            return null
          }
        }
        try {
          return await activate(metadata)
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
    paymasterService?: SliceWalletRequestPaymasterService
  ) =>
    createSliceWalletAccountBundler({
      account,
      transportForUrl: (url) => http(url, { fetchFn: fetchImpl }),
      bundlerUrl: config.bundlerUrl,
      chain: config.chain,
      client: publicClient,
      ...(config.paymasterUrl === undefined
        ? {}
        : { defaultPaymasterUrl: config.paymasterUrl }),
      ...(paymasterService === undefined ? {} : { paymasterService })
    })

  const transportGenericGrantInstallation = (
    bundler: ReturnType<typeof createAccountBundler>,
    installation: StoredGenericGrantInstallation
  ) =>
    bundler.request(
      {
        method: "eth_sendUserOperation",
        params: [
          formatUserOperationRequest(
            deserializeStoredGenericGrantInstallationUserOperation(
              installation.userOperation
            )
          ),
          installation.entryPoint
        ]
      },
      { retryCount: 0 }
    )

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
    paymasterService?: SliceWalletRequestPaymasterService
  ) => {
    const wallet = await requireActiveWallet()
    const sendWithRootAuthority = () =>
      withRootAuthority(wallet, () =>
        createAccountBundler(
          wallet.rootAccount,
          paymasterService
        ).sendUserOperation({ calls })
      )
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
    try {
      return await createAccountBundler(
        permissionAccount,
        paymasterService
      ).sendUserOperation({ calls })
    } catch (error) {
      // Nothing was signed with a removed key: the passkey authorizes it instead.
      if (!isSliceWalletExecutionKeyRemovedError(error)) throw error
      return sendWithRootAuthority()
    }
  }

  const callTracker = createSliceWalletCallTracker({
    chainId: config.chain.id,
    crypto: browserWindow.crypto,
    getUserOperationReceipt: (hash) =>
      receiptClient.getUserOperationReceipt({ hash }),
    sendUserOperation: sendCallsWithBestAuthority,
    storage
  })

  const uninstallGrant = async (stored: StoredGenericGrant) => {
    const wallet = await requireActiveWallet()
    const session = toFrameSession(stored)
    const { calls, revoked } = await buildSliceWalletPermissionRevocationCalls({
      account: wallet.rootAccount.address,
      client: publicClient,
      enableNonce: BigInt(stored.enableNonce),
      session
    })
    if (revoked) return
    if (calls.length === 0) {
      throw new Error("Wallet permission revocation produced no calls.")
    }
    const hash = await withRootAuthority(wallet, () =>
      createAccountBundler(wallet.rootAccount).sendUserOperation({ calls })
    )
    await waitForSuccessfulUserOperation(hash)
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

  const getPermissionInstallCalls = (session: SliceWalletFrameSession) =>
    buildSliceWalletPermissionInstallCalls({
      account: session.account,
      client: publicClient,
      session
    })

  const assertPermissionInstalled = async (
    session: SliceWalletFrameSession
  ) => {
    const verification = await getPermissionInstallCalls(session)
    if (verification.calls.length !== 0) {
      throw new Error(
        "Replacement wallet permission was not installed onchain."
      )
    }
  }

  const rotationsMatch = (
    left: StoredGenericGrantRotation,
    right: StoredGenericGrantRotation
  ) =>
    left.version === right.version &&
    left.phase === right.phase &&
    left.rebroadcastAttempts === right.rebroadcastAttempts &&
    left.installation?.callDataHash.toLowerCase() ===
      right.installation?.callDataHash.toLowerCase() &&
    left.installation?.entryPoint.toLowerCase() ===
      right.installation?.entryPoint.toLowerCase() &&
    left.installation?.nonce.toLowerCase() ===
      right.installation?.nonce.toLowerCase() &&
    left.installation?.sender.toLowerCase() ===
      right.installation?.sender.toLowerCase() &&
    JSON.stringify(left.installation?.userOperation) ===
      JSON.stringify(right.installation?.userOperation) &&
    left.installation?.userOperationHash.toLowerCase() ===
      right.installation?.userOperationHash.toLowerCase() &&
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
    phase: StoredGenericGrantRotation["phase"],
    installation:
      | StoredGenericGrantInstallation
      | null
      | undefined = rotation.installation
  ) => {
    const base = {
      predecessor: rotation.predecessor,
      rebroadcastAttempts:
        phase === "prepared" ? 0 : rotation.rebroadcastAttempts,
      replacement: rotation.replacement,
      version: 1 as const
    }
    if (phase === "prepared") {
      return persistRotation({ ...base, phase })
    }
    if (phase === "submitted" || phase === "transport-pending") {
      if (installation === null || installation === undefined) {
        throw new Error(
          "Transport-pending wallet permission state requires installation identity."
        )
      }
      return persistRotation({ ...base, installation, phase })
    }
    return persistRotation({
      ...base,
      ...(installation === null || installation === undefined
        ? {}
        : { installation }),
      phase
    })
  }

  const installPermission = async (
    session: SliceWalletFrameSession,
    rotation: StoredGenericGrantRotation
  ) => {
    const installation = await getPermissionInstallCalls(session)
    if (installation.calls.length === 0) {
      return setRotationPhase(rotation, "installed")
    }
    const wallet = await requireActiveWallet()
    if (wallet.rootAccount.entryPoint.version !== "0.9") {
      throw new Error(
        "Generic permission installation requires EntryPoint 0.9."
      )
    }
    const bundler = createAccountBundler(wallet.rootAccount)
    warmRootSurface(wallet)
    const submitted = await submitSliceWalletGenericGrantInstallation({
      initialRotation: rotation,
      isDefiniteTransportRejection: isSliceWalletDefiniteBundlerRejection,
      prepare: () =>
        bundler.prepareUserOperation({
          calls: installation.calls
        }) as Promise<UserOperation<"0.9">>,
      setPhase: setRotationPhase,
      sign: async (prepared) => {
        const canonicalPrepared =
          normalizePreparedGenericGrantInstallation(prepared)
        const expectedCallData = await wallet.rootAccount.encodeCalls(
          installation.calls
        )
        if (
          !isAddressEqual(
            canonicalPrepared.sender,
            wallet.rootAccount.address
          ) ||
          canonicalPrepared.callData.toLowerCase() !==
            expectedCallData.toLowerCase()
        ) {
          throw new Error(
            "Prepared wallet permission installation identity is invalid."
          )
        }
        const request: UserOperation<"0.9"> = {
          ...canonicalPrepared,
          signature:
            await wallet.rootAccount.signUserOperation(canonicalPrepared)
        }
        const userOperation =
          serializeStoredGenericGrantInstallationUserOperation(request)
        const replay =
          deserializeStoredGenericGrantInstallationUserOperation(userOperation)
        const userOperationHash = getUserOperationHash({
          chainId: config.chain.id,
          entryPointAddress: wallet.rootAccount.entryPoint.address,
          entryPointVersion: "0.9",
          userOperation: replay
        })
        return {
          callDataHash: keccak256(userOperation.callData),
          entryPoint:
            wallet.rootAccount.entryPoint.address.toLowerCase() as Address,
          nonce: userOperation.nonce,
          sender: userOperation.sender,
          userOperation,
          userOperationHash
        }
      },
      transport: (storedInstallation) =>
        transportGenericGrantInstallation(bundler, storedInstallation)
    }).finally(keepRootSurface)
    const submittedInstallation = submitted.rotation.installation
    if (submittedInstallation === undefined) {
      throw new Error(
        "Submitted wallet permission installation identity is missing."
      )
    }
    await waitForSuccessfulUserOperation(
      submittedInstallation.userOperationHash
    )
    await assertPermissionInstalled(session)
    return setRotationPhase(submitted.rotation, "installed")
  }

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

  const assertRotationMatchesRequest = (
    rotation: StoredGenericGrantRotation,
    permissions: readonly SliceWalletGenericPermission[],
    policy: WalletPolicyDescriptor,
    activeGrant: StoredGenericGrant | null
  ) => {
    const replacementPolicy = deserializeWalletPolicyDescriptor(
      rotation.replacement.policy
    )
    const requestedWithPinnedActivation = {
      ...policy,
      validAfter: replacementPolicy.validAfter
    }
    if (
      replacementPolicy.validUntil !== policy.validUntil ||
      getWalletPolicyHash(replacementPolicy) !==
        getWalletPolicyHash(requestedWithPinnedActivation) ||
      JSON.stringify(rotation.replacement.permissions) !==
        JSON.stringify(permissions)
    ) {
      throw new Error(
        "A different generic permission rotation is already pending."
      )
    }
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

  const abandonUnavailableRotation = async (
    rotation: StoredGenericGrantRotation
  ) => {
    let terminal =
      rotation.phase === "prepared" ||
      genericGrantRotationPhaseOrder[rotation.phase] >=
        genericGrantRotationPhaseOrder.installed
    if (!terminal && rotation.installation !== undefined) {
      const installation = rotation.installation
      let receipt: Awaited<
        ReturnType<typeof receiptClient.getUserOperationReceipt>
      > | null = null
      try {
        receipt = await receiptClient.getUserOperationReceipt({
          hash: installation.userOperationHash
        })
      } catch {
        // A transport error cannot prove the recorded operation is terminal.
      }
      if (receipt !== null) {
        if (
          receipt.userOpHash.toLowerCase() !==
            installation.userOperationHash.toLowerCase() ||
          !isAddressEqual(receipt.sender, installation.sender) ||
          toHex(receipt.nonce).toLowerCase() !==
            installation.nonce.toLowerCase()
        ) {
          throw new Error(
            "Wallet permission installation receipt identity is invalid."
          )
        }
        try {
          const finalized = await publicClient.getBlock({
            blockTag: "finalized"
          })
          terminal = receipt.receipt.blockNumber <= finalized.number
        } catch {
          // A receipt is not terminal until its block is finalized.
        }
      } else {
        try {
          const wallet = await requireActiveWallet()
          terminal =
            (await wallet.rootAccount.getNonce()) >
            hexToBigInt(installation.nonce)
        } catch {
          // Without the current nonce, an absent receipt is inconclusive.
        }
      }
    }
    if (!terminal) {
      throw new Error(
        "Submitted wallet permission key is unavailable; installation is still pending."
      )
    }

    if (rotation.phase !== "prepared") {
      await uninstallGrant(rotation.replacement)
    }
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

  const reconcileRotationInstallation = async (
    rotation: StoredGenericGrantRotation,
    session: SliceWalletFrameSession
  ) => {
    const installation = await getPermissionInstallCalls(session)
    let receipt: { blockNumber: bigint; success: boolean } | null = null
    let currentNonce: bigint | null = null
    let finalizedBlockNumber: bigint | null = null
    if (rotation.installation !== undefined) {
      const wallet = await requireActiveWallet()
      if (
        !isAddressEqual(
          rotation.installation.sender,
          wallet.rootAccount.address
        ) ||
        !isAddressEqual(
          rotation.installation.entryPoint,
          wallet.rootAccount.entryPoint.address
        )
      ) {
        throw new Error(
          "Wallet permission installation identity does not match the root account."
        )
      }
      if (installation.calls.length > 0) {
        const callData = await wallet.rootAccount.encodeCalls(
          installation.calls
        )
        if (
          keccak256(callData).toLowerCase() !==
          rotation.installation.callDataHash.toLowerCase()
        ) {
          throw new Error(
            "Wallet permission installation calldata does not match its journal."
          )
        }
      }
      let result: Awaited<
        ReturnType<typeof receiptClient.getUserOperationReceipt>
      > | null = null
      try {
        result = await receiptClient.getUserOperationReceipt({
          hash: rotation.installation.userOperationHash
        })
      } catch {
        // A missing or unavailable receipt cannot prove that submission failed.
      }
      if (result !== null) {
        if (
          result.userOpHash.toLowerCase() !==
            rotation.installation.userOperationHash.toLowerCase() ||
          !isAddressEqual(result.sender, rotation.installation.sender) ||
          toHex(result.nonce).toLowerCase() !==
            rotation.installation.nonce.toLowerCase()
        ) {
          throw new Error(
            "Wallet permission installation receipt identity is invalid."
          )
        }
        receipt = {
          blockNumber: result.receipt.blockNumber,
          success: result.success
        }
      } else if (installation.calls.length > 0) {
        try {
          currentNonce = await wallet.rootAccount.getNonce()
        } catch {
          // Without the canonical nonce, a recorded operation cannot be
          // safely replayed or replaced.
        }
      }
      if (receipt !== null) {
        try {
          finalizedBlockNumber = (
            await publicClient.getBlock({ blockTag: "finalized" })
          ).number
        } catch {
          // An unavailable finalized head keeps the submitted operation pending.
        }
      }
    }
    const action = getSliceWalletGenericGrantInstallationAction({
      currentNonce,
      finalizedBlockNumber,
      installed: installation.calls.length === 0,
      receipt,
      rotation
    })
    if (action === "installed") {
      return genericGrantRotationPhaseOrder[rotation.phase] <
        genericGrantRotationPhaseOrder.installed
        ? setRotationPhase(rotation, "installed")
        : rotation
    }
    if (action === "rebroadcast") {
      const storedInstallation = rotation.installation
      if (storedInstallation === undefined) {
        throw new Error(
          "Replayable wallet permission installation identity is missing."
        )
      }
      const wallet = await requireActiveWallet()
      const bundler = createAccountBundler(wallet.rootAccount)
      const replaying = persistRotation({
        ...rotation,
        rebroadcastAttempts: rotation.rebroadcastAttempts + 1
      })
      const resetAmbiguous =
        replaying.rebroadcastAttempts >= maximumGenericGrantRebroadcastAttempts
          ? () => setRotationPhase(replaying, "prepared", null)
          : null
      await broadcastSliceWalletGenericGrantInstallation({
        installation: storedInstallation,
        isDefiniteTransportRejection: isSliceWalletDefiniteBundlerRejection,
        ...(resetAmbiguous === null ? {} : { resetAmbiguous }),
        resetRejected: () => setRotationPhase(replaying, "prepared", null),
        transport: (candidate) =>
          transportGenericGrantInstallation(bundler, candidate)
      })
      const submitted = setRotationPhase(
        replaying,
        "submitted",
        storedInstallation
      )
      await waitForSuccessfulUserOperation(storedInstallation.userOperationHash)
      await assertPermissionInstalled(session)
      return setRotationPhase(submitted, "installed")
    }
    if (action === "wait") {
      if (receipt?.success) {
        throw new Error(
          "Wallet permission installation succeeded but is not yet observable onchain."
        )
      }
      if (receipt !== null) {
        throw new Error(
          "Wallet permission installation failure is not yet finalized."
        )
      }
      throw new Error(
        "Wallet permission installation is pending; a duplicate was not submitted."
      )
    }
    if (action === "retry") {
      rotation = setRotationPhase(rotation, "prepared", null)
    }
    return installPermission(session, rotation)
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
      clearJournal: async (rotation) => {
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
      },
      disablePredecessor: (rotation) => uninstallGrant(rotation.predecessor),
      ensureFrameCommitted: (rotation) =>
        ensureRotationFrameCommitted(frame, rotation),
      ensureInstalled: async (rotation) => {
        const installed = await reconcileRotationInstallation(rotation, session)
        await assertPermissionInstalled(session)
        return installed
      },
      initialRotation,
      persistActiveGrant: async (rotation) => {
        persistAndVerifyActiveGrant(rotation.replacement)
      },
      setPhase: async (rotation, phase) => setRotationPhase(rotation, phase),
      verifyFinalized: async (rotation) => {
        const committed = await getCurrentGenericSession()
        const activeGrant = readStoredSliceWalletGrant(
          storage,
          rotation.replacement.chainId,
          rotation.replacement.account
        )
        if (
          committed === null ||
          !sessionMatchesGrant(committed, rotation.replacement) ||
          activeGrant === null ||
          !storedSliceWalletGrantsMatch(activeGrant, rotation.replacement)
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
        for (const grant of grants) {
          const id = grant.permissionId.toLowerCase()
          if (seen.has(id)) continue
          seen.add(id)
          await uninstallGrant(grant)
        }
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
    const previous = readStoredSliceWalletGrant(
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
      assertRotationMatchesRequest(
        existingRotation,
        permissions,
        policy,
        previous
      )
      return finishRotation(await getFrame(), existingRotation).then(
        (grant) =>
          grant ??
          createGrant(
            { permissions, policy },
            { ...options, reuseMatching: false }
          )
      )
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
        return toPublicGrant(previous)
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
    const result = await frame.request({
      method: "createSession",
      params: { policy }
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
        installReplacement: async () => {
          if (rotation === null) {
            throw new Error("Wallet permission rotation was not prepared.")
          }
          rotation = await reconcileRotationInstallation(rotation, session)
        },
        persistPrepared: async (authorization) => {
          const prepared = {
            phase: "prepared",
            predecessor: previous,
            rebroadcastAttempts: 0,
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
        },
        verifyReplacement: () => assertPermissionInstalled(session)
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
    const grant = await hydrateGrant()
    if (grant === null) return []
    const pending = await getPendingGenericSession()
    if (pending === null) return [toPublicGrant(grant.stored)]
    try {
      await assertPermissionInstalled(pending)
    } catch {
      return [toPublicGrant(grant.stored)]
    }
    const rotation = readStoredSliceWalletGrantRotation(
      storage,
      config.chain.id,
      grant.stored.account
    )
    const replacement = toStoredGrant({
      enableNonce: rotation?.replacement.enableNonce ?? "0",
      enableSignature: "0x",
      permissions: getSliceWalletPendingGrantPermissions({
        pending,
        rotation
      }),
      session: pending
    })
    return [toPublicGrant(grant.stored), toPublicGrant(replacement)]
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
      forwardSliceWalletRpc({
        fetch: fetchImpl,
        method,
        params,
        rpcUrl: config.rpcUrl
      }),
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
