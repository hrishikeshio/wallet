import {
  type Address,
  createPublicClient,
  createWalletClient,
  decodeEventLog,
  formatEther,
  getAddress,
  type Hex,
  isAddress,
  isAddressEqual,
  isHex,
  type LocalAccount,
  nonceManager,
  parseGwei,
  type WalletClient
} from "viem"
import { entryPoint09Abi, entryPoint09Address } from "viem/account-abstraction"
import { privateKeyToAccount } from "viem/accounts"
import { base } from "viem/chains"
import { createSliceWalletKernelAccount } from "../account"
import { registerRecoveredSliceWalletCredential } from "../ceremony/recoveryClient"
import { createSliceWalletCeremonyKernelAccount } from "../ceremony/rootAccountClient"
import {
  assertSliceWalletAccountIndex,
  buildRecoveryPermissionInitConfig,
  resolveSliceWalletRecoveryAccount,
  type SliceKernelInstall
} from "../protocol/index"
import {
  resolveSliceWalletDeployment,
  sliceWalletKernelV4Ep09R1DeploymentProfileId
} from "../protocol/kernel"
import {
  buildRecoveryNoOpCall,
  buildRecoveryProposalUserOperation,
  buildRecoveryRotationCalls,
  buildRecoveryUserOperation,
  createRecoveryPermissionAccount,
  depositRecoveryEntryPoint,
  getRecoveryConfig,
  getRecoveryState,
  submitRecoveryHandleOps
} from "../recovery"
import { parseSliceWalletRecoveryCode } from "../recoveryCode"
import { getSliceWalletCredentialIdHash } from "../registry"
import {
  createSliceWalletRegisteredKernelAccount,
  getSliceWalletRootValidatorPublicKey
} from "../rootValidator"
import type {
  CreateSliceWalletRecoveryRuntimeParameters,
  SliceWalletPendingIdHandoff,
  SliceWalletPendingRecovery,
  SliceWalletRecoveredRoot,
  SliceWalletRecoveryFunding,
  SliceWalletRecoveryRuntime,
  SliceWalletRecoverySession,
  SliceWalletRecoverySiblingPhase
} from "../types/recoveryRuntime"
import {
  readSliceWalletRecoveryCompletion,
  recordSliceWalletRecoveryCompletion,
  verifySliceWalletRecoveredRoot
} from "./completion"
import {
  assertSliceWalletRecoveryProposalCallData,
  executeSliceWalletRecoveryRotation,
  invalidateSliceWalletRecoveredRootAuthorizations
} from "./execution"
import { createSliceWalletRecoveryNotice } from "./flow"
import { canExecuteSliceWalletRecoveryProposal } from "./progress"
import {
  checkpointSliceWalletRecoveryProposal,
  loadSliceWalletRecoverySession,
  retryExpiredRegistryChallenge,
  saveSliceWalletRecoverySession
} from "./session"
import { createSliceWalletRecoveryWalletSigner } from "./wallet"

const recoveryGas = {
  callGasLimit: 700_000n,
  preVerificationGas: 150_000n,
  verificationGasLimit: 3_000_000n
}
const outerGas = 7_000_000n

/** Retry journals, kept beside the session so a reload resumes each step. */
export const sliceWalletRecoveryStorageKeys = {
  pending: (account: Address) =>
    `slice-wallet-recovery:${account.toLowerCase()}`,
  pendingIdHandoff: (account: Address) =>
    `slice-wallet-id-handoff:${account.toLowerCase()}`,
  recoveredRoot: (account: Address) =>
    `slice-wallet-recovered-root:${account.toLowerCase()}`
}

export const parseSliceWalletPendingRecovery = (
  value: string | null
): SliceWalletPendingRecovery | null => {
  if (value === null) return null
  try {
    const parsed = JSON.parse(value) as Partial<SliceWalletPendingRecovery>
    if (
      !isAddress(parsed.account ?? "") ||
      !isHex(parsed.callData ?? "", { strict: true }) ||
      typeof parsed.credentialId !== "string" ||
      parsed.credentialId.length === 0 ||
      !isHex(parsed.credentialPublicKey ?? "", { strict: true }) ||
      typeof parsed.nonce !== "string" ||
      !/^\d+$/.test(parsed.nonce) ||
      !isHex(parsed.permissionId ?? "", { strict: true }) ||
      !isHex(parsed.submissionHash ?? "", { strict: true })
    ) {
      return null
    }
    return parsed as SliceWalletPendingRecovery
  } catch {
    return null
  }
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
    sibling?.proposal === null ||
    sibling === undefined ||
    sibling.phase === "verified" ||
    sibling.account.toLowerCase() !== account.toLowerCase() ||
    session === null
  ) {
    return null
  }
  return {
    account,
    callData: sibling.proposal.callData,
    credentialId: (sibling.temporaryCredential ?? session.temporaryCredential)
      .credentialId,
    credentialPublicKey: (
      sibling.temporaryCredential ?? session.temporaryCredential
    ).credentialPublicKey,
    nonce: sibling.proposal.nonce,
    permissionId: sibling.proposal.permissionId,
    submissionHash: sibling.proposal.submissionHash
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
      (parsed.phase !== "registered" &&
        parsed.phase !== "rotated" &&
        parsed.phase !== "submitting_rotation")
    ) {
      return null
    }
    return parsed as SliceWalletPendingIdHandoff
  } catch {
    return null
  }
}

/**
 * Recovery with a recovery key, wherever it runs: the key stays in this
 * closure, is never persisted or posted, and pays every recovery transaction
 * from its own address. Only proposals and checkpoints reach `storage`.
 */
export const createSliceWalletRecoveryRuntime = async ({
  authorizations,
  connect,
  createReplacementCredential,
  handoff,
  rpId,
  source,
  storage
}: CreateSliceWalletRecoveryRuntimeParameters): Promise<SliceWalletRecoveryRuntime> => {
  let account: Address
  let accountIndex: number
  let chainId: number
  let factoryVersion: string
  let recoveryPermissionId: Hex | null
  let recoveryPrivateKey: Hex | null = null
  let recoverySignerAddress: Address
  let initialConfig: readonly SliceKernelInstall[]
  let registeredRootCredential: {
    credentialIdHash: Hex
    publicKey: Hex
  }
  if (source.kind === "bundle") {
    const deployment = resolveSliceWalletDeployment({
      chainId: source.payload.chainId,
      factoryVersion: source.payload.factoryVersion
    })
    if (
      source.payload.chainId !== base.id ||
      !/^\d+$/.test(source.payload.accountIndex) ||
      source.payload.factory.toLowerCase() !== deployment.factory.toLowerCase()
    ) {
      throw new Error("The recovery bundle uses unsupported wallet constants.")
    }
    const encodedAccountIndex = assertSliceWalletAccountIndex(
      Number(source.payload.accountIndex)
    )
    accountIndex = assertSliceWalletAccountIndex(
      source.accountIndex ?? encodedAccountIndex
    )
    chainId = source.payload.chainId
    factoryVersion = deployment.profile.id
    recoveryPermissionId = source.payload.recoveryPermissionId
    recoveryPrivateKey = source.payload.recoveryPrivateKey
    recoverySignerAddress = source.payload.recoverySignerAddress
    registeredRootCredential = {
      credentialIdHash: getSliceWalletCredentialIdHash(
        source.payload.credentialId
      ),
      publicKey: source.payload.credentialPublicKey
    }
    const resolved = await resolveSliceWalletRecoveryAccount({
      account: source.payload.account,
      accountIndex: encodedAccountIndex,
      chainId,
      credential: registeredRootCredential,
      factoryVersion,
      index: BigInt(accountIndex),
      recoverySignerAddress
    })
    account = resolved.account
    initialConfig = resolved.initConfig
  } else if (source.kind === "wallet") {
    const identity = source.account
    if (!source.allowedChainIds.includes(identity.chainId)) {
      throw new Error(`Recovery is not enabled for chain ${identity.chainId}.`)
    }
    // A deployed account: its creation, read from the chain, is exact.
    account = getAddress(identity.account)
    accountIndex = assertSliceWalletAccountIndex(identity.accountIndex)
    chainId = identity.chainId
    factoryVersion = resolveSliceWalletDeployment({
      chainId,
      factoryVersion: identity.factoryVersion
    }).profile.id
    initialConfig = identity.initConfig
    recoveryPermissionId = null
    recoverySignerAddress = getAddress(source.signerAddress)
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
    const recoverySigner = privateKeyToAccount(code.recoveryPrivateKey).address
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
      recoverySignerAddress: recoverySigner
    })
    account = resolved.account
    initialConfig = resolved.initConfig
    chainId = code.chainId
    recoveryPermissionId = null
    recoveryPrivateKey = code.recoveryPrivateKey
    recoverySignerAddress = recoverySigner
    registeredRootCredential = credential
  }

  const network = connect(chainId)
  const publicClient = createPublicClient({
    chain: network.chain,
    transport: network.transport
  })
  if ((await publicClient.getChainId()) !== chainId) {
    throw new Error("The RPC chain does not match the recovery data.")
  }
  // The recovery signer signs every recovery operation and pays for it: the
  // recovery key in this page, or the user's own wallet.
  let recoveryEoa: LocalAccount
  let walletClient: WalletClient
  let prepareTransaction = async () => {}
  if (source.kind === "wallet") {
    const wallet = createSliceWalletRecoveryWalletSigner({
      address: recoverySignerAddress,
      chain: network.chain,
      provider: source.provider
    })
    recoveryEoa = wallet.account
    walletClient = wallet.walletClient
    prepareTransaction = wallet.prepareTransaction
  } else {
    if (recoveryPrivateKey === null) {
      throw new Error("The recovery key is missing.")
    }
    // Sends are sequential (a deposit, then the operation); the nonce manager
    // keeps them ordered even when the RPC answers a nonce read from a cache.
    recoveryEoa = privateKeyToAccount(recoveryPrivateKey, { nonceManager })
    walletClient = createWalletClient({
      account: recoveryEoa,
      chain: network.chain,
      transport: network.transport
    })
  }
  if (!isAddressEqual(recoveryEoa.address, recoverySignerAddress)) {
    throw new Error("The recovery signer does not match its private key.")
  }
  const signerKind = source.kind === "wallet" ? "wallet" : "key"
  const sessionSigner =
    source.kind === "wallet" ? { signer: "wallet" as const } : {}
  const recoveryInit = await buildRecoveryPermissionInitConfig({
    chainId,
    client: publicClient,
    factoryVersion,
    recoverySignerAddress: recoveryEoa.address
  })
  if (initialConfig.length === 0) {
    const accountCode = await publicClient.getCode({ address: account })
    if (!accountCode || accountCode === "0x") {
      throw new Error(
        "This account has not installed recovery. Connect with a passkey and add recovery before using a recovery key."
      )
    }
  }
  const rootAccount = await createSliceWalletRegisteredKernelAccount({
    address: account,
    chainId,
    client: publicClient,
    credential: registeredRootCredential,
    factoryVersion,
    index: BigInt(accountIndex),
    initConfig: initialConfig
  })
  if (rootAccount.address.toLowerCase() !== account.toLowerCase()) {
    throw new Error("The recovery bundle does not derive its wallet account.")
  }
  const recoveryAccount = await createRecoveryPermissionAccount({
    address: account,
    accountIndex: BigInt(accountIndex),
    chainId,
    client: publicClient,
    credential: registeredRootCredential,
    factoryVersion,
    getFactoryArgs: () => rootAccount.getFactoryArgs(),
    recoverySigner: recoveryEoa,
    recoverySignerAddress: recoveryEoa.address
  })
  const permissionId = recoveryPermissionId ?? recoveryInit.permissionId
  if (recoveryAccount.recoveryPermissionId !== permissionId) {
    throw new Error("The recovery key does not match the installed permission.")
  }

  const keys = {
    pending: sliceWalletRecoveryStorageKeys.pending(account),
    pendingIdHandoff: sliceWalletRecoveryStorageKeys.pendingIdHandoff(account),
    recoveredRoot: sliceWalletRecoveryStorageKeys.recoveredRoot(account)
  }
  const loadSession = () =>
    loadSliceWalletRecoverySession({
      chainId,
      credentialIdHash: registeredRootCredential.credentialIdHash,
      credentialPublicKey: registeredRootCredential.publicKey,
      recoverySignerAddress,
      storage
    })
  const loadRecoveredRoot = () =>
    parseSliceWalletRecoveredRoot(storage.getItem(keys.recoveredRoot))
  const loadPending = () => {
    const session = loadSession()
    if (
      session?.accounts.some(
        (candidate) =>
          candidate.accountIndex === accountIndex &&
          candidate.account.toLowerCase() === account.toLowerCase() &&
          candidate.phase === "verified"
      )
    ) {
      return null
    }
    const pending = restoreSliceWalletPendingRecovery({
      account,
      accountIndex,
      session
    })
    if (pending !== null) return pending
    const legacy = parseSliceWalletPendingRecovery(
      storage.getItem(keys.pending)
    )
    return legacy?.account.toLowerCase() === account.toLowerCase()
      ? legacy
      : null
  }
  const updateSessionPhase = (
    session: SliceWalletRecoverySession,
    phase: SliceWalletRecoverySiblingPhase,
    proposal = session.accounts.find(
      (candidate) => candidate.accountIndex === accountIndex
    )?.proposal ?? null
  ) => {
    const existing = session.accounts.find(
      (candidate) => candidate.accountIndex === accountIndex
    )
    const next = {
      ...session,
      accounts: [
        ...session.accounts.filter(
          (candidate) => candidate.accountIndex !== accountIndex
        ),
        {
          ...existing,
          account,
          accountIndex,
          phase,
          proposal
        }
      ].sort((left, right) => left.accountIndex - right.accountIndex)
    } satisfies SliceWalletRecoverySession
    saveSliceWalletRecoverySession(storage, next)
    return next
  }
  const ensureRecoveredSession = (recoveredRoot: SliceWalletRecoveredRoot) => {
    const session = loadSession() ?? {
      accounts: [],
      chainId,
      credentialIdHash: registeredRootCredential.credentialIdHash,
      credentialPublicKey: registeredRootCredential.publicKey,
      recoverySignerAddress,
      idCredential: null,
      ...sessionSigner,
      temporaryCredential: {
        credentialId: recoveredRoot.credentialId,
        credentialIdHash: getSliceWalletCredentialIdHash(
          recoveredRoot.credentialId
        ),
        credentialPublicKey: recoveredRoot.credentialPublicKey
      }
    }
    const existing = session.accounts.find(
      (candidate) => candidate.accountIndex === accountIndex
    )
    if (existing !== undefined) {
      if (existing.account.toLowerCase() !== account.toLowerCase()) {
        throw new Error(
          "The saved recovery checkpoint belongs to another account."
        )
      }
      return session
    }
    return updateSessionPhase(session, "rotation_executed", null)
  }

  const getFunding = async (): Promise<SliceWalletRecoveryFunding> => {
    const fees = await publicClient.estimateFeesPerGas()
    const maxFeePerGas = fees.maxFeePerGas ?? parseGwei("1")
    const maxPriorityFeePerGas = fees.maxPriorityFeePerGas ?? parseGwei("0.1")
    const accountDeposit = await publicClient.readContract({
      abi: entryPoint09Abi,
      address: entryPoint09Address,
      args: [account],
      functionName: "balanceOf"
    })
    const targetDeposit =
      (recoveryGas.callGasLimit +
        recoveryGas.preVerificationGas +
        recoveryGas.verificationGasLimit) *
      maxFeePerGas *
      2n
    const depositShortfall =
      accountDeposit >= targetDeposit ? 0n : targetDeposit - accountDeposit
    const outerGasCost = outerGas * maxFeePerGas * 2n
    return {
      depositShortfall,
      maxFeePerGas,
      maxPriorityFeePerGas,
      operationGas: recoveryGas,
      requiredEoaBalance: depositShortfall + outerGasCost
    }
  }

  /** Every transaction re-checks the key's balance and names the shortfall. */
  const fundTransaction = async () => {
    const funding = await getFunding()
    const balance = await publicClient.getBalance({
      address: recoveryEoa.address
    })
    if (balance < funding.requiredEoaBalance) {
      throw new Error(
        `Fund ${recoveryEoa.address} with at least ${formatEther(
          funding.requiredEoaBalance - balance
        )} ETH.`
      )
    }
    return funding
  }

  const fundDeposit = async (depositShortfall: bigint) => {
    if (depositShortfall === 0n) return
    await prepareTransaction()
    const hash = await depositRecoveryEntryPoint({
      account,
      value: depositShortfall,
      walletClient
    })
    await publicClient.waitForTransactionReceipt({
      checkReplacement: false,
      hash
    })
  }

  const toUserOperationGas = (funding: SliceWalletRecoveryFunding) => ({
    ...recoveryGas,
    maxFeePerGas: funding.maxFeePerGas,
    maxPriorityFeePerGas: funding.maxPriorityFeePerGas
  })

  const submit = async (
    userOperation: Parameters<
      typeof submitRecoveryHandleOps
    >[0]["userOperation"]
  ) => {
    await prepareTransaction()
    const hash = await submitRecoveryHandleOps({
      beneficiary: recoveryEoa.address,
      gas: outerGas,
      userOperation,
      walletClient
    })
    // Receipts only: a read-only RPC may not serve transactions by hash.
    const receipt = await publicClient.waitForTransactionReceipt({
      checkReplacement: false,
      hash
    })
    if (receipt.status !== "success") {
      throw new Error("EntryPoint recovery transaction reverted.")
    }
    const operation = receipt.logs
      .map((log) => {
        try {
          return decodeEventLog({
            abi: entryPoint09Abi,
            data: log.data,
            topics: log.topics
          })
        } catch {
          return null
        }
      })
      .find((event) => event?.eventName === "UserOperationEvent")
    if (
      operation?.eventName !== "UserOperationEvent" ||
      !operation.args.success
    ) {
      throw new Error("EntryPoint recovery user operation failed.")
    }
    return hash
  }

  // Sign-ins revoke on the authorization chain alone. Only a recovery there
  // makes the recovered passkey the root that may advance the epoch.
  const canSignOutApps = chainId === authorizations.chainId
  let authorizationClient: Promise<typeof publicClient> | undefined
  const connectAuthorizationChain = async () => {
    if (canSignOutApps) return publicClient
    const authorizationNetwork = connect(authorizations.chainId)
    const client = createPublicClient({
      chain: authorizationNetwork.chain,
      transport: authorizationNetwork.transport
    })
    if ((await client.getChainId()) !== authorizations.chainId) {
      throw new Error("The RPC chain does not match the authorization chain.")
    }
    return client
  }
  const readAuthorizationEpoch = async () => {
    authorizationClient ??= connectAuthorizationChain().catch((error) => {
      authorizationClient = undefined
      throw error
    })
    return authorizations.readEpoch(await authorizationClient, account)
  }
  const readRootPublicKey = () =>
    getSliceWalletRootValidatorPublicKey({
      account,
      chainId,
      client: publicClient,
      factoryVersion
    })
  const createRecoveredRootAccount = (
    recoveredRoot: SliceWalletRecoveredRoot
  ) =>
    createSliceWalletKernelAccount({
      address: account,
      chainId,
      client: publicClient,
      credential: {
        id: recoveredRoot.credentialId,
        publicKey: recoveredRoot.credentialPublicKey
      },
      factoryVersion,
      rpId
    })
  /** The recovered root, with any requested sign-out confirmed onchain. */
  const requireRecoveredRoot = async (action: string) => {
    const recoveredRoot = loadRecoveredRoot()
    if (recoveredRoot === null) {
      throw new Error(`Execute recovery before ${action}.`)
    }
    ensureRecoveredSession(recoveredRoot)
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
      session: ensureRecoveredSession(recoveredRoot),
      storage
    })
    storage.removeItem(keys.pending)
    storage.removeItem(keys.pendingIdHandoff)
    storage.removeItem(keys.recoveredRoot)
  }

  return {
    account,
    accountIndex,
    chainId,
    completeInPlace: async (register) => {
      const recoveredRoot = await requireRecoveredRoot("finishing it")
      if (
        !(await verifySliceWalletRecoveredRoot({
          publicKey: recoveredRoot.credentialPublicKey,
          readRootPublicKey
        }))
      ) {
        throw new Error("The recovered passkey is not yet the account's root.")
      }
      const root = await createRecoveredRootAccount(recoveredRoot)
      await retryExpiredRegistryChallenge(() =>
        register({
          account,
          accountIndex,
          chainId,
          credential: {
            id: recoveredRoot.credentialId,
            publicKey: recoveredRoot.credentialPublicKey
          },
          factoryVersion,
          recoveryPermissionId: permissionId,
          recoverySignerAddress: recoveryEoa.address,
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
      const pending = loadPending()
      if (pending === null)
        throw new Error("No local recovery proposal exists.")
      const state = await getRecoveryState({
        account,
        callData: pending.callData,
        client: publicClient,
        nonce: BigInt(pending.nonce),
        permissionId: pending.permissionId
      })
      const block = await publicClient.getBlock()
      if (!canExecuteSliceWalletRecoveryProposal(state, block.timestamp)) {
        throw new Error(
          "The recovery proposal is not executable yet or has expired."
        )
      }
      const calls = buildRecoveryRotationCalls(
        {
          credentialIdHash: getSliceWalletCredentialIdHash(
            pending.credentialId
          ),
          publicKey: pending.credentialPublicKey
        },
        { chainId, factoryVersion }
      )
      await assertSliceWalletRecoveryProposalCallData({
        encodeCalls: (candidateCalls) =>
          recoveryAccount.encodeCalls(candidateCalls),
        invalidationCall: authorizations.invalidationCall,
        proposedCallData: pending.callData,
        rotationCalls: calls
      })
      // An executed proposal sends nothing; only a pending one needs funds.
      if (state.status === "pending") {
        const funding = await fundTransaction()
        await fundDeposit(funding.depositShortfall)
        await executeSliceWalletRecoveryRotation({
          chainId,
          gas: toUserOperationGas(funding),
          recoveryAccount,
          rotationCalls: calls,
          rotationPending: true,
          submit
        })
      }
      storage.setItem(
        keys.recoveredRoot,
        JSON.stringify({
          account,
          credentialId: pending.credentialId,
          credentialPublicKey: pending.credentialPublicKey
        } satisfies SliceWalletRecoveredRoot)
      )
      storage.removeItem(keys.pending)
      const session = loadSession()
      if (session !== null) updateSessionPhase(session, "rotation_executed")
    },
    factoryVersion,
    getStatus: async () => {
      const [config, balance, block, funding] = await Promise.all([
        getRecoveryConfig({
          account,
          client: publicClient,
          permissionId
        }),
        publicClient.getBalance({ address: recoveryEoa.address }),
        publicClient.getBlock(),
        getFunding()
      ])
      const pending = loadPending()
      const recoveredRoot = loadRecoveredRoot()
      const proposal =
        pending === null
          ? null
          : await getRecoveryState({
              account,
              callData: pending.callData,
              client: publicClient,
              nonce: BigInt(pending.nonce),
              permissionId: pending.permissionId
            })
      const completion = await readSliceWalletRecoveryCompletion({
        account,
        accountIndex,
        invalidatedEpoch: recoveredRoot?.invalidatedEpoch,
        readAuthorizationEpoch,
        readRootPublicKey,
        session: loadSession()
      })
      return {
        ...completion,
        balance,
        blockTimestamp: block.timestamp,
        canSignOutApps,
        config,
        funding,
        pending,
        proposal,
        recoveredRoot: completion.completed ? null : recoveredRoot,
        recoverySignerAddress: recoveryEoa.address,
        signer: signerKind
      }
    },
    handoffToId: async () => {
      if (handoff === undefined) {
        throw new Error("This recovery has no Slice ID origin to hand off to.")
      }
      const idOrigin = new URL(handoff.idOrigin).origin
      const ceremonyMode = handoff.ceremonyMode ?? "popup"
      const recoveredRoot = await requireRecoveredRoot(
        "moving the root to Slice ID"
      )
      const currentRoot = await createRecoveredRootAccount(recoveredRoot)
      let pendingHandoff = parsePendingIdHandoff(
        storage.getItem(keys.pendingIdHandoff)
      )
      if (pendingHandoff === null) {
        const registered = await retryExpiredRegistryChallenge(() =>
          registerRecoveredSliceWalletCredential({
            account,
            accountIndex,
            ceremonyBroker: handoff.ceremonyBroker,
            ceremonyMode,
            chainId,
            document: handoff.document,
            factoryVersion,
            idOrigin,
            recoveryPermissionId: permissionId,
            recoverySignerAddress: recoveryEoa.address,
            signMessage: (message) => currentRoot.signMessage({ message }),
            window: handoff.window
          })
        )
        pendingHandoff = {
          account,
          credentialId: registered.credentialId,
          credentialIdHash: registered.registry.credentialIdHash,
          credentialPublicKey: registered.registry.publicKey,
          phase: "registered"
        }
        storage.setItem(keys.pendingIdHandoff, JSON.stringify(pendingHandoff))
      }
      const idRoot = await createSliceWalletCeremonyKernelAccount({
        address: account,
        ceremonyBroker: handoff.ceremonyBroker,
        ceremonyMode,
        chainId,
        client: publicClient,
        credential: {
          credentialIdHash: pendingHandoff.credentialIdHash,
          publicKey: pendingHandoff.credentialPublicKey
        },
        document: handoff.document,
        factoryVersion,
        idOrigin,
        window: handoff.window
      })
      const funding = await fundTransaction()
      await fundDeposit(funding.depositShortfall)
      const verifyIdRoot = async () =>
        submit(
          await buildRecoveryUserOperation({
            account: idRoot,
            calls: [buildRecoveryNoOpCall()],
            chainId,
            gas: toUserOperationGas(funding)
          })
        )
      const completeHandoff = async (
        verifiedHandoff: SliceWalletPendingIdHandoff
      ) => {
        if (
          !(await verifySliceWalletRecoveredRoot({
            publicKey: verifiedHandoff.credentialPublicKey,
            readRootPublicKey
          }))
        ) {
          throw new Error("The Slice ID root handoff is not yet confirmed.")
        }
        recordCompletion(recoveredRoot, verifiedHandoff)
      }

      if (pendingHandoff.phase === "submitting_rotation") {
        if (
          await verifySliceWalletRecoveredRoot({
            publicKey: pendingHandoff.credentialPublicKey,
            readRootPublicKey
          })
        ) {
          await verifyIdRoot()
          await completeHandoff(pendingHandoff)
          return
        }
      } else if (pendingHandoff.phase === "rotated") {
        await verifyIdRoot()
        await completeHandoff(pendingHandoff)
        return
      }

      pendingHandoff = { ...pendingHandoff, phase: "submitting_rotation" }
      storage.setItem(keys.pendingIdHandoff, JSON.stringify(pendingHandoff))
      await submit(
        await buildRecoveryUserOperation({
          account: currentRoot,
          calls: buildRecoveryRotationCalls(
            {
              credentialIdHash: pendingHandoff.credentialIdHash,
              publicKey: pendingHandoff.credentialPublicKey
            },
            { chainId, factoryVersion }
          ),
          chainId,
          gas: toUserOperationGas(funding)
        })
      )
      pendingHandoff = { ...pendingHandoff, phase: "rotated" }
      storage.setItem(keys.pendingIdHandoff, JSON.stringify(pendingHandoff))
      await verifyIdRoot()
      await completeHandoff(pendingHandoff)
    },
    invalidateAuthorizations: async () => {
      if (!canSignOutApps) {
        let name = `chain ${authorizations.chainId}`
        try {
          name = connect(authorizations.chainId).chain.name
        } catch {
          /* The chain id names it. */
        }
        throw createSliceWalletRecoveryNotice(
          `Signing every app out needs this account recovered on ${name}, where its sign-ins are recorded. This recovery runs on ${network.chain.name}.`
        )
      }
      const recoveredRoot = loadRecoveredRoot()
      if (recoveredRoot === null) {
        throw new Error(
          "Execute recovery before invalidating app authorizations."
        )
      }
      const root = await createRecoveredRootAccount(recoveredRoot)
      const funding = await fundTransaction()
      await fundDeposit(funding.depositShortfall)
      const invalidatedEpoch =
        await invalidateSliceWalletRecoveredRootAuthorizations({
          chainId,
          gas: toUserOperationGas(funding),
          invalidationCall: authorizations.invalidationCall,
          readAuthorizationEpoch,
          rootAccount: root,
          submit
        })
      storage.setItem(
        keys.recoveredRoot,
        JSON.stringify({ ...recoveredRoot, invalidatedEpoch })
      )
      const session = ensureRecoveredSession(recoveredRoot)
      saveSliceWalletRecoverySession(storage, {
        ...session,
        accounts: session.accounts.map((candidate) =>
          candidate.accountIndex === accountIndex
            ? { ...candidate, invalidatedEpoch }
            : candidate
        )
      })
      return invalidatedEpoch
    },
    propose: async () => {
      const funding = await fundTransaction()
      // The key's balance is checked first, so no passkey is created for a
      // proposal that cannot be paid for.
      const credential = await createReplacementCredential({
        account,
        accountIndex,
        chainId
      })
      const replacement = {
        credentialIdHash: getSliceWalletCredentialIdHash(credential.id),
        publicKey: credential.publicKey
      }
      const calls = buildRecoveryRotationCalls(replacement, {
        chainId,
        factoryVersion
      })
      const callData = await recoveryAccount.encodeCalls(calls)
      const nonce = (await recoveryAccount.getNonce()) + 1n
      await fundDeposit(funding.depositShortfall)
      const userOperation = await buildRecoveryProposalUserOperation({
        account: recoveryAccount,
        callData,
        chainId,
        gas: toUserOperationGas(funding),
        nonce
      })
      const submissionHash = await submit(userOperation)
      const pending: SliceWalletPendingRecovery = {
        account,
        callData,
        credentialId: credential.id,
        credentialPublicKey: replacement.publicKey,
        nonce: nonce.toString(),
        permissionId,
        submissionHash
      }
      storage.setItem(keys.pending, JSON.stringify(pending))
      const sessionCredential = {
        credentialId: credential.id,
        credentialIdHash: replacement.credentialIdHash,
        credentialPublicKey: replacement.publicKey
      }
      const session =
        loadSession() ??
        ({
          accounts: [],
          chainId,
          credentialIdHash: registeredRootCredential.credentialIdHash,
          credentialPublicKey: registeredRootCredential.publicKey,
          recoverySignerAddress,
          idCredential: null,
          ...sessionSigner,
          temporaryCredential: sessionCredential
        } satisfies SliceWalletRecoverySession)
      checkpointSliceWalletRecoveryProposal({
        account,
        accountIndex,
        credential: sessionCredential,
        proposal: {
          callData,
          nonce: nonce.toString(),
          permissionId,
          submissionHash
        },
        session,
        storage
      })
      return pending
    }
  }
}
