import { type Address, getAddress, type Hex, isAddress, isHex } from "viem"
import { privateKeyToAccount } from "viem/accounts"
import { createSliceWalletKernelAccount } from "../account"
import { registerRecoveredSliceWalletCredential } from "../ceremony/recoveryClient"
import { createSliceWalletCeremonyKernelAccount } from "../ceremony/rootAccountClient"
import {
  assertSliceWalletAccountIndex,
  createSliceWalletRecoveryKeyGuardians,
  resolveSliceWalletRecoveryAccount,
  type SliceKernelInstall,
  type SliceWalletRecoveryGuardians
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
  getRecoveryState
} from "../recovery"
import { parseSliceWalletRecoveryCode } from "../recoveryCode"
import { getSliceWalletCredentialIdHash } from "../registry"
import type {
  CreateSliceWalletRecoveryRuntimeParameters,
  SliceWalletPendingIdHandoff,
  SliceWalletPendingRecovery,
  SliceWalletRecoveredRoot,
  SliceWalletRecoveryChainStatus,
  SliceWalletRecoveryRuntime,
  SliceWalletRecoverySession
} from "../types/recoveryRuntime"
import { connectSliceWalletRecoveryChain } from "./chain"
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
import { createSliceWalletRecoveryUnavailableNotice } from "./flow"
import {
  canExecuteSliceWalletRecoveryProposal,
  combineSliceWalletRecoveryTiming,
  planSliceWalletRecoveryStart
} from "./progress"
import {
  checkpointSliceWalletRecoveryProposal,
  loadSliceWalletRecoverySession,
  retryExpiredRegistryChallenge,
  saveSliceWalletRecoverySession
} from "./session"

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
    sibling === undefined ||
    sibling.proposals.length === 0 ||
    sibling.phase === "verified" ||
    sibling.account.toLowerCase() !== account.toLowerCase()
  ) {
    return null
  }
  return {
    account,
    credentialId: sibling.temporaryCredential.credentialId,
    credentialPublicKey: sibling.temporaryCredential.credentialPublicKey,
    proposals: sibling.proposals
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
    return parsed as SliceWalletPendingIdHandoff
  } catch {
    return null
  }
}

/**
 * Recovery with a recovery key, wherever it runs: the key stays in this
 * closure, is never persisted or posted, and pays every recovery transaction
 * from its own address. Only proposals and checkpoints reach `storage`.
 *
 * One recovery rotates the root on two chains together: the authorization
 * chain, where the account's sign-ins are verified and recorded, and the
 * wallet chain, for control of the wallet. Each gets its own timelocked
 * proposal with the same delay, sent when recovery starts and executed
 * together when it finishes.
 */
export const createSliceWalletRecoveryRuntime = async ({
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
  let recoveryPrivateKey: Hex | null = null
  let guardianAddress: Address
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
    const recoveryKey = privateKeyToAccount(code.recoveryPrivateKey).address
    const keyGuardians = createSliceWalletRecoveryKeyGuardians(recoveryKey)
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
    recoveryPrivateKey = code.recoveryPrivateKey
    guardianAddress = recoveryKey
    recoveryGuardians = keyGuardians
    registeredRootCredential = credential
  }

  // The authorization chain first: sign-ins move with it.
  const chainIds = [...new Set([authorizations.chainId, walletChainId])]
  const chains = await Promise.all(
    chainIds.map((chainId) =>
      connectSliceWalletRecoveryChain({
        account,
        accountIndex,
        chainId,
        connect,
        factoryVersion,
        guardianAddress,
        initialConfig,
        recoveryGuardians,
        recoveryPrivateKey,
        registeredRootCredential,
        wallet: source.kind === "wallet" ? source.provider : null
      })
    )
  )
  const [authorizationChain] = chains
  const walletChain = chains.at(-1)
  if (authorizationChain === undefined || walletChain === undefined) {
    throw new Error("Recovery needs a chain to run on.")
  }
  const permissionId = authorizationChain.permissionId
  if (chains.some((chain) => chain.recoveryEoa.address !== guardianAddress)) {
    throw new Error("The recovery signer does not match its private key.")
  }
  const signerKind = source.kind === "wallet" ? "wallet" : "key"
  const sessionSigner =
    source.kind === "wallet" ? { signer: "wallet" as const } : {}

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
  /** The session that recorded this account's proposals. */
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
        "invalidatedEpoch" | "phase"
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
  /** Each chain's recorded proposal state, read from the chain. */
  const readProposals = (pending: SliceWalletPendingRecovery | null) =>
    Promise.all(
      chains.map(async (chain) => {
        const record = pending?.proposals.find(
          ({ chainId }) => chainId === chain.chainId
        )
        const [proposal, block] = await Promise.all([
          record === undefined
            ? null
            : getRecoveryState({
                account,
                callData: record.callData,
                client: chain.publicClient,
                nonce: BigInt(record.nonce),
                permissionId: record.permissionId
              }),
          chain.publicClient.getBlock()
        ])
        return {
          blockTimestamp: block.timestamp,
          chain,
          chainId: chain.chainId,
          proposal,
          record
        }
      })
    )

  const readAuthorizationEpoch = () =>
    authorizations.readEpoch(authorizationChain.publicClient, account)
  const readRootPublicKeys = () =>
    Promise.all(chains.map((chain) => chain.readRootPublicKey()))
  const verifyRoot = (publicKey: Hex) =>
    verifySliceWalletRecoveredRoot({ publicKey, readRootPublicKeys })
  const createRecoveredRootAccount = (
    chain: (typeof chains)[number],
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
  const rotationCalls = (
    chain: (typeof chains)[number],
    credential: { credentialIdHash: Hex; publicKey: Hex }
  ) =>
    buildRecoveryRotationCalls(credential, {
      chainId: chain.chainId,
      factoryVersion
    })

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
      const pending = loadPending()
      if (pending === null)
        throw new Error("No local recovery proposal exists.")
      const replacement = {
        credentialIdHash: getSliceWalletCredentialIdHash(pending.credentialId),
        publicKey: pending.credentialPublicKey
      }
      // Every chain is checked before anything is sent: the rotations land
      // together, or none is sent.
      const plans = await Promise.all(
        (await readProposals(pending)).map(
          async ({ blockTimestamp, chain, proposal, record }) => {
            if (
              record === undefined ||
              proposal === null ||
              !canExecuteSliceWalletRecoveryProposal(proposal, blockTimestamp)
            ) {
              throw new Error(
                `The recovery proposal on ${chain.chain.name} is not executable yet or has expired.`
              )
            }
            const calls = rotationCalls(chain, replacement)
            await assertSliceWalletRecoveryProposalCallData({
              encodeCalls: (candidateCalls) =>
                chain.recoveryAccount.encodeCalls(candidateCalls),
              proposedCallData: record.callData,
              rotationCalls: calls
            })
            return { calls, chain, pendingHere: proposal.status === "pending" }
          }
        )
      )
      // An executed proposal sends nothing; only a pending one needs funds.
      for (const { calls, chain, pendingHere } of plans) {
        if (!pendingHere) continue
        const funding = await chain.fundTransaction()
        await chain.fundDeposit(funding.depositShortfall)
        await executeSliceWalletRecoveryRotation({
          chainId: chain.chainId,
          gas: chain.toUserOperationGas(funding),
          recoveryAccount: chain.recoveryAccount,
          rotationCalls: calls,
          rotationPending: true,
          submit: (userOperation) => chain.submit(userOperation)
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
      updateCheckpoint({ phase: "rotation_executed" })
    },
    factoryVersion,
    getStatus: async () => {
      const pending = loadPending()
      const recoveredRoot = loadRecoveredRoot()
      const replacementKey =
        recoveredRoot?.credentialPublicKey ?? pending?.credentialPublicKey
      const proposals = await readProposals(pending)
      const chainStatuses = await Promise.all(
        proposals.map(
          async ({
            blockTimestamp,
            chain,
            proposal
          }): Promise<SliceWalletRecoveryChainStatus> => {
            const deployed = await chain.readDeployed()
            const [config, balance, funding, recovered] = await Promise.all([
              chain.readConfig(deployed),
              chain.publicClient.getBalance({
                address: chain.recoveryEoa.address
              }),
              chain.getFunding(),
              replacementKey === undefined || !deployed
                ? false
                : verifySliceWalletRecoveredRoot({
                    publicKey: replacementKey,
                    readRootPublicKeys: async () => [
                      await chain.readRootPublicKey()
                    ]
                  })
            ])
            return {
              authorization: chain.chainId === authorizationChain.chainId,
              balance,
              blockTimestamp,
              chainId: chain.chainId,
              chainName: chain.chain.name,
              config,
              deployed,
              funding,
              proposal,
              recovered
            }
          }
        )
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
        chains: chainStatuses,
        config: {
          delaySec: timing.config.delaySec,
          initialized: chainStatuses.every(({ config }) => config.initialized)
        },
        guardianAddress,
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
        pendingHandoff = {
          account,
          credentialId: registered.credentialId,
          credentialIdHash: registered.registry.credentialIdHash,
          credentialPublicKey: registered.registry.publicKey,
          phase: "registered"
        }
        storage.setItem(keys.pendingIdHandoff, JSON.stringify(pendingHandoff))
      }
      const idCredential = {
        credentialIdHash: pendingHandoff.credentialIdHash,
        publicKey: pendingHandoff.credentialPublicKey
      }
      if (pendingHandoff.phase === "registered") {
        // The recovered passkey hands the root over on each chain where it
        // still holds it; one already handed over sends nothing again.
        for (const chain of chains) {
          if (
            await verifySliceWalletRecoveredRoot({
              publicKey: idCredential.publicKey,
              readRootPublicKeys: async () => [await chain.readRootPublicKey()]
            })
          )
            continue
          const currentRoot = await createRecoveredRootAccount(
            chain,
            recoveredRoot
          )
          const funding = await chain.fundTransaction()
          await chain.fundDeposit(funding.depositShortfall)
          await chain.submit(
            await buildRecoveryUserOperation({
              account: currentRoot,
              calls: rotationCalls(chain, idCredential),
              chainId: chain.chainId,
              gas: chain.toUserOperationGas(funding)
            })
          )
        }
        pendingHandoff = { ...pendingHandoff, phase: "rotated" }
        storage.setItem(keys.pendingIdHandoff, JSON.stringify(pendingHandoff))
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
      const funding = await walletChain.fundTransaction()
      await walletChain.fundDeposit(funding.depositShortfall)
      await walletChain.submit(
        await buildRecoveryUserOperation({
          account: idRoot,
          calls: [buildRecoveryNoOpCall()],
          chainId: walletChain.chainId,
          gas: walletChain.toUserOperationGas(funding)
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
      const funding = await authorizationChain.fundTransaction()
      await authorizationChain.fundDeposit(funding.depositShortfall)
      const invalidatedEpoch =
        await invalidateSliceWalletRecoveredRootAuthorizations({
          chainId: authorizationChain.chainId,
          gas: authorizationChain.toUserOperationGas(funding),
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
    propose: async () => {
      const unavailable = await Promise.all(
        chains.map(
          async (chain) =>
            !(await chain.readConfig(await chain.readDeployed())).initialized
        )
      )
      if (unavailable.some(Boolean))
        throw createSliceWalletRecoveryUnavailableNotice(
          chains
            .filter((_, index) => unavailable[index])
            .map(({ chain }) => chain.name)
        )
      const session = loadSession()
      const pending = loadPending()
      const plan = planSliceWalletRecoveryStart(await readProposals(pending))
      const targets = chains.filter(({ chainId }) =>
        plan.chainIds.includes(chainId)
      )
      // Every chain's balance is checked first, so no passkey is created for
      // a recovery that cannot be paid for.
      const fundings = await Promise.all(
        targets.map((chain) => chain.fundTransaction())
      )
      // A recovery whose proposals reached only some chains keeps its
      // passkey for the rest.
      const credential =
        plan.resume && pending !== null
          ? { id: pending.credentialId, publicKey: pending.credentialPublicKey }
          : await createReplacementCredential({ account, accountIndex })
      const replacement = {
        credentialIdHash: getSliceWalletCredentialIdHash(credential.id),
        publicKey: credential.publicKey
      }
      const sessionCredential = {
        credentialId: credential.id,
        credentialIdHash: replacement.credentialIdHash,
        credentialPublicKey: replacement.publicKey
      }
      // Read before sending, so a session saved for another recovery refuses
      // the proposal before it exists.
      let current: SliceWalletRecoverySession =
        session ??
        ({
          accounts: [],
          chainIds,
          credentialIdHash: registeredRootCredential.credentialIdHash,
          credentialPublicKey: registeredRootCredential.publicKey,
          guardianAddress,
          idCredential: null,
          ...sessionSigner
        } satisfies SliceWalletRecoverySession)
      for (const [index, chain] of targets.entries()) {
        const funding = fundings[index] ?? (await chain.fundTransaction())
        const calls = rotationCalls(chain, replacement)
        const callData = await chain.recoveryAccount.encodeCalls(calls)
        const nonce = (await chain.recoveryAccount.getNonce()) + 1n
        await chain.fundDeposit(funding.depositShortfall)
        const userOperation = await buildRecoveryProposalUserOperation({
          account: chain.recoveryAccount,
          callData,
          chainId: chain.chainId,
          gas: chain.toUserOperationGas(funding),
          nonce
        })
        // The session records each proposal once it is sent, before its
        // receipt: a reload while it lands resumes the wait.
        await chain.submit(userOperation, (hash) => {
          current = checkpointSliceWalletRecoveryProposal({
            account,
            accountIndex,
            credential: sessionCredential,
            proposal: {
              callData,
              chainId: chain.chainId,
              nonce: nonce.toString(),
              permissionId: chain.permissionId,
              submissionHash: hash
            },
            session: current,
            storage
          })
        })
      }
      const proposed = loadPending()
      if (proposed === null)
        throw new Error("The recovery proposals were not recorded.")
      return proposed
    },
    walletChainId: walletChain.chainId
  }
}
