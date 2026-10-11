import type {
  Address,
  Chain,
  EIP1193Provider,
  Hex,
  LocalAccount,
  PublicClient,
  Transport,
  TypedDataDefinition
} from "viem"
import type { UserOperation } from "viem/account-abstraction"
import type {
  SliceKernelInstall,
  SliceWalletRecoveryGuardians
} from "../protocol/index"
import type {
  SliceWalletAccountActivity,
  SliceWalletAccountActivityBatchRequest,
  SliceWalletAccountActivityBatchResponse,
  SliceWalletActivityTokenDescriptor
} from "./account"
import type { SliceWalletCeremonyMode } from "./ceremony"
import type { SliceWalletCeremonyBroker } from "./pendingCeremony"
import type {
  SliceRecoveryProposalStatus,
  SliceWalletRecoveryCall,
  SliceWalletRecoveryProposal
} from "./recovery"
import type {
  SliceWalletReplayableOperationGroup,
  SliceWalletReplayableUserOperation,
  SliceWalletRotationPayer
} from "./rotation"

/**
 * Where this browser's recovery of an account stands: its request journaled
 * (prepared, maybe awaiting approvals), its proposal recorded on every
 * chain, its rotation executed on every chain, then verified.
 */
export type SliceWalletRecoverySiblingPhase =
  | "requested"
  | "rotation_proposed"
  | "rotation_executed"
  | "verified"

/**
 * What a recovery's execution is keyed by on every chain (TimelockPolicy's
 * proposal): its calls, its nonce as a decimal string (sequence 1 of the
 * request's own key), and the recovery permission. The same on every chain.
 */
export type SliceWalletRecoveryProposalRecord = {
  callData: Hex
  nonce: string
  permissionId: Hex
}

/**
 * A recovery's request as this browser journals it, before anyone signs:
 * both replayable operations as JSON (quantities as hex), prepared once on
 * the request's own nonce key, so a retry signs and sends the same hashes.
 * Each carries its signature once signed ("0x" until then). One entry
 * covers every chain; chains whose guardians stand at another configuration
 * epoch have an entry of their own, with the same two operations under the
 * signature that names their epoch.
 */
export type SliceWalletRecoverySessionRequest = {
  /** The chains at this guardian epoch: every chain, unless epochs differ. */
  chainIds: readonly number[]
  configurationEpoch: string
  /** Records the proposal: the account's `createProposal` of the execution. */
  creation: Record<string, string>
  /** Runs the rotation once the delay passed, on these chains. */
  execution: Record<string, string>
  proposal: SliceWalletRecoveryProposalRecord
}

export type SliceWalletRecoverySessionCredential = {
  credentialId: string
  credentialIdHash: Hex
  credentialPublicKey: Hex
}

/**
 * The recovery checkpoint a browser keeps between visits. It holds no secret:
 * the recovery key is entered again whenever a step needs it.
 */
export type SliceWalletRecoverySession = {
  accounts: readonly {
    account: Address
    accountIndex: number
    invalidatedEpoch?: number
    phase: SliceWalletRecoverySiblingPhase
    /** The recovery's request; none once verified. */
    requests?: readonly SliceWalletRecoverySessionRequest[]
    /** The replacement passkey this account's recovery installs. */
    temporaryCredential: SliceWalletRecoverySessionCredential
    /** The root a verified recovery installed; set exactly when verified. */
    verifiedRootPublicKey?: Hex
  }[]
  /**
   * Every chain the recovery rotates the root on: the authorization chain
   * first, then every other chain of its environment.
   */
  chainIds: readonly number[]
  credentialIdHash: Hex
  credentialPublicKey: Hex
  /** The guardian that signs: the recovery key's address, or the wallet's. */
  guardianAddress: Address
  idCredential: SliceWalletRecoverySessionCredential | null
  /** A wallet signs this recovery; absent for a recovery key. */
  signer?: "wallet"
}

/** A started recovery: its proposal, the same on every chain, and what it installs. */
export type SliceWalletPendingRecovery = {
  account: Address
  credentialId: string
  credentialPublicKey: Hex
  proposals: readonly (SliceWalletRecoveryProposalRecord & {
    chainIds: readonly number[]
  })[]
}

/** The passkey an executed proposal installed as the account's root. */
export type SliceWalletRecoveredRoot = {
  invalidatedEpoch?: number
  account: Address
  credentialId: string
  credentialPublicKey: Hex
}

export type SliceWalletPendingIdHandoff = {
  account: Address
  credentialId: string
  credentialIdHash: Hex
  credentialPublicKey: Hex
  /** `rotated` once the Slice ID passkey is the root on every chain. */
  phase: "registered" | "rotated"
  /**
   * The recovered root's signed handover to the Slice ID passkey, one
   * replayable operation for every chain, kept until every chain ran it.
   */
  rotations?: readonly {
    chainIds: readonly number[]
    userOperation: Record<string, string>
  }[]
}

export type SliceWalletRecoveryProposalState = {
  status: SliceRecoveryProposalStatus
  validAfter: bigint
  validUntil: bigint
}

export type SliceWalletRecoveryConfig = {
  delaySec: number
  expirationSec: number
  guardian: Address
  initialized: boolean
}

/** The gas one recovery user operation may use; its price is in the funding. */
export type SliceWalletRecoveryOperationGas = {
  callGasLimit: bigint
  preVerificationGas: bigint
  verificationGasLimit: bigint
}

/**
 * What the payer's next transaction costs on a chain. Every operation a
 * recovery sends charges the account nothing: the payer, which sends
 * `handleOps` itself, pays for the transaction.
 */
export type SliceWalletRecoveryFunding = {
  maxFeePerGas: bigint
  operationGas: SliceWalletRecoveryOperationGas
  /** The balance one transaction needs, with a margin for price changes. */
  requiredEoaBalance: bigint
}

/**
 * One chain a recovery rotates the root on: its reads, and the payer that
 * deploys the account there and sends its operations against live state.
 */
export type SliceWalletRecoveryChain = {
  /**
   * Throws, naming the shortfall, unless the payer covers `transactions`
   * transactions (one by default).
   */
  assertFunded: (transactions?: number) => Promise<SliceWalletRecoveryFunding>
  chain: Chain
  chainId: number
  getFunding: () => Promise<SliceWalletRecoveryFunding>
  /** Sends `handleOps` for the account from the payer's address. */
  payer: SliceWalletRotationPayer
  permissionId: Hex
  publicClient: PublicClient<Transport, Chain>
  readConfig: (deployed: boolean) => Promise<SliceWalletRecoveryConfig>
  /** The guardian set's configuration epoch every guardian signature binds. */
  readConfigurationEpoch: () => Promise<bigint>
  readDeployed: () => Promise<boolean>
  /** The guardians the account holds here; null when none. */
  readGuardians: () => Promise<SliceWalletRecoveryGuardians | null>
  /** The root passkey's key; none before the account is deployed here. */
  readRootPublicKey: () => Promise<{ x: bigint; y: bigint } | null>
  /** The guardian signer module, the same address on every chain. */
  signerModule: Address
  /** Sends one chain-bound operation from the payer's address. */
  submit: (userOperation: UserOperation<"0.9">) => Promise<Hex>
}

/**
 * Where a recovery's request stands on one chain:
 * - `requested`: journaled, not recorded there yet.
 * - `proposed`: recorded, its delay running.
 * - `executable`: the delay passed; the rotation can run.
 * - `executed`: the rotation ran.
 * - `cancelled`: one of the account's passkeys cancelled the proposal, or
 *   burned the recovery's nonce so neither operation can run.
 * - `expired`: recorded, but its window to execute closed.
 */
export type SliceWalletRecoveryRequestState =
  | "cancelled"
  | "executable"
  | "executed"
  | "expired"
  | "proposed"
  | "requested"

/** Where recovery stands on one of the chains it rotates the root on. */
export type SliceWalletRecoveryChainStatus = {
  /** Sign-ins are recorded here: the chain "Sign out every app" advances. */
  authorization: boolean
  /** The payer's balance on this chain. */
  balance: bigint
  blockTimestamp: bigint
  chainId: number
  chainName: string
  /**
   * Recovery's timelock here. An account not deployed here reads the one its
   * creation installs, if it installs one.
   */
  config: SliceWalletRecoveryConfig
  /** The account has code here; the payer deploys it otherwise. */
  deployed: boolean
  funding: SliceWalletRecoveryFunding
  proposal: SliceWalletRecoveryProposalState | null
  /** The passkey this recovery installs is the root here. */
  recovered: boolean
  /** Where this browser's request stands here; null without one. */
  request: SliceWalletRecoveryRequestState | null
}

/**
 * The parts of a status the waiting period and its progress depend on. For a
 * recovery on several chains these combine every chain's: one waiting period,
 * open until the last chain's proposal is executable.
 */
export type SliceWalletRecoveryTiming = {
  blockTimestamp: bigint
  config: Pick<SliceWalletRecoveryConfig, "delaySec">
  proposal: SliceWalletRecoveryProposalState | null
}

export type SliceWalletRecoveryRuntimeStatus = SliceWalletRecoveryTiming & {
  authorizationInvalidationConfirmed: boolean
  /**
   * The request was cancelled on some chain (its proposal, or its nonce
   * burned): it can't finish, and starting over (`propose({ restart })`)
   * makes a new one.
   */
  cancelled: boolean
  /** The authorization chain first, then every other chain. */
  chains: readonly SliceWalletRecoveryChainStatus[]
  /** The account's root is the recovered passkey on every chain, recorded. */
  completed: boolean
  /** Combined: initialized only when recovery is set up on every chain. */
  config: Pick<SliceWalletRecoveryConfig, "delaySec" | "initialized">
  /** The guardian that signs: the recovery key's address, or the wallet's. */
  guardianAddress: Address
  /** Who pays every transaction: the recovery key, or the host's key. */
  payerAddress: Address
  pending: SliceWalletPendingRecovery | null
  recoveredRoot: SliceWalletRecoveredRoot | null
  /** Who signs: the recovery key, or the user's wallet. */
  signer: "key" | "wallet"
}

export type SliceWalletRecoveryWaitProgress = {
  percent: number
  readyAt: bigint
  remainingSec: bigint
  startedAt: bigint
}

/** The replacement passkey a host creates for the proposal to install. */
export type SliceWalletRecoveryReplacementCredential = {
  id: string
  publicKey: Hex
}

/**
 * The authorization chain, where the account's sign-ins are recorded: every
 * recovery rotates the root there, and signing every app out advances the
 * account's authorization epoch there with this call, read from the chain
 * head with `readEpoch`.
 */
export type SliceWalletRecoveryAuthorizations = {
  /** The authorization chain, reached through the host's `connect`. */
  chainId: number
  invalidationCall: SliceWalletRecoveryCall
  readEpoch: (client: PublicClient, account: Address) => Promise<number>
}

/** A chain's connection for recovery reads and the recovery key's transactions. */
export type SliceWalletRecoveryNetwork = {
  batchFetch: (
    requests: readonly SliceWalletAccountActivityBatchRequest[]
  ) => Promise<readonly SliceWalletAccountActivityBatchResponse[]>
  chain: Chain
  transport: Transport
}

/** The host's browser surfaces for the standalone tool's passkey handoff to Slice ID. */
export type SliceWalletRecoveryHandoff = {
  ceremonyBroker?: SliceWalletCeremonyBroker
  ceremonyMode?: SliceWalletCeremonyMode
  document?: Document
  window: Window
}

/** Registers the recovered root passkey with Slice ID, signed by that root. */
export type SliceWalletRecoveryRegistration = (input: {
  account: Address
  accountIndex: number
  /** The authorization chain, where Slice ID checks the account's root. */
  chainId: number
  credential: SliceWalletRecoveryReplacementCredential
  factoryVersion: string
  recoveryGuardians: SliceWalletRecoveryGuardians
  recoveryPermissionId: Hex
  signMessage: (message: string) => Promise<Hex>
}) => Promise<void>

export type SliceWalletRecoveryRuntimeSource =
  | {
      accountIndex?: number
      allowedChainIds: readonly number[]
      kind: "code"
      recoveryCode: string
    }
  | {
      /** The account, as `findSliceWalletRecoveryWalletAccounts` found it. */
      account: SliceWalletRecoveryWalletAccount
      allowedChainIds: readonly number[]
      kind: "wallet"
      /**
       * Pays every transaction: a key the host keeps in the page, funded on
       * each chain. The wallet only signs.
       */
      payer: LocalAccount
      /** The wallet's EIP-1193 provider: it signs as a guardian. */
      provider: EIP1193Provider
      signerAddress: Address
    }

/**
 * What the other guardians approve, for a requester whose weight alone
 * doesn't reach the threshold. Both operations rebuild from it.
 */
export type SliceWalletRecoveryApprovalRequest = {
  account: Address
  accountIndex: number
  /**
   * The chains these signatures are for: every chain, unless some stand at
   * another guardian epoch and take a request of their own.
   */
  chainIds: readonly number[]
  /** Every home chain whose guardians the approving page must check. */
  scopeChainIds?: readonly number[]
  /** The guardian epoch every signature of this request names. */
  configurationEpoch: bigint
  factoryVersion: string
  /** The requester, who signs after the approvals. */
  finalizer: Address
  permissionId: Hex
  recoveryGuardians: SliceWalletRecoveryGuardians
  /** The passkey the recovery installs as the account's root. */
  replacement: { credentialIdHash: Hex; publicKey: Hex }
}

/**
 * Collects the other guardians' approvals and assembles each operation's
 * signer signature (`attachSliceWalletRecoverySignature` completes it).
 * `finalize` is the requester's own signer, called last. Without
 * `creation`, only the execution needs signing (its proposal is recorded).
 */
export type SliceWalletRecoveryApprove = (input: {
  finalize: (typedData: TypedDataDefinition) => Promise<Hex>
  groups: {
    creation?: SliceWalletReplayableOperationGroup
    execution: SliceWalletReplayableOperationGroup
  }
  /** What the creation records: the execution's callData at its nonce. */
  proposal: SliceWalletRecoveryProposal
  request: SliceWalletRecoveryApprovalRequest
}) => Promise<{ creation?: Hex; execution: Hex }>

export type CreateSliceWalletRecoveryRuntimeParameters = {
  /** Required when the requester can't recover alone. */
  approve?: SliceWalletRecoveryApprove
  authorizations: SliceWalletRecoveryAuthorizations
  connect: (chainId: number) => SliceWalletRecoveryNetwork
  createReplacementCredential: (input: {
    account: Address
    accountIndex: number
  }) => Promise<SliceWalletRecoveryReplacementCredential>
  handoff?: SliceWalletRecoveryHandoff
  /** The relying party the replacement passkey was created for. */
  rpId: string
  source: SliceWalletRecoveryRuntimeSource
  storage: Storage
  /**
   * The chain the wallet transacts on for apps. Recovery rotates the root
   * there too, for control of the wallet.
   */
  walletChainId: number
}

export type SliceWalletRecoveryRuntime = {
  account: Address
  accountIndex: number
  /** Where sign-ins are recorded and every app is signed out. */
  authorizationChainId: number
  /** Every chain the root rotates on: the authorization chain first. */
  chainIds: readonly number[]
  /** The chain the wallet transacts on for apps. */
  walletChainId: number
  /** Registers the recovered root in place, where it was created (Slice ID). */
  completeInPlace: (register: SliceWalletRecoveryRegistration) => Promise<void>
  execute: () => Promise<void>
  factoryVersion: string
  /**
   * The recovery's execution, fully signed, when this browser holds it:
   * anyone may send it on its chains once the delay passed. One for every
   * chain, unless chains differ in guardian epoch.
   */
  getSignedExecutions: () => readonly {
    chainIds: readonly number[]
    userOperation: SliceWalletReplayableUserOperation
  }[]
  getStatus: () => Promise<SliceWalletRecoveryRuntimeStatus>
  /** Hands the recovered root to a new Slice ID passkey (standalone tool). */
  handoffToId: () => Promise<void>
  invalidateAuthorizations: () => Promise<number>
  /**
   * Starts recovery, or resumes the journaled request. `restart` drops a
   * request that was cancelled, expired or never recorded anywhere, and
   * starts a new one.
   */
  propose: (options?: {
    restart?: boolean
  }) => Promise<SliceWalletPendingRecovery>
}

export type SliceWalletRecoveryAccount = {
  account: Address
  accountIndex: number
  activity: SliceWalletAccountActivity
}

/** A wallet this browser offers (EIP-6963, or the single injected one). */
export type SliceWalletRecoveryInjectedWallet = {
  id: string
  name: string
  provider: EIP1193Provider
  rdns?: string
}

/** A recovery wallet acting as a guardian: it signs, and never transacts. */
export type SliceWalletRecoveryWalletSigner = {
  account: LocalAccount
}

/** An account a recovery wallet can recover, with how it was created. */
export type SliceWalletRecoveryWalletAccount = SliceWalletRecoveryAccount & {
  chainId: number
  credentialIdHash: Hex
  credentialPublicKey: Hex
  factoryVersion: string
  /** The installs the account was created with, read from its deployment. */
  initConfig: readonly SliceKernelInstall[]
  /** The account's guardians, among them the wallet that found it. */
  recoveryGuardians: SliceWalletRecoveryGuardians
}

export type SliceWalletRecoveryAccountEnumeration = {
  batchFetch: SliceWalletRecoveryNetwork["batchFetch"]
  showAll?: boolean
  tokens?: readonly SliceWalletActivityTokenDescriptor[]
}

/**
 * An unlocked recovery key, or a connected recovery wallet: the accounts it
 * recovers, and how to start recovering one of them (the default without one).
 */
export type SliceWalletRecoveryUnlock = {
  accounts: readonly SliceWalletRecoveryAccount[]
  activate: (
    account?: Pick<SliceWalletRecoveryAccount, "account" | "accountIndex">
  ) => Promise<SliceWalletRecoveryRuntime>
  /** The chain the accounts were listed from. */
  chainId: number
  /** The account recovery opens on: the key's own, or the wallet's first. */
  defaultAccount: Pick<SliceWalletRecoveryAccount, "account" | "accountIndex">
  /** Who signs and pays: a recovery key, or the user's own wallet. */
  signer: "key" | "wallet"
  signerAddress: Address
}

export type SliceWalletRecoveryFlowStage =
  | "unlock"
  | "start"
  | "wait"
  | "finish"
  | "done"

export type SliceWalletRecoveryFlowError = {
  detail: string
  message: string
}

export type SliceWalletRecoveryFlowState = {
  busy: boolean
  error: SliceWalletRecoveryFlowError | null
  message: string
  readable: boolean
  signOutEveryApp: boolean
  stage: SliceWalletRecoveryFlowStage
  status: SliceWalletRecoveryRuntimeStatus | null
}

/** What the flow announces while each step runs. */
export type SliceWalletRecoveryFlowMessages = {
  complete: string
  start: string
}

/**
 * A recovery this browser started, read from the chain without its key: what
 * the waiting period shows on a later visit.
 */
export type SliceWalletSavedRecovery = SliceWalletRecoveryTiming & {
  account: Address
  accountIndex: number
  /** Each chain's proposal, in the order the recovery runs on them. */
  chains: readonly {
    blockTimestamp: bigint
    chainId: number
    proposal: SliceWalletRecoveryProposalState
  }[]
  /** The guardian that signed: the recovery key's address, or the wallet's. */
  guardianAddress: Address
  phase: SliceWalletRecoverySiblingPhase
  /** What finishing asks for again: the recovery key, or the same wallet. */
  signer: "key" | "wallet"
}
