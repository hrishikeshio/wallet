import type {
  Address,
  Chain,
  EIP1193Provider,
  Hex,
  LocalAccount,
  PublicClient,
  Transport,
  WalletClient
} from "viem"
import type { UserOperation } from "viem/account-abstraction"
import type {
  SliceKernelAccount,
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
  RecoveryUserOperationGas,
  SliceRecoveryProposalStatus,
  SliceWalletRecoveryCall
} from "./recovery"

export type SliceWalletRecoverySiblingPhase =
  | "rotation_proposed"
  | "rotation_executed"
  | "verified"

/** A proposal sent on one chain: what to read its state with. */
export type SliceWalletRecoveryProposalRecord = {
  callData: Hex
  chainId: number
  nonce: string
  permissionId: Hex
  submissionHash: Hex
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
    /** One per chain the proposal was sent on; none once verified. */
    proposals: readonly SliceWalletRecoveryProposalRecord[]
    /** The replacement passkey this account's proposals install. */
    temporaryCredential: SliceWalletRecoverySessionCredential
    /** The root a verified recovery installed; set exactly when verified. */
    verifiedRootPublicKey?: Hex
  }[]
  /**
   * Every chain the recovery rotates the root on: the authorization chain
   * first, then the wallet chain (one entry when they are the same).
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

/** A started recovery: its proposals, one per chain, and what they install. */
export type SliceWalletPendingRecovery = {
  account: Address
  credentialId: string
  credentialPublicKey: Hex
  proposals: readonly SliceWalletRecoveryProposalRecord[]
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
 * What the next recovery transaction costs the recovery key's address, which
 * pays every recovery transaction. The account's own funds are never used.
 */
export type SliceWalletRecoveryFunding = {
  depositShortfall: bigint
  maxFeePerGas: bigint
  maxPriorityFeePerGas: bigint
  operationGas: SliceWalletRecoveryOperationGas
  /** The balance one transaction needs, with a margin for price changes. */
  requiredEoaBalance: bigint
}

/**
 * One chain a recovery rotates the root on, connected for the recovery
 * signer: its reads, the signer's transactions and the account's recovery
 * permission there.
 */
export type SliceWalletRecoveryChain = {
  chain: Chain
  chainId: number
  /** Tops up the account's EntryPoint deposit by `depositShortfall`. */
  fundDeposit: (depositShortfall: bigint) => Promise<void>
  /** The next transaction's funding, once the payer's balance covers it. */
  fundTransaction: () => Promise<SliceWalletRecoveryFunding>
  getFunding: () => Promise<SliceWalletRecoveryFunding>
  permissionId: Hex
  publicClient: PublicClient<Transport, Chain>
  readConfig: (deployed: boolean) => Promise<SliceWalletRecoveryConfig>
  readDeployed: () => Promise<boolean>
  /** The root passkey's key; none before the account is deployed here. */
  readRootPublicKey: () => Promise<{ x: bigint; y: bigint } | null>
  recoveryAccount: SliceKernelAccount & { recoveryPermissionId: Hex }
  recoveryEoa: LocalAccount
  /** Sends `userOperation`; `onSent` runs once it is sent, before its receipt. */
  submit: (
    userOperation: UserOperation<"0.9">,
    onSent?: (hash: Hex) => void
  ) => Promise<Hex>
  toUserOperationGas: (
    funding: SliceWalletRecoveryFunding
  ) => RecoveryUserOperationGas
}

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
  /** The account has code here; a proposal deploys it otherwise. */
  deployed: boolean
  funding: SliceWalletRecoveryFunding
  proposal: SliceWalletRecoveryProposalState | null
  /** The passkey this recovery installs is the root here. */
  recovered: boolean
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
  /** The authorization chain first, then the wallet chain. */
  chains: readonly SliceWalletRecoveryChainStatus[]
  /** The account's root is the recovered passkey on every chain, recorded. */
  completed: boolean
  /** Combined: initialized only when recovery is set up on every chain. */
  config: Pick<SliceWalletRecoveryConfig, "delaySec" | "initialized">
  /** The guardian that signs: the recovery key's address, or the wallet's. */
  guardianAddress: Address
  pending: SliceWalletPendingRecovery | null
  recoveredRoot: SliceWalletRecoveredRoot | null
  /** Who signs and pays: the recovery key, or the user's wallet. */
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
      /** The wallet's EIP-1193 provider: it signs and pays for recovery. */
      provider: EIP1193Provider
      signerAddress: Address
    }

export type CreateSliceWalletRecoveryRuntimeParameters = {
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
  getStatus: () => Promise<SliceWalletRecoveryRuntimeStatus>
  /** Hands the recovered root to a new Slice ID passkey (standalone tool). */
  handoffToId: () => Promise<void>
  invalidateAuthorizations: () => Promise<number>
  propose: () => Promise<SliceWalletPendingRecovery>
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

/** A recovery wallet acting as the recovery signer. */
export type SliceWalletRecoveryWalletSigner = {
  account: LocalAccount
  /** Moves the wallet to the recovery's network before it sends anything. */
  prepareTransaction: () => Promise<void>
  walletClient: WalletClient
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
