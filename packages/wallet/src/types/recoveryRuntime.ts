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
import type { SliceKernelInstall } from "../protocol/index"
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
  SliceWalletRecoveryBundlePayload,
  SliceWalletRecoveryCall
} from "./recovery"

export type SliceWalletRecoverySiblingPhase =
  | "rotation_proposed"
  | "rotation_executed"
  | "id_credential_registered"
  | "id_rotation_proposed"
  | "verified"

export type SliceWalletRecoveryProposalRecord = {
  callData: Hex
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
    proposal: SliceWalletRecoveryProposalRecord | null
    temporaryCredential?: SliceWalletRecoverySessionCredential
    verifiedRootPublicKey?: Hex
  }[]
  chainId: number
  credentialIdHash: Hex
  credentialPublicKey: Hex
  recoverySignerAddress: Address
  idCredential: SliceWalletRecoverySessionCredential | null
  /** A wallet signs this recovery; absent for a recovery key. */
  signer?: "wallet"
  temporaryCredential: SliceWalletRecoverySessionCredential
}

/** A started proposal: what to read its state with and what it installs. */
export type SliceWalletPendingRecovery = {
  account: Address
  callData: Hex
  credentialId: string
  credentialPublicKey: Hex
  nonce: string
  permissionId: Hex
  submissionHash: Hex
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
  phase: "registered" | "rotated" | "submitting_rotation"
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

export type SliceWalletRecoveryRuntimeStatus = {
  authorizationInvalidationConfirmed: boolean
  balance: bigint
  blockTimestamp: bigint
  /**
   * Whether finishing can sign every app out. Sign-ins revoke on the
   * authorization chain, and only a recovery there makes the recovered
   * passkey the account's root on it.
   */
  canSignOutApps: boolean
  /** The account's root is the recovered passkey and recovery is recorded. */
  completed: boolean
  config: SliceWalletRecoveryConfig
  funding: SliceWalletRecoveryFunding
  pending: SliceWalletPendingRecovery | null
  proposal: SliceWalletRecoveryProposalState | null
  recoveredRoot: SliceWalletRecoveredRoot | null
  recoverySignerAddress: Address
  /** Who signs and pays: the recovery key's address, or the user's wallet. */
  signer: "key" | "wallet"
}

/** The parts of a status the waiting period and its progress depend on. */
export type SliceWalletRecoveryTiming = {
  blockTimestamp: bigint
  config: Pick<SliceWalletRecoveryConfig, "delaySec">
  proposal: SliceWalletRecoveryProposalState | null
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
 * How the host signs every app out: the chain its sign-ins revoke on, the
 * call that advances the account's authorization epoch there and how to read
 * that epoch from the chain head.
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

/** The host's Slice ID origin, for the standalone tool's passkey handoff. */
export type SliceWalletRecoveryHandoff = {
  ceremonyBroker?: SliceWalletCeremonyBroker
  ceremonyMode?: SliceWalletCeremonyMode
  document?: Document
  idOrigin: string
  window: Window
}

/** Registers the recovered root passkey with Slice ID, signed by that root. */
export type SliceWalletRecoveryRegistration = (input: {
  account: Address
  accountIndex: number
  chainId: number
  credential: SliceWalletRecoveryReplacementCredential
  factoryVersion: string
  recoveryPermissionId: Hex
  recoverySignerAddress: Address
  signMessage: (message: string) => Promise<Hex>
}) => Promise<void>

export type SliceWalletRecoveryRuntimeSource =
  | {
      accountIndex?: number
      kind: "bundle"
      payload: SliceWalletRecoveryBundlePayload
    }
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
    chainId: number
  }) => Promise<SliceWalletRecoveryReplacementCredential>
  handoff?: SliceWalletRecoveryHandoff
  /** The relying party the replacement passkey was created for. */
  rpId: string
  source: SliceWalletRecoveryRuntimeSource
  storage: Storage
}

export type SliceWalletRecoveryRuntime = {
  account: Address
  accountIndex: number
  chainId: number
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
  chainId: number
  phase: SliceWalletRecoverySiblingPhase
  recoverySignerAddress: Address
  /** What finishing asks for again: the recovery key, or the same wallet. */
  signer: "key" | "wallet"
}
