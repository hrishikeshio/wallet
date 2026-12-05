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
  SliceWalletLeanSphincsSigner,
  SliceWalletRecoveryGuardians
} from "../protocol/index"
import type {
  SliceWalletAccountActivity,
  SliceWalletAccountActivityBatchRequest,
  SliceWalletAccountActivityBatchResponse,
  SliceWalletActivityTokenDescriptor,
  SliceWalletOwnerSigner
} from "./account"
import type { SliceWalletCeremonyMode } from "./ceremony"
import type { SliceWalletCeremonyBroker } from "./pendingCeremony"
import type {
  SliceRecoveryProposalStatus,
  SliceWalletRecoveryCall,
  SliceWalletRecoveryProposal
} from "./recovery"
import type { SliceWalletRecoveryReplacement } from "./recoveryRequest"
import type {
  SliceWalletReplayableOperation,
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
 * What a recovery's execution is keyed by (TimelockPolicy's proposal): its
 * calls, its nonce as a decimal string (sequence 1 of the request's own
 * key), and the recovery permission. The same on every chain that holds the
 * guardians under this permission id; chains that hold them under another
 * generation have a record of their own.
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
 * covers every chain the guardians recover the account on. Chains that hold
 * the guardians under another generation of the recovery permission
 * (another id, and so another configuration hash) have one too, with
 * operations of its own, since both name the id.
 */
export type SliceWalletRecoverySessionRequest = {
  /** The chains that share this permission id. */
  chainIds: readonly number[]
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

/** The passkey a recovery installs, and the salt it installs its root under. */
export type SliceWalletRecoveryTemporaryCredential =
  SliceWalletRecoverySessionCredential & { rootSalt: Hex }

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
    temporaryCredential: SliceWalletRecoveryTemporaryCredential
    /**
     * The chains a verified recovery ran on, and the root it installed
     * there; both set exactly when verified.
     */
    verifiedChainIds?: readonly number[]
    verifiedRootPublicKey?: Hex
  }[]
  /**
   * Every chain of the recovery's environment, the authorization chain
   * first. Its requests name the ones it rotates the root on.
   */
  chainIds: readonly number[]
  /**
   * The passkey the accounts were created with: what names a recovery
   * key's session, which recovers every account of that passkey. Absent,
   * with its key, for a wallet's or a passkey guardian's, which recovers the
   * one account it was given and is named by it.
   */
  credentialIdHash?: Hex
  credentialPublicKey?: Hex
  /** The guardian that signs: its id, the recovery key's, the wallet's or the passkey's. */
  guardianAddress: Address
  idCredential: SliceWalletRecoverySessionCredential | null
  /**
   * The guardians a wallet's or a passkey guardian's recovery runs with, it
   * among them: a later visit opens it with the same ones. Absent for a
   * recovery key, which carries its account's.
   */
  recoveryGuardians?: SliceWalletRecoveryGuardians
  /** A wallet or a passkey guardian signs this recovery; absent for a recovery key. */
  signer?: "passkey" | "wallet"
}

/**
 * A started recovery: each request's proposal with the chains it is for,
 * and the passkey it installs.
 */
export type SliceWalletPendingRecovery = {
  account: Address
  credentialId: string
  credentialPublicKey: Hex
  /** The salt the recovery installs the passkey's root under. */
  rootSalt: Hex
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
  /**
   * The salt the recovery installed the passkey's root under: with the key,
   * it gives the root's install hash without a chain read.
   */
  rootSalt: Hex
}

export type SliceWalletPendingIdHandoff = {
  account: Address
  credentialId: string
  credentialIdHash: Hex
  credentialPublicKey: Hex
  /** `rotated` once the Slice ID passkey is the root on every chain. */
  phase: "registered" | "rotated"
  /** Receipt block of the handover on the chain where the new passkey proves ownership. */
  proofReceipt?: { chainId: number; blockNumber: number }
  /**
   * The salt the handover installs the Slice ID passkey's root under, the
   * same on every chain.
   */
  rootSalt: Hex
  /**
   * The recovered root's signed handover to the Slice ID passkey: one
   * replayable operation for the chains whose root stands at the same nonce
   * and install hash, kept until every chain ran it.
   */
  rotations?: readonly {
    chainIds: readonly number[]
    installHash: Hex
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
  publicClient: PublicClient<Transport, Chain>
  readDeployed: () => Promise<boolean>
  /**
   * The root (`readSliceWalletRoot`): its install hash and which of
   * `owners` (owner ids) it holds. None before the account is deployed
   * here, nor where Kernel's root is not WeightedValidator.
   */
  readRoot: (
    owners: readonly Address[]
  ) => Promise<{ installHash: Hex; owners: readonly Address[] } | null>
  /** The guardian signer module, the same address on every chain. */
  signerModule: Address
  /** Sends one chain-bound operation from the payer's address. */
  submit: (userOperation: UserOperation<"0.9">) => Promise<Hex>
  /** Throws unless the chain's RPC answers, and for this chain. */
  verify: () => Promise<void>
}

/**
 * Where a recovery by its guardians stands on one chain, read from the
 * chain's current state (`readSliceWalletRecoveryContext`).
 */
export type SliceWalletRecoveryStanding =
  | {
      kind: "recoverable"
      /** The account has code there; the payer deploys it otherwise. */
      deployed: boolean
      /** Which setup of these guardians the account holds there. */
      generation: number
      permissionId: Hex
      /** Where each candidate request key stands for that permission. */
      requestKeySequences: readonly bigint[]
    }
  | { kind: "other-recovery" }
  | { kind: "created-otherwise" }
  | { kind: "creation-unknown" }

/**
 * Why a recovery doesn't run on a chain:
 * - `other-recovery`: the account's recovery there isn't these guardians.
 * - `created-otherwise`: the account isn't deployed there, and would start
 *   with the recovery it was created with, which isn't these guardians.
 * - `creation-unknown`: the account isn't deployed there and nothing at
 *   hand tells how it was created, so it can't be deployed from here.
 * - `unreadable`: the chain didn't answer; it is read again on every retry.
 * - `not-included`: these guardians could recover it there, but the
 *   recovery had already started without it.
 */
export type SliceWalletRecoveryLeftOutReason =
  | Exclude<SliceWalletRecoveryStanding["kind"], "recoverable">
  | "not-included"
  | "unreadable"

/** A chain the recovery doesn't run on, and what that means for the person. */
export type SliceWalletRecoveryLeftOutChain = {
  /** Sign-ins are recorded here: without it the new passkey can't sign in. */
  authorization: boolean
  chainId: number
  chainName: string
  /** In words: what is different there and what it means. */
  note: string
  reason: SliceWalletRecoveryLeftOutReason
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

/**
 * Where recovery stands on one of the chains it rotates the root on: the
 * ones its request covers, or, before it has one, the ones its guardians
 * can recover the account on.
 */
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
  /**
   * The chains the recovery runs on, the authorization chain first when it
   * is one of them. Each is verified and reported on its own.
   */
  chains: readonly SliceWalletRecoveryChainStatus[]
  /** The recovered passkey is the root on each of `chains`, recorded. */
  completed: boolean
  /** Combined: initialized when these guardians recover it on some chain. */
  config: Pick<SliceWalletRecoveryConfig, "delaySec" | "initialized">
  /** The chains the recovery doesn't run on, each with its reason. */
  leftOut: readonly SliceWalletRecoveryLeftOutChain[]
  /** The guardian that signs: its id, the recovery key's, the wallet's or the passkey's. */
  guardianAddress: Address
  /** Who pays every transaction: the recovery key, or the host's key. */
  payerAddress: Address
  pending: SliceWalletPendingRecovery | null
  recoveredRoot: SliceWalletRecoveredRoot | null
  /** Who signs: the recovery key, the user's wallet or a guardian's passkey. */
  signer: "key" | "passkey" | "wallet"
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
  /**
   * The account's number under the passkey it was created with. Null when a
   * wallet recovered it by its address alone: the registry knows it.
   */
  accountIndex: number | null
  /** The authorization chain, where Slice ID checks the account's root. */
  chainId: number
  credential: SliceWalletRecoveryReplacementCredential
  factoryVersion: string
  recoveryGuardians: SliceWalletRecoveryGuardians
  recoveryPermissionId: Hex
  /**
   * The salt the recovery installed the passkey's root under: the account's
   * next target keeps it, so its first change doesn't install that root
   * again under another configuration.
   */
  rootSalt: Hex
  signMessage: (message: string) => Promise<Hex>
}) => Promise<void>

export type SliceWalletRecoveryRuntimeSource =
  | {
      accountIndex?: number
      allowedChainIds: readonly number[]
      kind: "code"
      /** leanVM's signer, for the recovery key's leanSPHINCS key. */
      leanSphincs: SliceWalletLeanSphincsSigner
      recoveryCode: string
    }
  | {
      /**
       * The account to recover: typed, read from a request link, or
       * prefilled by a lookup. Nothing on a chain lists the accounts a
       * wallet guards, so the account is always given.
       */
      account: Address
      allowedChainIds: readonly number[]
      /**
       * How the account was created, when known: what deploys it on a chain
       * where it has no code yet. Used only if it derives `account`.
       */
      creation?: SliceWalletRecoveryAccountCreation
      kind: "wallet"
      /** The account's guardians; the wallet alone when omitted. */
      recoveryGuardians?: SliceWalletRecoveryGuardians
      /**
       * Pays every transaction: a key the host keeps in the page, funded on
       * each chain. The wallet only signs.
       */
      payer: LocalAccount
      /** The wallet's EIP-1193 provider: it signs as a guardian. */
      provider: EIP1193Provider
      signerAddress: Address
    }
  | {
      /** The account to recover, given as a wallet's is. */
      account: Address
      allowedChainIds: readonly number[]
      /** How the account was created, when known, as a wallet's. */
      creation?: SliceWalletRecoveryAccountCreation
      /** Slice ID's origin, where the guardian's passkey signs. */
      idOrigin: string
      kind: "passkey"
      /** Pays every transaction, as a wallet's payer. The passkey only signs. */
      payer: LocalAccount
      /**
       * The guardian's key: its passkey's, then the leanSPHINCS key its PRF
       * gives under `sliceWalletRecoveryGuardianPrfInput`.
       */
      publicKey: Hex
      /** The account's guardians; the passkey alone when omitted. */
      recoveryGuardians?: SliceWalletRecoveryGuardians
      /** One prompt of the guardian's passkey, its PRF asked for under the guardian's input. */
      sign: SliceWalletOwnerSigner
    }

/**
 * What the other guardians approve, for a requester whose weight alone
 * doesn't reach the threshold. Both operations rebuild from it.
 */
export type SliceWalletRecoveryApprovalRequest = {
  account: Address
  accountIndex: number
  /**
   * The chains these signatures are for: every chain the recovery runs on,
   * unless some hold the guardians under another permission id and take a
   * request of their own.
   */
  chainIds: readonly number[]
  /** Every chain the recovery runs on, across all of its requests. */
  scopeChainIds?: readonly number[]
  /** The guardians' configuration hash every approval of this request binds. */
  configuration: Hex
  factoryVersion: string
  /** The requester, who signs after the approvals. */
  finalizer: Address
  permissionId: Hex
  recoveryGuardians: SliceWalletRecoveryGuardians
  /** The passkey the recovery installs as the account's root. */
  replacement: SliceWalletRecoveryReplacement
}

/**
 * Collects the other guardians' approvals and assembles each operation's
 * signer signature (`attachSliceWalletRecoverySignature` completes it).
 * `finalize` is the requester's own signer, called last: it answers its
 * approval of a `WeightedUserOperation` in WeightedSigner's packed form.
 * Without `creation`, only the execution needs signing (its proposal is
 * recorded).
 */
export type SliceWalletRecoveryApprove = (input: {
  finalize: (typedData: TypedDataDefinition) => Promise<Hex>
  operations: {
    creation?: SliceWalletReplayableOperation
    execution: SliceWalletReplayableOperation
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
  /**
   * The replacement owner's approval, by both of its keys, in one prompt of
   * the passkey `credentialId`.
   */
  signOwner: (credentialId: string) => SliceWalletOwnerSigner
  source: SliceWalletRecoveryRuntimeSource
  storage: Storage
  /**
   * The chain the wallet transacts on for apps. Recovery rotates the root
   * there too, for control of the wallet.
   */
  walletChainId: number
}

/** A chain where an operation of the recovery ran, and the block holding it. */
export type SliceWalletRecoveryChainInclusion = {
  blockNumber: bigint
  chainId: number
}

export type SliceWalletRecoveryRuntime = {
  account: Address
  /**
   * The account's number under the passkey it was created with; 0 when a
   * wallet recovers it by its address alone and its creation isn't known.
   */
  accountIndex: number
  /** Where sign-ins are recorded and every app is signed out. */
  authorizationChainId: number
  /** Every chain the root rotates on: the authorization chain first. */
  chainIds: readonly number[]
  /** The chain the wallet transacts on for apps. */
  walletChainId: number
  /** Registers the recovered root in place, where it was created (Slice ID). */
  completeInPlace: (register: SliceWalletRecoveryRegistration) => Promise<void>
  /**
   * Sends the recovery's execution wherever it hasn't run, and answers each
   * chain it ran on now with the block that holds it: the recovered root's
   * install, which a reader of the account there may wait for Slice's index
   * to show. A chain that ran it earlier, or whose payer read no block, is
   * left out.
   */
  execute: () => Promise<readonly SliceWalletRecoveryChainInclusion[]>
  factoryVersion: string
  /**
   * The recovery's execution, fully signed, when this browser holds it:
   * anyone may send it on its chains once the delay passed. One for every
   * chain, unless chains hold the guardians under different permission ids
   * (a request each, on its own key): then one for each, for its own
   * chains.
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

/**
 * How an account was created: the passkey, number and installs its address
 * derives from. Never trusted: used only when it derives the account.
 */
export type SliceWalletRecoveryAccountCreation = {
  accountIndex: number
  credentialIdHash: Hex
  credentialPublicKey: Hex
  factoryVersion: string
  initConfig: readonly SliceKernelInstall[]
}

/**
 * An account a wallet was set up to recover when the account was created,
 * as a lookup answers it: its address, how it was created, and the
 * guardians it was created with.
 */
export type SliceWalletRecoveryWalletAccount = {
  account: Address
  creation: SliceWalletRecoveryAccountCreation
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
  /** The guardian that signed: its id, the recovery key's, the wallet's or the passkey's. */
  guardianAddress: Address
  phase: SliceWalletRecoverySiblingPhase
  /** The guardians a wallet's or a passkey's recovery runs with; null for a recovery key. */
  recoveryGuardians: SliceWalletRecoveryGuardians | null
  /** What finishing asks for again: the recovery key, or the same wallet or passkey. */
  signer: "key" | "passkey" | "wallet"
}
