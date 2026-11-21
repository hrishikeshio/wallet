import type { Address, Hex } from "viem"
import type {
  SliceWalletCheckoutGrant,
  SliceWalletFrameSession,
  SliceWalletFrameSessionKey,
  SliceWalletPermissionAuthorization,
  SliceWalletProtocolValue,
  WalletGrantKind
} from "../protocol/index"
import type { WalletCall, WalletPolicyDescriptor } from "../protocol/policy"
import type {
  SliceWalletFrameCheckoutKey,
  SliceWalletStoredCheckoutKey
} from "./checkoutKey"

/** Frame-internal record. It must never cross the parent protocol. */
export type SliceWalletStoredSession = {
  /** The origin it was created for; a checkout key's is the site it was added on. */
  appOrigin: string
  checkoutKey?: SliceWalletStoredCheckoutKey
  privateKey: CryptoKey
  session: SliceWalletFrameSession
}

export type SliceWalletStoredGrantMetadata = {
  account: Address
  appOrigin: string
  chainId: number
  expiresAt: number
  grantKind: WalletGrantKind
  permissionId: Hex
  persistenceGranted: boolean
  recordedAt: number
  signerId: Address
}

export type SliceWalletSessionState =
  | { status: "corrupt"; metadata?: SliceWalletStoredGrantMetadata }
  | { status: "evicted"; metadata: SliceWalletStoredGrantMetadata }
  | { status: "missing"; metadata?: never }
  | { status: "available"; record: SliceWalletStoredSession }

export type SliceWalletSessionStore = {
  commitPending: (
    appOrigin: string,
    key: SliceWalletFrameSessionKey
  ) => Promise<SliceWalletStoredSession>
  /**
   * Deletes a key's records. A checkout key is deleted only once its
   * account no longer holds it (removed in Slice ID, or Faster checkout
   * turned off): the store remembers that this browser's key was removed
   * (`isCheckoutKeyRemoved`) until another key of the account commits here.
   */
  delete: (appOrigin: string, key: SliceWalletFrameSessionKey) => Promise<void>
  deletePending: (
    appOrigin: string,
    key: SliceWalletFrameSessionKey
  ) => Promise<void>
  get: (
    appOrigin: string,
    key: SliceWalletFrameSessionKey
  ) => Promise<SliceWalletStoredSession | null>
  getPending: (
    appOrigin: string,
    key: SliceWalletFrameSessionKey
  ) => Promise<SliceWalletStoredSession | null>
  getState: (
    appOrigin: string,
    key: SliceWalletFrameSessionKey
  ) => Promise<SliceWalletSessionState>
  isAccountUnlocked: (appOrigin: string, account: Address) => Promise<boolean>
  /**
   * Whether this browser's checkout key of the account on the chain was
   * deleted, and no other key of the account committed here since.
   */
  isCheckoutKeyRemoved: (key: SliceWalletFrameSessionKey) => Promise<boolean>
  putPending: (record: SliceWalletStoredSession) => Promise<void>
  /**
   * Writes a checkout key's journal on its record (`pending` or committed)
   * wherever that record is the key `signerId` names. Null when none is.
   */
  updateCheckoutKey: (
    key: SliceWalletFrameSessionKey,
    update: {
      checkoutKey: SliceWalletStoredCheckoutKey
      pending: boolean
      signerId: Address
    }
  ) => Promise<SliceWalletStoredSession | null>
  setAccountUnlocked: (
    appOrigin: string,
    account: Address,
    unlocked: boolean
  ) => Promise<void>
}

export type SliceWalletWindowMessage = {
  data: SliceWalletProtocolValue
  origin: string
  ports: readonly MessagePort[]
  source: object | null
}

export type SliceWalletMessageWindow = {
  addEventListener: (
    type: "message",
    listener: (event: SliceWalletWindowMessage) => void
  ) => void
  parent: object
  removeEventListener: (
    type: "message",
    listener: (event: SliceWalletWindowMessage) => void
  ) => void
}

export type SliceWalletSignerFrameControllerOptions = {
  allowParentAppOrigin?: boolean
  /** Exact Slice ID origin allowed to unlock the frame. Defaults to selfOrigin. */
  ceremonyOrigin?: string
  consumeAuthorization?: (
    key: SliceWalletFrameSessionKey
  ) => Promise<SliceWalletPermissionAuthorization | null>
  cryptoImpl?: Crypto
  decodeScopedCalls: (callData: Hex) => readonly WalletCall[]
  now?: () => number
  onSessionCreated?: (
    session: SliceWalletFrameSession,
    appOrigin: string
  ) => void
  rpId?: string
  selfOrigin: string
  sessionStore: SliceWalletSessionStore
  /**
   * The one parent origin whose requests reach checkout keys: Slice's own
   * checkout, which pays with no sheet. Checkout keys are the account's,
   * shared by every site, so no other parent may create, read, sign with or
   * clear one. None when absent.
   */
  trustedCheckoutOrigin?: string | null
  usePrecompiled?: boolean
  validateCheckoutCalls: (
    calls: readonly WalletCall[],
    session: SliceWalletFrameSession
  ) => void
  window: SliceWalletMessageWindow
}

export type SliceWalletFrameConnectRequest = {
  appOrigin?: string
  id: string
  method: "connect"
  version: 1
}

export type SliceWalletFrameRequest =
  | {
      id: string
      method: "lockAccount"
      params: { account: Address }
      version: 1
    }
  | {
      id: string
      method: "getAccountLockState"
      params: { account: Address }
      version: 1
    }
  | {
      id: string
      method: "clearSession"
      params: SliceWalletFrameSessionKey
      version: 1
    }
  | {
      id: string
      method: "commitSession"
      params: SliceWalletFrameSessionKey
      version: 1
    }
  | {
      id: string
      method: "discardSession"
      params: SliceWalletFrameSessionKey
      version: 1
    }
  | {
      id: string
      method: "consumeAuthorization"
      params: SliceWalletFrameSessionKey
      version: 1
    }
  | {
      id: string
      method: "createSession"
      params: {
        checkout?: SliceWalletCheckoutGrant
        /** Slice's co-signer, for a checkout or store-management key. */
        coSignerAddress?: Address
        policy: WalletPolicyDescriptor
      }
      version: 1
    }
  | {
      id: string
      method: "getSession"
      params: SliceWalletFrameSessionKey
      version: 1
    }
  | {
      id: string
      method: "getPendingSession"
      params: SliceWalletFrameSessionKey
      version: 1
    }
  | {
      id: string
      /**
       * The trusted checkout's live checkout key and its API row, once it
       * registered and its install was finalized: `SliceWalletFrameCheckoutKey`
       * or null.
       */
      method: "getCheckoutKey"
      params: SliceWalletFrameSessionKey
      version: 1
    }
  | {
      id: string
      /**
       * Whether the account removed this browser's checkout key (in Slice
       * ID, or by turning Faster checkout off) and no key of the account,
       * committed or installing, is here since: a payment adds one again
       * only where the person turns Faster checkout on. `"removed"`, or
       * null.
       */
      method: "isCheckoutKeyRemoved"
      params: SliceWalletFrameSessionKey
      version: 1
    }
  | {
      id: string
      method: "signSessionProposal"
      params: {
        callData: Hex
        nonce: bigint
        sender: Address
        session: SliceWalletFrameSessionKey
        validUntil: number
      }
      version: 1
    }
  | {
      id: string
      /**
       * A store-management key's operation: the frame checks it against the
       * key's policy and signs its proposal for Slice's co-signer, ending at
       * `validUntil`. Answers `{ proposalHash, signature, userOperationHash }`.
       */
      method: "signManagementOperation"
      params: {
        session: SliceWalletFrameSessionKey
        userOperation: SliceWalletUnsignedUserOperation
        validUntil: number
      }
      version: 1
    }
  | {
      id: string
      method: "signCoSignRequest"
      params: {
        challenge: Hex
        challengeExpiresAt: number
        challengeIssuedAt: number
        walletPermissionId: string
        session: SliceWalletFrameSessionKey
        userOperation: SliceWalletUnsignedUserOperation
        validUntil: number
        windowEndExclusive: number
        windowId: string
        windowStart: number
      }
      version: 1
    }
  | {
      id: string
      method: "signGrantProof"
      params: {
        expiresAt: number
        nonce: Hex
        scopes: readonly string[]
        session: SliceWalletFrameSessionKey
      }
      version: 1
    }
  | {
      id: string
      method: "signSessionRequest"
      params: {
        action:
          | "finalize_replacement"
          | "predecessor_descriptors"
          | "revoke"
          | "status"
        challenge: Hex
        walletPermissionId: string
        expiresAt: number
        /** Retires an uncommitted permission without selecting an existing active key. */
        pending?: true
        session: SliceWalletFrameSessionKey
      }
      version: 1
    }
  | {
      id: string
      method: "signScopedUserOperation"
      params: {
        session: SliceWalletFrameSessionKey
        userOperation: SliceWalletUnsignedUserOperation
      }
      version: 1
    }
  | {
      id: string
      /**
       * The proof that this app holds the grant an operation revokes: the
       * session key, committed or pending under `session`, signs the message
       * the frame builds from that session and `callData`. Answers
       * `{ permissionId, signature }`.
       */
      method: "signGrantRevocationProof"
      params: {
        callData: Hex
        permissionId: Hex
        session: SliceWalletFrameSessionKey
      }
      version: 1
    }

/**
 * A grant's own session key vouching for its revocation in the operation it
 * comes with (`getSliceWalletGrantRevocationProofMessage`): 64 bytes, `r ‖ s`.
 */
export type SliceWalletGrantRevocationProof = {
  permissionId: Hex
  signature: Hex
}

export type SliceWalletUnsignedUserOperation = {
  callData: Hex
  callGasLimit: bigint
  factory?: Address
  factoryData?: Hex
  maxFeePerGas: bigint
  maxPriorityFeePerGas: bigint
  nonce: bigint
  paymaster?: Address
  paymasterData?: Hex
  paymasterPostOpGasLimit?: bigint
  paymasterVerificationGasLimit?: bigint
  preVerificationGas: bigint
  sender: Address
  verificationGasLimit: bigint
}

export type SliceWalletFrameResponse =
  | {
      error: {
        code: number | string
        message: string
      }
      id: string
      version: 1
    }
  | {
      id: string
      result:
        | Hex
        | "locked"
        | "removed"
        | "unlocked"
        | SliceWalletPermissionAuthorization
        | SliceWalletFrameSession
        | SliceWalletFrameCheckoutKey
        | {
            proposalHash: Hex
            signature: Hex
          }
        | {
            proofSignature: Hex
            proposalHash: Hex
            signature: Hex
            userOperationHash: Hex
          }
        | SliceWalletGrantRevocationProof
        | null
      version: 1
    }

export type SliceWalletFrameRequestInput =
  SliceWalletFrameRequest extends infer Request
    ? Request extends SliceWalletFrameRequest
      ? Omit<Request, "id" | "version">
      : never
    : never

export type SliceWalletSignerFrameClient = {
  destroy: () => void
  request: (
    request: SliceWalletFrameRequestInput
  ) => Promise<
    Extract<
      SliceWalletFrameResponse,
      { result: object | string | null }
    >["result"]
  >
}

export type SliceWalletBridgeChallenge = {
  account: Address
  chainId: number
  grantKind: WalletGrantKind
  nonce: Hex
  type: "slice-wallet:bridge-challenge"
  version: 1
}

export type SliceWalletBridgeRecord = {
  nonce: Hex
  origin: string
  session: SliceWalletFrameSession
  type: "slice-wallet:bridge-record"
  version: 1
}

/**
 * Slice ID's review moves the bridged store-management key's end to the one
 * the person chose (`withSliceWalletManagementEnd`). The frame saves the
 * pending key under it and answers with its record, keeping the bridge open
 * for the grant proof, or with an error.
 */
export type SliceWalletBridgeEndRequest = {
  expiresAt: number
  session: SliceWalletFrameSessionKey
  type: "slice-wallet:bridge-set-end"
  version: 1
}

export type SliceWalletBridgeEndResponse =
  | SliceWalletBridgeRecord
  | {
      error: string
      type: "slice-wallet:bridge-error"
      version: 1
    }

export type SliceWalletBridgeGrantProofRequest = {
  expiresAt: number
  nonce: Hex
  scopes: readonly string[]
  session: SliceWalletFrameSessionKey
  type: "slice-wallet:bridge-sign-grant"
  version: 1
}

export type SliceWalletBridgeGrantProofResponse =
  | {
      signature: Hex
      type: "slice-wallet:bridge-grant-proof"
      version: 1
    }
  | {
      error: string
      type: "slice-wallet:bridge-error"
      version: 1
    }

export type SliceWalletBridgeRegistrationProofRequest = {
  accountIndex: number
  action: "register"
  challenge: Hex
  challengeExpiresAt: number
  requestHash: Hex
  session: SliceWalletFrameSessionKey
  type: "slice-wallet:bridge-sign-registration"
  version: 1
}

export type SliceWalletBridgeRegistrationProofResponse =
  | {
      signature: Hex
      type: "slice-wallet:bridge-registration-proof"
      version: 1
    }
  | {
      error: string
      type: "slice-wallet:bridge-error"
      version: 1
    }

export type SliceWalletBridgeUnlockChallenge = {
  account: Address
  nonce: Hex
  type: "slice-wallet:bridge-unlock-challenge"
  version: 1
}

export type SliceWalletBridgeUnlockRecord = {
  account: Address
  nonce: Hex
  origin: string
  type: "slice-wallet:bridge-unlock-record"
  version: 1
}

export type SliceWalletBridgeUnlockRequest = {
  account: Address
  nonce: Hex
  type: "slice-wallet:bridge-unlock"
  version: 1
}

export type SliceWalletBridgeUnlockResponse = {
  account: Address
  nonce: Hex
  type: "slice-wallet:bridge-unlocked"
  version: 1
}
