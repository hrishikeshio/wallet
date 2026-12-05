import type {
  Address,
  Chain,
  Client,
  Hex,
  TransactionReceipt,
  Transport
} from "viem"
import type {
  PaymasterActions,
  PrepareUserOperationParameterType,
  SmartAccount,
  ToWebAuthnAccountParameters,
  UserOperation,
  UserOperationReceipt
} from "viem/account-abstraction"
import type { SliceWalletCheckoutCurrency } from "../protocol/index"
import type {
  CreateSliceWalletKernelAccountParameters,
  SliceWalletPasskeyCredential,
  SliceWalletPublicClient
} from "./account"
import type { SliceWalletManagementCoSignResult } from "./permission"

export type SliceAccountBackend = "kernel-passkey"

export type SliceAccountClientCall = {
  to: Address
  data: Hex
  value?: bigint
}

export type SliceAccountClientPaymasterContext =
  | boolean
  | null
  | number
  | string
  | readonly SliceAccountClientPaymasterContext[]
  | { readonly [key: string]: SliceAccountClientPaymasterContext }

export type SliceAccountClientSendCallsParameters = {
  calls: readonly SliceAccountClientCall[]
  chainId?: number
  /** Called once the operation is approved and sent, before its receipt. */
  onSubmitted?: (executionId: Hex) => void
  paymasterContext?: SliceAccountClientPaymasterContext
  paymasterUrl?: string
}

export type SliceAccountClientExecutionResult = {
  /** The network fee the account paid, in wei, where no paymaster paid it. */
  accountPaidFee?: bigint
  /** Fiat value of the fee in the receipt, when the signing request returned a price. */
  accountPaidFeeFiat?: { currency: SliceWalletCheckoutCurrency; value: number }
  executionId: Hex
  /**
   * The receipt of the transaction that included the operation, where the
   * client already holds it; callers read it themselves otherwise.
   */
  receipt?: TransactionReceipt
  transactionHash: Hex
}

export type SliceAccountClient = {
  account: Address
  backend: SliceAccountBackend
  chainId: number
  sendCalls: (
    parameters: SliceAccountClientSendCallsParameters
  ) => Promise<SliceAccountClientExecutionResult>
}

export type SliceAccountClientExecutionRequest = {
  account: Address
  backend: SliceAccountBackend
  calls: readonly SliceAccountClientCall[]
  chainId: number
  paymasterContext?: SliceAccountClientPaymasterContext
  paymasterUrl?: string
}

export type SliceAccountClientExecutionSubmission = {
  executionId: Hex
}

export type SliceAccountClientExecutionReceiptRequest = {
  executionId: Hex
}

export type SliceAccountClientExecutionReceipt = Pick<
  SliceAccountClientExecutionResult,
  "accountPaidFee" | "accountPaidFeeFiat"
> & {
  /** The receipt of the transaction that included the operation. */
  receipt?: TransactionReceipt
  revertReason?: string
  success: boolean
  transactionHash: Hex
}

export type SliceAccountClientTransport = {
  submitCalls: (
    request: SliceAccountClientExecutionRequest
  ) => Promise<SliceAccountClientExecutionSubmission>
  waitForExecutionReceipt: (
    request: SliceAccountClientExecutionReceiptRequest
  ) => Promise<SliceAccountClientExecutionReceipt>
}

export type CreateSliceKernelPasskeyAccountParameters = {
  address?: Address
  client: SliceWalletPublicClient
  credential: SliceWalletPasskeyCredential
  getFn?: ToWebAuthnAccountParameters["getFn"]
  /** The passkey's leanSPHINCS key, the owner's other key. */
  leanSphincs: CreateSliceWalletKernelAccountParameters["leanSphincs"]
  rpId?: ToWebAuthnAccountParameters["rpId"]
}

export type RegisterSliceKernelPasskeyCredentialParameters = {
  authenticatorSelection?: {
    authenticatorAttachment?: "cross-platform" | "platform"
    residentKey?: "discouraged" | "preferred" | "required"
    requireResidentKey?: boolean
    userVerification?: "discouraged" | "preferred" | "required"
  }
  excludeCredentialIds?: readonly string[]
  name: string
  rp?: { id: string; name: string }
  timeout?: number
}

export type SliceKernelPasskeyPaymasterClient = {
  [Method in "getPaymasterData" | "getPaymasterStubData"]: (
    ...parameters: Parameters<PaymasterActions[Method]>
  ) => Promise<
    Awaited<ReturnType<PaymasterActions[Method]>> & {
      paymasterSignature?: Hex
    }
  >
}

export type SliceKernelPasskeyBundlerReceipt = Pick<
  UserOperationReceipt<"0.9">,
  "actualGasCost" | "paymaster" | "reason" | "receipt" | "success"
>

export type SliceKernelPasskeySendUserOperationParameters = {
  account: SmartAccount
  calls: readonly SliceAccountClientCall[]
  paymaster?: SliceKernelPasskeyPaymasterClient
  paymasterContext?: SliceAccountClientPaymasterContext
}

export type SliceKernelPasskeyBundlerClient = {
  prepareUserOperation?: (
    parameters: {
      account: SmartAccount
      paymaster?: SliceKernelPasskeyPaymasterClient
      paymasterContext?: SliceAccountClientPaymasterContext
      parameters?: readonly PrepareUserOperationParameterType[]
    } & (
      | {
          callData: Hex
          calls?: never
          factory?: Address
          factoryData?: Hex
          nonce: bigint
        }
      | { callData?: never; calls: readonly SliceAccountClientCall[] }
    )
  ) => Promise<UserOperation<"0.9">>
  sendPreparedUserOperation?: (
    userOperation: UserOperation<"0.9">
  ) => Promise<Hex>
  sendUserOperation: (
    parameters: SliceKernelPasskeySendUserOperationParameters
  ) => Promise<Hex>
  waitForUserOperationReceipt: (parameters: {
    hash: Hex
  }) => Promise<SliceKernelPasskeyBundlerReceipt>
}

export type CreateSliceKernelPasskeyBundlerClient = (parameters: {
  bundlerUrl: string
  chain: Chain
  client: Client<Transport>
}) => SliceKernelPasskeyBundlerClient

export type CreateSliceKernelPasskeyPaymasterClient = (parameters: {
  fetchSponsorshipRequest?: (request: Request) => Promise<Response>
  paymasterUrl: string
  transport?: Transport
}) => SliceKernelPasskeyPaymasterClient

export type SliceKernelPasskeyUserOperationEvent =
  | {
      account: Address
      type: "userOperationSubmitted"
      userOperationHash: Hex
    }
  | {
      account: Address
      revertReason?: string
      success: boolean
      transactionHash: Hex
      type: "userOperationReceipt"
      userOperationHash: Hex
    }

export type CreateSliceKernelPasskeyTransportParameters = {
  account: SmartAccount & {
    takeFeeQuote?: (
      operation: UserOperation<"0.9">
    ) => SliceWalletManagementCoSignResult["feeQuote"]
  }
  bundlerUrl: string
  chain?: Chain
  client: Client<Transport>
  createBundlerClient?: CreateSliceKernelPasskeyBundlerClient
  createPaymasterClient?: CreateSliceKernelPasskeyPaymasterClient
  /** Send Slice ID's paymaster RPC through the account's signed-in app. */
  fetchSponsorshipRequest?: (request: Request) => Promise<Response>
  /**
   * Persist the exact signed operation before a payment can reach the bundler.
   * Rejecting prevents submission. Observed submissions never reprice or retry.
   */
  beforeSubmitUserOperation?: (parameters: {
    account: Address
    chainId: number
    userOperation: Readonly<UserOperation<"0.9">>
    userOperationHash: Hex
  }) => Promise<void>
  onUserOperationEvent?: (event: SliceKernelPasskeyUserOperationEvent) => void
}
