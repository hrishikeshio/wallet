import type {
  Address,
  Chain,
  Client,
  Hex,
  JsonRpcAccount,
  LocalAccount,
  Transport
} from "viem"
import type {
  CreateWebAuthnCredentialParameters,
  P256Credential,
  ToWebAuthnAccountParameters
} from "viem/account-abstraction"
import type {
  SliceKernelAccount,
  SliceKernelInstall,
  SliceWalletKernelTypedData,
  SliceWalletRegisteredRootCredential
} from "../protocol/index"
import type { SliceWalletUnsignedUserOperation } from "./frame"
export type SliceWalletActivityTokenDescriptor = {
  address: Address
  symbol: string
}

export type SliceWalletAccountActivityField<Value> =
  | { status: "available"; value: Value }
  | {
      error: { code: number | null; message: string }
      status: "unavailable"
    }

export type SliceWalletAccountActivity = {
  address: Address
  code: SliceWalletAccountActivityField<Hex | null>
  nativeBalance: SliceWalletAccountActivityField<string>
  tokenBalances: Readonly<
    Record<string, SliceWalletAccountActivityField<string>>
  >
}

export type SliceWalletAccountActivityBatchRequest = {
  id: number
  jsonrpc: "2.0"
  method: "eth_call" | "eth_getBalance" | "eth_getCode"
  params: readonly (string | { data: Hex; to: Address })[]
}

export type SliceWalletAccountActivityBatchResponse = {
  error?: { code: number; message: string }
  id: number
  jsonrpc: "2.0"
  result?: string
}

export type SliceWalletPasskeyCredential = Pick<
  P256Credential,
  "id" | "publicKey"
>

export type CreateSliceWalletPasskeyParameters = {
  authenticatorSelection?: CreateWebAuthnCredentialParameters["authenticatorSelection"]
  excludeCredentialIds?: readonly string[]
  name: string
  rpName?: string
  timeout?: number
}

export type SliceWalletPublicClient = Client<
  Transport,
  Chain | undefined,
  JsonRpcAccount | LocalAccount | undefined
>

export type SliceWalletKernelAccount = SliceKernelAccount

export type SliceWalletRootSignaturePurpose = "typed_data" | "user_operation"

export type SliceWalletRootSignatureRequest =
  | {
      purpose: "typed_data"
      source?:
        | {
            message: string
            messageFormat: "hex" | "text"
            purpose: "message"
          }
        | {
            purpose: "application_typed_data"
            typedDataJson: string
          }
      typedData: SliceWalletKernelTypedData
    }
  | {
      purpose: "user_operation"
      userOperation: SliceWalletUnsignedUserOperation
    }

/** A passkey's WebAuthn assertion, with its signature's scalars. */
export type SliceWalletPasskeyAssertion = {
  authenticatorData: Hex
  clientDataJSON: string
  r: bigint
  s: bigint
}

/**
 * One approval by both of an owner's keys of `challenge`
 * (`getSliceWalletCompositeKeyDigest`), from one passkey prompt: the
 * passkey's assertion of it, and the signature of it by the leanSPHINCS
 * key derived from the same prompt's secret.
 */
export type SliceWalletOwnerSigner = (challenge: Hex) => Promise<{
  assertion: SliceWalletPasskeyAssertion
  leanSphincsSignature: Hex
}>

export type SliceWalletRootSigner = (
  hash: Hex,
  purpose: SliceWalletRootSignaturePurpose,
  request?: SliceWalletRootSignatureRequest
) => Promise<Hex>

export type CreateSliceWalletKernelAccountParameters = {
  address?: `0x${string}`
  chainId?: number
  client: SliceWalletPublicClient
  credential: SliceWalletPasskeyCredential
  factoryVersion?: string
  getFn?: ToWebAuthnAccountParameters["getFn"]
  /** The passkey's leanSPHINCS key, the owner's other key. */
  leanSphincs: {
    publicKey: Hex
    /** Its signature of `message`. */
    sign: (message: Hex) => Promise<Hex>
  }
  /**
   * The root's install hash, where the caller knows it: signing then reads
   * nothing before the passkey's prompt. Read from the chain otherwise.
   */
  rootInstallHash?: Hex
  rpId?: ToWebAuthnAccountParameters["rpId"]
}

export type CreateSliceWalletRegisteredKernelAccountParameters = {
  address?: `0x${string}`
  chainId: number
  client: SliceWalletPublicClient
  credential: SliceWalletRegisteredRootCredential
  factoryVersion?: string
  index?: bigint
  initConfig?: readonly SliceKernelInstall[]
  rootSigner?: SliceWalletRootSigner
}
