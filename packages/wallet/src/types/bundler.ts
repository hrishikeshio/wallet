import type { Hex } from "viem"
import type {
  SliceAcceptedSenderCode,
  SliceBundlerUserOperationAuthorizer,
  SliceSenderAccountFetch,
  SliceUserOperationPolicyFetch
} from "../protocol/execution"
import type { SliceWalletProtocolValue } from "../protocol/types/frame"

export type SliceWalletPaymasterContextValue = Exclude<
  SliceWalletProtocolValue,
  bigint
>
export type SliceWalletCanonicalPaymasterContext = {
  canonicalHash: Hex
  canonicalJson: string
  value: SliceWalletPaymasterContextValue
}
export type SliceWalletRequestPaymasterService = {
  context?: SliceWalletCanonicalPaymasterContext
  url?: string
}

export type SliceBundlerRpcUrlParameters = {
  bundlerRpcUrl?: string
  chainId?: number
}
export type SliceBundlerRequestOptions = {
  acceptedSenderCode?: readonly SliceAcceptedSenderCode[]
  authorizeUserOperation?: SliceBundlerUserOperationAuthorizer
  fetch?: SliceUserOperationPolicyFetch
  fetchSenderAccount?: SliceSenderAccountFetch
}
