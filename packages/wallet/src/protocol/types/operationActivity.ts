import type { Address, Hex } from "viem"

export type SliceWalletOperationActivityStatus =
  | "signed"
  | "submission_unknown"
  | "submitted"
  | "confirmed"
  | "reverted"

export type SliceWalletOperationActivityCall = {
  to: Address
  valueRaw: string
  selector: Hex | null
  dataHash: Hex
}

export type SliceWalletOperationActivityTransfer = {
  recipient: Address
  amountRaw: string
  /** null is the chain's native currency; metadata is resolved at display time. */
  tokenAddress: Address | null
}

type OperationActivityBase = {
  id: string
  account: Address
  chainId: number
  userOperationHash: Hex
  nonceRaw: string
  callDataHash: Hex
  calls: SliceWalletOperationActivityCall[]
  status: SliceWalletOperationActivityStatus
  recordedAt: string
  submittedAt: string | null
  observedAt: string | null
  confirmedAt: string | null
  transactionHash: Hex | null
  actualFeeRaw: string | null
}

export type SliceWalletOperationActivity = OperationActivityBase &
  (
    | {
        source: "slice_api_execution"
        delegationId: string
        permissionId: Hex
        policyHash: Hex
        connectionId: string | null
        appOrigin: string | null
        signedAt: string
        transfer: null
      }
    | {
        source: "slice_id_send"
        delegationId: null
        permissionId: Hex | null
        policyHash: null
        connectionId: null
        appOrigin: null
        signedAt: null
        transfer: SliceWalletOperationActivityTransfer
      }
  )

export type SliceWalletOperationActivityPage = {
  items: SliceWalletOperationActivity[]
  cursor: string | null
  observedAt: string
  coverage: {
    source: "slice_wallet_operations"
    chainId: number
    retainedFrom: string | null
    earlierEvents: "not_recorded"
  }
}

export type SliceWalletOperationActivityListInput = {
  chainId: number
  limit?: number
  cursor?: string
  statuses?: SliceWalletOperationActivityStatus[]
  sources?: SliceWalletOperationActivity["source"][]
}

export type CreateSliceWalletOperationActivityClientArgs = {
  fetch: typeof fetch
  url: string
}
