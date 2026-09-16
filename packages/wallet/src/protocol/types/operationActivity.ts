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

export type SliceWalletOperationActivity = {
  id: string
  source: "slice_api_execution"
  account: Address
  chainId: number
  userOperationHash: Hex
  nonceRaw: string
  callDataHash: Hex
  calls: SliceWalletOperationActivityCall[]
  delegationId: string
  permissionId: Hex
  policyHash: Hex
  connectionId: string | null
  appOrigin: string | null
  status: SliceWalletOperationActivityStatus
  recordedAt: string
  signedAt: string
  submittedAt: string | null
  observedAt: string | null
  confirmedAt: string | null
  transactionHash: Hex | null
  actualFeeRaw: string | null
}

export type SliceWalletOperationActivityPage = {
  items: SliceWalletOperationActivity[]
  cursor: string | null
  observedAt: string
  coverage: {
    source: "slice_api_execution"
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
}

export type CreateSliceWalletOperationActivityClientArgs = {
  fetch: typeof fetch
  url: string
}
