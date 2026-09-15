import type { Address, Hex } from "viem"

export type SliceWalletNativeTransferFee = {
  /** Sum of the account-side UserOperation gas limits. */
  gasLimitRaw: string
  maxFeePerGasRaw: string
  maxPriorityFeePerGasRaw: string
  /** Maximum native amount the account can be charged for this operation. */
  maximumFeeRaw: string
}

export type SliceWalletNativeTransferReview = {
  account: Address
  amountRaw: string
  asset: { chainId: number; type: "native" }
  deploysAccount: boolean
  fee: SliceWalletNativeTransferFee
  recipient: Address
}

export type SliceWalletPreparedNativeTransferIdentity = {
  entryPoint: Address
  expiresAt: number
  preparedAt: number
  review: SliceWalletNativeTransferReview
  reviewHash: Hex
  userOperationHash: Hex
  version: 1
}

export type SliceWalletNativeTransferMinedReceipt = {
  actualFeeRaw: string
  blockNumberRaw: string
  status: "confirmed" | "reverted"
  transactionHash: Hex
  userOperationHash: Hex
  revertReason?: string
}
