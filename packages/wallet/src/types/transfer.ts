import type { Address, Hex } from "viem"
import type {
  SliceWalletAsset,
  SliceWalletErc20Asset,
  SliceWalletNativeAsset
} from "./assets"

export type SliceWalletTransferIntent = {
  amountRaw: string
  asset: SliceWalletAsset
  recipient: Address
}

export type SliceWalletTransferToken = {
  address: Address
  decimals: number
  symbol: string
}

export type SliceWalletTransferAsset =
  | SliceWalletNativeAsset
  | (SliceWalletErc20Asset & Omit<SliceWalletTransferToken, "address">)

export type SliceWalletTransferFee = {
  /** Sum of the account-side UserOperation gas limits. */
  gasLimitRaw: string
  maxFeePerGasRaw: string
  maxPriorityFeePerGasRaw: string
  /** Maximum native amount the account can be charged for this operation. */
  maximumFeeRaw: string
}

export type SliceWalletTransferReview = Omit<
  SliceWalletTransferIntent,
  "asset"
> & {
  account: Address
  asset: SliceWalletTransferAsset
  deploysAccount: boolean
  fee: SliceWalletTransferFee
}

export type SliceWalletPreparedTransferIdentity = {
  entryPoint: Address
  expiresAt: number
  preparedAt: number
  review: SliceWalletTransferReview
  reviewHash: Hex
  userOperationHash: Hex
  version: 1
}

export type SliceWalletTransferMinedReceipt = {
  actualFeeRaw: string
  blockNumberRaw: string
  /** A paymaster paid the fee, not the account. */
  sponsored?: true
  status: "confirmed" | "reverted"
  transactionHash: Hex
  userOperationHash: Hex
  revertReason?: string
}
