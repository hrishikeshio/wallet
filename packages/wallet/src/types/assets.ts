import type { Address, Hex } from "viem"

export type SliceWalletNativeAsset = {
  chainId: number
  type: "native"
}

export type SliceWalletErc20Asset = {
  address: Address
  chainId: number
  type: "erc20"
}

export type SliceWalletAsset = SliceWalletNativeAsset | SliceWalletErc20Asset

export type SliceWalletAssetKey =
  | `eip155:${number}/native`
  | `eip155:${number}/erc20:${Address}`

export type SliceWalletAssetReadErrorCode =
  | "contract_not_found"
  | "invalid_metadata"
  | "read_failed"

export type SliceWalletAssetReadField<Value> =
  | { status: "available"; value: Value }
  | {
      error: { code: SliceWalletAssetReadErrorCode; message: string }
      status: "unavailable"
    }

export type SliceWalletAssetBalance = {
  asset: SliceWalletAsset
  /** Exact balance in the asset's base unit. */
  balance: SliceWalletAssetReadField<string>
}

export type SliceWalletErc20Metadata = {
  asset: SliceWalletErc20Asset
  code: SliceWalletAssetReadField<Hex>
  decimals: SliceWalletAssetReadField<number>
  name: SliceWalletAssetReadField<string>
  symbol: SliceWalletAssetReadField<string>
}
