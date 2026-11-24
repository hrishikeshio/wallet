import {
  getSliceTokenAddress,
  isSupportedSliceCheckoutChainId,
  nativeUsdcDeployments,
  sliceDevelopmentChains
} from "@slicekit/abi/deployments"
import { type Address, isAddressEqual, zeroAddress } from "viem"
import type { SliceWalletPermissionToken } from "../types/policy"

const mirroredChainId = (chainId: number) =>
  (
    sliceDevelopmentChains as Readonly<
      Record<string, { mirrorsChainId: number } | undefined>
    >
  )[String(chainId)]?.mirrorsChainId ?? chainId

/**
 * The tokens Slice ID approves in an app's permission for now: the native
 * currency, Circle's USDC, and Slice's checkout currencies where Slice's
 * commerce runs. A permission itself may name any token, but
 * `SpendingLimitHook` counts standard tokens only, never fee-on-transfer,
 * rebasing or callback tokens.
 */
export const getSliceWalletPermissionTokens = (
  chainId: number
): readonly SliceWalletPermissionToken[] => {
  const usdc = nativeUsdcDeployments[mirroredChainId(chainId)]
  return [
    { address: zeroAddress, decimals: 18, symbol: "ETH" },
    ...(usdc === undefined
      ? []
      : [
          {
            address: usdc.toLowerCase() as Address,
            decimals: 6,
            symbol: "USDC"
          }
        ]),
    ...(isSupportedSliceCheckoutChainId(chainId)
      ? [
          {
            address: getSliceTokenAddress({
              chainId,
              token: "EURC"
            }).toLowerCase() as Address,
            decimals: 6,
            symbol: "EURC"
          }
        ]
      : [])
  ]
}

/** An app permission's token on a chain, the zero address for native. */
export const getSliceWalletPermissionToken = (
  chainId: number,
  token: Address
) =>
  getSliceWalletPermissionTokens(chainId).find(({ address }) =>
    isAddressEqual(address, token)
  ) ?? null
