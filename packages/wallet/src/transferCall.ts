import {
  decodeFunctionData,
  encodeFunctionData,
  erc20Abi,
  getAddress,
  isAddressEqual,
  maxUint256,
  zeroAddress
} from "viem"
import type { SliceSmartAccountCall } from "./protocol/types"
import type { SliceWalletTransferIntent } from "./types/transfer"

/** Decodes only a single native payment or canonical ERC-20 transfer call. */
export const decodeSliceWalletTransferCall = ({
  call,
  chainId
}: {
  call: SliceSmartAccountCall
  chainId: number
}): SliceWalletTransferIntent | null => {
  if (isAddressEqual(call.target, zeroAddress)) return null
  if (call.data === "0x" && call.value > 0n && call.value <= maxUint256) {
    return {
      amountRaw: call.value.toString(),
      asset: { chainId, type: "native" },
      recipient: getAddress(call.target)
    }
  }
  if (call.value !== 0n || call.data.length !== 138) return null
  try {
    const decoded = decodeFunctionData({ abi: erc20Abi, data: call.data })
    if (decoded.functionName !== "transfer") return null
    const [recipient, amount] = decoded.args
    if (
      amount <= 0n ||
      isAddressEqual(recipient, zeroAddress) ||
      encodeFunctionData({
        abi: erc20Abi,
        functionName: "transfer",
        args: [recipient, amount]
      }).toLowerCase() !== call.data.toLowerCase()
    )
      return null
    return {
      amountRaw: amount.toString(),
      asset: { address: getAddress(call.target), chainId, type: "erc20" },
      recipient: getAddress(recipient)
    }
  } catch {
    return null
  }
}
