import {
  decodeFunctionData,
  encodeFunctionData,
  erc20Abi,
  getAddress,
  isAddressEqual,
  maxUint256,
  zeroAddress
} from "viem"
import { readSliceWalletAccountTargetMarkers } from "./protocol/accountTargetMarkers"
import {
  classifySliceSmartAccountCall,
  getSliceSmartAccountCalls
} from "./protocol/execution"
import { maxAcceptedSliceCallsPerBatch } from "./protocol/execution/utils/sliceUserOperationLimits"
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

/**
 * The one transfer a send's batch makes, or null for any other batch. A
 * send's batch is one of two shapes:
 *
 * - the transfer alone;
 * - the transfer with what brings the chain to the account's target folded
 *   in: calls of account administration that move no value, then the
 *   transfer, then the target's two markers
 *   (`readSliceWalletAccountTargetMarkers`), within one batch
 *   (`maxAcceptedSliceCallsPerBatch`).
 *
 * Anything else is refused: no transfer, two of them, a call of any other
 * kind, administration after the transfer, or administration without the
 * markers that name what it leads to. A reviewed send and the relay that
 * forwards it read the batch here, so both take the same two shapes.
 */
export const getSliceWalletSendTransferCall = ({
  callData,
  chainId,
  sender
}: {
  callData: `0x${string}`
  chainId: number
  sender: `0x${string}`
}): {
  call: SliceSmartAccountCall
  intent: SliceWalletTransferIntent
} | null => {
  const calls = getSliceSmartAccountCalls(callData)
  if (calls === null || calls.length > maxAcceptedSliceCallsPerBatch)
    return null
  const folded = calls.length > 1
  // The transfer is the batch, or the call before the two markers.
  const call = folded ? calls.at(-3) : calls[0]
  if (call === undefined) return null
  if (
    folded &&
    (readSliceWalletAccountTargetMarkers({ account: sender, callData }) ===
      null ||
      !calls.slice(0, -3).every(
        (administration) =>
          administration.value === 0n &&
          classifySliceSmartAccountCall(administration, {
            allowAccountAdministration: true,
            chainId,
            sender
          }) === "account"
      ))
  )
    return null
  const intent = decodeSliceWalletTransferCall({ call, chainId })
  return intent === null ? null : { call, intent }
}
