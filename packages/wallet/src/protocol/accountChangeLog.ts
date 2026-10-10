import { encodeFunctionData, isAddressEqual, parseAbi } from "viem"
import { sliceWalletKernelAddresses } from "./constants"
import type { SliceKernelCall } from "./types/kernel"

/**
 * Slice's AccountChangeLog (packages/contracts/wallet): `record` emits
 * `AccountChanged` with its caller as the account.
 */
export const sliceWalletAccountChangeLogAbi = parseAbi([
  "function record(uint256 nonce)",
  "event AccountChanged(address indexed account, uint256 indexed nonce)"
])

/**
 * The call an account ends each of its changes with: it names itself in
 * Slice's AccountChangeLog, at the nonce (key and sequence) of the operation
 * making the change. A change that touches no Slice contract, or only ones
 * that emit nothing (a device removed, a recovery key's nonce burned), then
 * still shows at one address. The nonce is the same on every chain, so the
 * operation's callData is too.
 */
export const buildSliceWalletChangeRecordCall = (nonce: bigint) => ({
  data: encodeFunctionData({
    abi: sliceWalletAccountChangeLogAbi,
    args: [nonce],
    functionName: "record"
  }),
  to: sliceWalletKernelAddresses.accountChangeLog,
  value: 0n
})

/**
 * Whether `call` is exactly that record: to the change log, with `nonce` to
 * the byte and no value. Another nonce, more calldata, a value, or the same
 * selector at another address is not it.
 */
export const isSliceWalletChangeRecordCall = (
  call: SliceKernelCall,
  nonce: bigint
) => {
  const record = buildSliceWalletChangeRecordCall(nonce)
  return (
    isAddressEqual(call.to, record.to) &&
    (call.value ?? 0n) === 0n &&
    (call.data ?? "0x").toLowerCase() === record.data.toLowerCase()
  )
}
