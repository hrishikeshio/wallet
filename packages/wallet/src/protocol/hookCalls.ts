import { hookAbi } from "@slicekit/abi"
import { decodeFunctionData, getAbiItem, toFunctionSelector } from "viem"
import type { WalletCall } from "./types/policy"

/** Selector of the hooks' `configure`. */
export const configureHookSelector = toFunctionSelector(
  getAbiItem({ abi: hookAbi, name: "configure" })
)

// `HookScope.Product`: the hooks of a product or one of its variants
const productHookScope = 2

/**
 * A store-management key configures the hooks of products. Slice co-signs each
 * of its operations, so the scope is held here rather than by a rule per hook,
 * whose installation would pass the chains' gas limits.
 */
export const assertProductHookCall = (call: WalletCall) => {
  const { args, functionName } = decodeFunctionData({
    abi: hookAbi,
    data: call.data ?? "0x"
  })
  if (functionName !== "configure" || args[0].scope !== productHookScope)
    throw new Error("Wallet call configures hooks outside its products.")
}
