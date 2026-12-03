import { decodeFunctionData, parseAbi, toFunctionSelector } from "viem"
import type { WalletCall } from "./types/policy"

// `hookAbi`'s, which this layer doesn't import: a test keeps them equal.
const configureHookAbi = parseAbi([
  "struct HookTarget { uint256 slicerId; uint8 scope; uint32 id; uint32 variantId; }",
  "function configure(HookTarget target, bytes params)"
])

/** Selector of the hooks' `configure`. */
export const configureHookSelector = toFunctionSelector(configureHookAbi[0])

// `HookScope.Product`: the hooks of a product or one of its variants
const productHookScope = 2

/**
 * A store-management key configures the hooks of products. Slice co-signs each
 * of its operations, so the scope is held here rather than by a rule per hook,
 * whose installation would pass the chains' gas limits.
 */
export const assertProductHookCall = (call: WalletCall) => {
  const { args } = decodeFunctionData({
    abi: configureHookAbi,
    data: call.data ?? "0x"
  })
  if (args[0].scope !== productHookScope)
    throw new Error("Wallet call configures hooks outside its products.")
}
