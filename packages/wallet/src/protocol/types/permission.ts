import type { SliceWalletFrameSession } from "./frame"
import type { SliceKernelClient } from "./kernel"

export type BuildSliceWalletPermissionEnableTypedDataParameters = {
  address: `0x${string}`
  client: SliceKernelClient
  enableNonce?: bigint
  session: SliceWalletFrameSession
}

/**
 * An execution key as the account holds it: `installed`; `enableable` when
 * it is not installed but its enable approval is still unspent; or `removed`.
 */
export type SliceWalletExecutionKeyState = {
  /** The account's install nonce, which an enable approval signs. */
  installNonce: bigint
  status: "enableable" | "installed" | "removed"
}
