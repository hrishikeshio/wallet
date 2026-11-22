import { splitKernelNonce } from "../protocol/kernel"
import { resolveSliceWalletRecoveryStopAction } from "../recoveryStop"
import type { SliceWalletRecoveryStop } from "../types/recoveryStop"
import type {
  SliceWalletRelayOperation,
  SliceWalletRelayOperationSource,
  SliceWalletRelayPlan
} from "../types/relay"
import type { SliceWalletAccountState } from "../types/rotation"

type StopOperation = Extract<SliceWalletRelayOperation, { kind: "stop" }>

/** A stored stop as the operation a chain's plan sends. */
export const storedStopOperation = (
  chainId: number,
  { request, signer, userOperation }: SliceWalletRecoveryStop
): StopOperation => ({
  chainIds: [chainId],
  kind: "stop",
  request,
  signer,
  userOperation
})

/**
 * A stop's plan on the chain `state` was read from
 * (`resolveSliceWalletRecoveryStopAction`): where the account has no code,
 * `no_code` (a stop deploys nothing); where a stop at sequence 0 finds the
 * request's key at 2 or more, `current`, and so for one past a later stop's
 * sequence; otherwise the stop's own key stands at its sequence
 * (`nonce_mismatch`) and the chain holds its signer as an owner under the
 * install hash it signed under (`signer_without_authority`), and the stop
 * is sent alone. A stop needs nothing else of the chain: no version, no
 * floor, no target.
 */
export const planSliceWalletRelayStop = ({
  source,
  state,
  stop
}: {
  source: SliceWalletRelayOperationSource
  state: SliceWalletAccountState
  stop: StopOperation
}): SliceWalletRelayPlan => {
  const { request, signer, userOperation } = stop
  const { sequence } = splitKernelNonce(userOperation.nonce)
  const action = resolveSliceWalletRecoveryStopAction({
    state,
    stop: { request, sequence, signer, userOperation }
  })
  if (action === "no_code") return { reason: "no_code", status: "refused" }
  if (action === "ended") return { status: "current" }
  // Past a later stop's sequence its bytes ran here, or another's did:
  // nothing tells, and nothing is to be sent. At sequence 0 the request is
  // not ended (`ended` is asked first) and these bytes never will be.
  if (action === "spent")
    return sequence === 0n
      ? { reason: "nonce_mismatch", status: "refused" }
      : { status: "current" }
  if (action === "earlier_stop_missing")
    return { reason: "nonce_mismatch", status: "refused" }
  if (action === "signer_without_authority")
    return { reason: "signer_without_authority", status: "refused" }
  return {
    status: "planned",
    steps: [{ kind: "operation", operation: stop, source }]
  }
}
