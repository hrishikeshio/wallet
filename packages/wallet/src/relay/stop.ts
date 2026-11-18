import { serializeSliceWalletAccountTargetProof } from "../protocol/accountTarget"
import {
  decodeKernelNonce,
  getKernelReplayableRootNonceKey,
  parseKernelReplayablePermissionNonce,
  splitKernelNonce
} from "../protocol/kernel"
import {
  parseSliceWalletRecoveryStop,
  verifySliceWalletRecoveryStop
} from "../recoveryStop"
import type {
  SliceWalletRecoveryStop,
  SliceWalletRecoveryStopRequest
} from "../types/recoveryStop"
import type { SliceWalletRelayOperationRequest } from "../types/relay"

/**
 * Whether a nonce is on a key a one-prompt stop can run on: the root's
 * replayable key or a permission's, in canonical form, under a nonce key of
 * 1 to 65,535 (a recovery request's own). Never nonce key 0, which is a
 * change's.
 *
 * By layout a permission's such key is also a recovery request's own, where
 * its guardians' proposal and execution run. The nonce alone does not tell
 * them apart: `readSliceWalletRelayStopOperation` does, which takes the key
 * only as the operation's own signer's, with the two burns as its calls.
 * The relayer sends neither a proposal nor an execution.
 */
export const isSliceWalletRelayStopNonce = (nonce: bigint) => {
  if (nonce < 0n || nonce >> 256n !== 0n) return false
  const { customKey } = decodeKernelNonce(nonce)
  if (customKey === 0n) return false
  return (
    splitKernelNonce(nonce).key ===
      getKernelReplayableRootNonceKey(customKey) ||
    parseKernelReplayablePermissionNonce(nonce) !== null
  )
}

/**
 * Whether an operation is the one-prompt stop of a recovery request, and
 * admitted as one. It is a stop exactly when `parseSliceWalletRecoveryStop`
 * reads it as one, and nothing wider:
 *
 * - replayable mode exactly, no fee, gas within the relay's terms;
 * - call data that is, byte for byte, the account's batch of the two burns
 *   of one recovery request's key: no third call, no cancel, no marker, no
 *   second key, no key that is not a request's;
 * - a nonce on the signer's own replayable key (the root's, or the signer's
 *   device permission's) under that same request key, the signer's
 *   permission not being the request's.
 *
 * It is then admitted when its signer signed it, with no chain read
 * (`verifySliceWalletRecoveryStop`; `signature_invalid`). The sequence is
 * not judged here: EntryPoint takes only the next.
 *
 * Null for an operation that is no such stop: it is not this kind. Whose
 * account the operation is, and whether the account holds its signer, are
 * `parseSliceWalletRelayOperation`'s checks, for every kind.
 */
export const readSliceWalletRelayStopOperation = ({
  idOrigin,
  operation: { signer, userOperation }
}: {
  idOrigin: string
  operation: Pick<SliceWalletRelayOperationRequest, "signer" | "userOperation">
}):
  | { kind: "stop"; request: SliceWalletRecoveryStopRequest }
  | { refused: "signature_invalid" }
  | null => {
  let stop: SliceWalletRecoveryStop
  try {
    const wire = serializeSliceWalletAccountTargetProof({
      chainId: null,
      signer,
      userOperation
    })
    stop = parseSliceWalletRecoveryStop({
      signer: wire.signer,
      userOperation: wire.userOperation
    })
  } catch {
    // Anything that is not a stop is another kind's, or nobody's.
    return null
  }
  return verifySliceWalletRecoveryStop({ idOrigin, stop })
    ? { kind: "stop", request: stop.request }
    : { refused: "signature_invalid" }
}
