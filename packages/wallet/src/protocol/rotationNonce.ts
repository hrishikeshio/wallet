import { assertSliceWalletAccountTargetVersion } from "./accountTargetMarkers"
import {
  getKernelReplayableRootNonceKey,
  getKernelRootNonceKey
} from "./kernel/nonce"

/**
 * The EntryPoint key each chain's own operation of an account change runs
 * on: the root's, bound to its chain, under nonce key 1
 * (`0x00 ‖ 0x00 ‖ 20 zero bytes ‖ 0x0001`). Everyday operations take nonce
 * key 0, so a change signed for a chain that can't pay for it yet stays
 * valid there. Every catch-up copy that runs on a chain moves it on there
 * too (`EntryPoint.incrementNonce`), so an operation built from that chain's
 * state before the copy ran never runs after it.
 */
export const sliceWalletChainRotationNonceKey = getKernelRootNonceKey(1n)

/**
 * The EntryPoint key an account change's catch-up copy runs on, signed once
 * for every chain: the root's replayable key under nonce key 0
 * (`0x40 ‖ 0x00 ‖ 20 zero bytes ‖ 0x0000`). A recovery stop runs on the
 * replayable key under its request's own nonce key, never 0.
 */
export const sliceWalletReplayableRotationNonceKey =
  getKernelReplayableRootNonceKey()

/**
 * The nonce of the catch-up copy of the change that sets a target's
 * `version`: the replayable rotation key at `version - 1`, its index in the
 * account's copies. A chain brought up from its creation by copies alone
 * takes them in order, each only once every earlier one ran.
 */
export const getSliceWalletAccountChangeCopyNonce = (version: number) => {
  assertSliceWalletAccountTargetVersion(version)
  return (sliceWalletReplayableRotationNonceKey << 64n) | BigInt(version - 1)
}
