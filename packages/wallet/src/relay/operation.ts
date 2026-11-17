import { type Address, type Hex, isAddressEqual, size, toHex } from "viem"
import {
  hashSliceWalletAccountTarget,
  parseSliceWalletAccountTarget,
  parseSliceWalletAccountTargetProof,
  serializeSliceWalletAccountTargetProof,
  verifySliceWalletAccountTargetProof,
  verifySliceWalletSignedOperation
} from "../protocol/accountTarget"
import {
  getSliceWalletAccountTargetKey,
  readSliceWalletAccountTargetMarkers
} from "../protocol/accountTargetMarkers"
import {
  isAcceptedSliceRotationUserOperation,
  isKernelReplayablePermissionValidationNonce,
  isKernelReplayableRootValidationNonce
} from "../protocol/execution/utils/sliceUserOperationPolicy"
import type { SliceWalletAccountTargetRow } from "../protocol/index"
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
import { assertSliceWalletReplayableUserOperation } from "../rotation/operation"
import type {
  SliceWalletRecoveryStop,
  SliceWalletRecoveryStopRequest
} from "../types/recoveryStop"
import type {
  SliceWalletRelayOperation,
  SliceWalletRelayOperationRefusal,
  SliceWalletRelayOperationRequest,
  SliceWalletRelayPasskey
} from "../types/relay"
import { isSliceWalletRelayFeeWithinCaps } from "./fees"
import { sliceWalletRelayLimits } from "./limits"

type JsonRecord = { readonly [key: string]: unknown }

const isRecord = (value: unknown): value is JsonRecord =>
  typeof value === "object" && value !== null && !Array.isArray(value)

const sameHex = (left: Hex, right: Hex) =>
  left.toLowerCase() === right.toLowerCase()

/** One to eight distinct chain ids. */
const areRelayChainIds = (chainIds: unknown): chainIds is readonly number[] =>
  Array.isArray(chainIds) &&
  chainIds.length > 0 &&
  chainIds.length <= sliceWalletRelayLimits.chains &&
  chainIds.every(
    (chainId) =>
      typeof chainId === "number" &&
      Number.isSafeInteger(chainId) &&
      chainId > 0
  ) &&
  new Set(chainIds).size === chainIds.length

/**
 * A relay request's operation read from JSON: exactly
 * `{ chainIds, signer, userOperation }`, the last two in the wire shape of
 * a target's proof (`parseSliceWalletAccountTargetProof`) signed for no
 * chain, so with no `chainId`, no deployment and no paymaster. Null for
 * anything else, any other key included.
 *
 * It reads a shape. Whether the relayer sends the operation is
 * `parseSliceWalletRelayOperation`'s to say.
 */
export const readSliceWalletRelayOperation = (
  value: unknown
): SliceWalletRelayOperationRequest | null => {
  if (
    !isRecord(value) ||
    Object.keys(value).sort().join(",") !== "chainIds,signer,userOperation" ||
    !areRelayChainIds(value.chainIds)
  )
    return null
  try {
    const { signer, userOperation } = parseSliceWalletAccountTargetProof({
      chainId: null,
      signer: value.signer,
      userOperation: value.userOperation
    })
    return {
      chainIds: [...value.chainIds],
      signer,
      userOperation: {
        callData: userOperation.callData,
        callGasLimit: userOperation.callGasLimit,
        maxFeePerGas: userOperation.maxFeePerGas,
        maxPriorityFeePerGas: userOperation.maxPriorityFeePerGas,
        nonce: userOperation.nonce,
        preVerificationGas: userOperation.preVerificationGas,
        sender: userOperation.sender,
        signature: userOperation.signature,
        verificationGasLimit: userOperation.verificationGasLimit
      }
    }
  } catch {
    // A signer or an operation that isn't one.
    return null
  }
}

/**
 * Whether a nonce is on a key the relayer sends an account change for: the
 * root's replayable key or a device permission's, at nonce key 0, in
 * canonical form. No other key is a change's.
 */
export const isSliceWalletRelayChangeNonce = (nonce: bigint) =>
  isKernelReplayableRootValidationNonce(nonce) ||
  isKernelReplayablePermissionValidationNonce(nonce)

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
 * Whether an operation is a target operation, and admitted as one: a change
 * whose batch ends with the two markers of a target
 * (`readSliceWalletAccountTargetMarkers`). It is admitted exactly when it
 * is another proof of the account's stored target:
 *
 * - the account has a target stored (`target_missing` otherwise);
 * - the markers are that target's version and hash (`target_mismatch`);
 * - the operation's signer signed it, under the validation its nonce names
 *   (`verifySliceWalletAccountTargetProof`; `signature_invalid`).
 *
 * Null for an operation that names no target: it is not this kind.
 */
export const readSliceWalletRelayTargetOperation = ({
  account,
  idOrigin,
  operation: { signer, userOperation },
  row
}: {
  account: Address
  idOrigin: string
  operation: Pick<SliceWalletRelayOperationRequest, "signer" | "userOperation">
  /** The account's stored target and its proof, or null for none. */
  row: SliceWalletAccountTargetRow | null
}):
  | { kind: "target" }
  | { refused: "signature_invalid" | "target_mismatch" | "target_missing" }
  | null => {
  const markers = readSliceWalletAccountTargetMarkers({
    account,
    callData: userOperation.callData
  })
  if (markers === null) return null
  if (row === null) return { refused: "target_missing" }
  let targetKey: bigint
  let version: number
  try {
    const target = parseSliceWalletAccountTarget(row.target)
    if (!isAddressEqual(target.account, account))
      return { refused: "target_mismatch" }
    targetKey = getSliceWalletAccountTargetKey(
      hashSliceWalletAccountTarget(target)
    )
    version = target.version
  } catch {
    // A row that holds no target names none.
    return { refused: "target_mismatch" }
  }
  if (markers.version !== version || markers.targetKey !== targetKey)
    return { refused: "target_mismatch" }
  return verifySliceWalletAccountTargetProof({
    idOrigin,
    proof: { chainId: null, signer, userOperation },
    target: row.target
  })
    ? { kind: "target" }
    : { refused: "signature_invalid" }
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

/**
 * Whether the Slice relayer sends `operation` for `account`, with no chain
 * read, and as which kind. Every check must hold, in this order, and each
 * refusal names the first that does not:
 *
 * 1. it is within the relay's bounds (`malformed`) and signed in Kernel's
 *    replayable mode, with no deployment and no paymaster
 *    (`not_replayable`);
 * 2. its sender is the account (`not_account_operation`);
 * 3. its fees are within the caps of every chain it names, its priority
 *    fee no more than its most (`fee_above_cap`);
 * 4. its signed gas limits are within the relay's (`gas_above_cap`);
 * 5. it is a kind the relayer sends, each on keys of its own and read by
 *    a predicate of its own; anything else is `not_admitted`:
 *    - with a fee, a change the account pays for (`change`): on a change's
 *      key (`isSliceWalletRelayChangeNonce`), every call one an account
 *      change may make on each chain it names
 *      (`isAcceptedSliceRotationUserOperation`), signed by its signer
 *      (`verifySliceWalletSignedOperation`; `signature_invalid`). Nothing
 *      else is asked of it: the account pays, and paying is what the
 *      target's markers and a seen request keep the relayer's money for;
 *    - with no fee, on a change's key: every call one an account change may
 *      make, and a target operation (`readSliceWalletRelayTargetOperation`).
 *      A change without markers is refused, the two burns of a request on
 *      this key included;
 *    - with no fee, on a stop's key (`isSliceWalletRelayStopNonce`): a
 *      one-prompt stop (`readSliceWalletRelayStopOperation`). A recovery
 *      request's own proposal and execution run on keys of that layout and
 *      are refused;
 *    - anything else: nothing;
 * 6. its signer is a passkey the account's rows hold, with that key
 *    (`signer_unknown`), and not removed (`signer_removed`). A removed
 *    passkey still installed on a stale chain validates there; only the
 *    row tells.
 *
 * It says nothing of any chain: `planSliceWalletRelay` does, from a read of
 * each.
 */
export const parseSliceWalletRelayOperation = ({
  account,
  idOrigin,
  operation,
  passkeys,
  row
}: {
  account: Address
  idOrigin: string
  operation: SliceWalletRelayOperationRequest
  /** The registry's rows of the account's passkeys. */
  passkeys: readonly SliceWalletRelayPasskey[]
  /** The account's stored target and its proof, or null for none. */
  row: SliceWalletAccountTargetRow | null
}):
  | { operation: SliceWalletRelayOperation }
  | { refused: SliceWalletRelayOperationRefusal } => {
  const refuse = (refused: SliceWalletRelayOperationRefusal) => ({ refused })
  const { chainIds, signer } = operation
  const limits = sliceWalletRelayLimits.operation
  if (
    !areRelayChainIds(chainIds) ||
    size(operation.userOperation.callData) > limits.callData ||
    size(operation.userOperation.signature) > limits.signature
  )
    return refuse("malformed")
  try {
    assertSliceWalletReplayableUserOperation(operation.userOperation)
  } catch {
    return refuse("not_replayable")
  }
  // The fields an operation is hashed and sent with, and no other.
  const userOperation = {
    callData: operation.userOperation.callData,
    callGasLimit: operation.userOperation.callGasLimit,
    maxFeePerGas: operation.userOperation.maxFeePerGas,
    maxPriorityFeePerGas: operation.userOperation.maxPriorityFeePerGas,
    nonce: operation.userOperation.nonce,
    preVerificationGas: operation.userOperation.preVerificationGas,
    sender: operation.userOperation.sender,
    signature: operation.userOperation.signature,
    verificationGasLimit: operation.userOperation.verificationGasLimit
  }
  if (!isAddressEqual(userOperation.sender, account))
    return refuse("not_account_operation")
  const paid = userOperation.maxFeePerGas !== 0n
  if (
    (!paid && userOperation.maxPriorityFeePerGas !== 0n) ||
    (paid &&
      !chainIds.every((chainId) =>
        isSliceWalletRelayFeeWithinCaps({
          chainId,
          maxFeePerGas: userOperation.maxFeePerGas,
          maxPriorityFeePerGas: userOperation.maxPriorityFeePerGas
        })
      ))
  )
    return refuse("fee_above_cap")
  // What charges no fee is paid by Slice: no more than it signs such an
  // operation with (`signedGas`).
  const { signedGas } = sliceWalletRelayLimits
  if (
    userOperation.verificationGasLimit >
      (paid ? limits.verificationGasLimit : signedGas.verificationGasLimit) ||
    userOperation.callGasLimit >
      (paid ? limits.callGasLimit : signedGas.callGasLimit) ||
    userOperation.preVerificationGas > limits.preVerificationGas
  )
    return refuse("gas_above_cap")
  // Each kind the relayer sends runs on keys of its own and is read on its
  // own; an operation that is none of them is refused here, before anything
  // the kinds share.
  const readKind = ():
    | { kind: "change" }
    | ReturnType<typeof readSliceWalletRelayTargetOperation>
    | ReturnType<typeof readSliceWalletRelayStopOperation>
    | { refused: SliceWalletRelayOperationRefusal } => {
    if (isSliceWalletRelayChangeNonce(userOperation.nonce)) {
      const policed = {
        callData: userOperation.callData,
        nonce: toHex(userOperation.nonce),
        sender: userOperation.sender
      }
      if (
        !chainIds.every((chainId) =>
          isAcceptedSliceRotationUserOperation({
            chainId,
            userOperation: policed
          })
        )
      )
        return refuse("not_admitted")
      if (paid)
        return verifySliceWalletSignedOperation({
          idOrigin,
          operation: { chainId: null, signer, userOperation }
        })
          ? { kind: "change" }
          : refuse("signature_invalid")
      return (
        readSliceWalletRelayTargetOperation({
          account,
          idOrigin,
          operation: { signer, userOperation },
          row
        }) ?? refuse("not_admitted")
      )
    }
    if (!paid && isSliceWalletRelayStopNonce(userOperation.nonce))
      return (
        readSliceWalletRelayStopOperation({
          idOrigin,
          operation: { signer, userOperation }
        }) ?? refuse("not_admitted")
      )
    return refuse("not_admitted")
  }
  const kind = readKind()
  if (kind === null) return refuse("not_admitted")
  if ("refused" in kind) return { refused: kind.refused }

  const held = passkeys.find(({ credential }) =>
    sameHex(credential.credentialIdHash, signer.credentialIdHash)
  )
  if (
    held === undefined ||
    !sameHex(held.credential.publicKey, signer.publicKey)
  )
    return refuse("signer_unknown")
  if (held.removed) return refuse("signer_removed")
  return {
    operation: { chainIds: [...chainIds], ...kind, signer, userOperation }
  }
}

/**
 * The account's stored proof as an operation for `chainIds`, or null when
 * the relayer does not send it: a proof signed for one chain (a device's
 * enabling operation), any other `parseSliceWalletRelayOperation` refuses,
 * or one with no fee that is no target operation. One with a fee is a
 * `change`, admitted as any other.
 */
export const getSliceWalletRelayStoredOperation = ({
  account,
  chainIds,
  idOrigin,
  passkeys,
  row
}: {
  account: Address
  chainIds: readonly number[]
  idOrigin: string
  passkeys: readonly SliceWalletRelayPasskey[]
  row: SliceWalletAccountTargetRow
}): SliceWalletRelayOperation | null => {
  const { chainId, signer, userOperation } = row.proof
  if (chainId !== null) return null
  const parsed = parseSliceWalletRelayOperation({
    account,
    idOrigin,
    operation: { chainIds, signer, userOperation },
    passkeys,
    row
  })
  return "operation" in parsed &&
    (parsed.operation.kind === "target" || parsed.operation.kind === "change")
    ? parsed.operation
    : null
}

/**
 * The account's stored stops the relayer sends, among `entries` as they are
 * kept beside the account's target: each one that reads as a one-prompt
 * stop (`parseSliceWalletRecoveryStop`), is the account's own operation and
 * was signed by its signer (`verifySliceWalletRecoveryStop`), with no chain
 * read. Any other entry is left out, never refused: the evidence of a
 * fee-paying stop is kept beside them and runs only where it was signed
 * for, and an entry nobody signed is nothing.
 *
 * Whoever signed it: a stored stop was checked against the account's
 * passkeys when it was written, and keeps working after its signer was
 * removed or the main passkey changed, which is when a chain it missed
 * most needs it. It runs only where the chain still holds its signer, and
 * its whole effect is to end one recovery request.
 *
 * At most `sliceWalletRelayLimits.storedStops` entries: more is no
 * account's list, and none is read.
 */
export const getSliceWalletRelayStoredStops = ({
  account,
  entries,
  idOrigin
}: {
  account: Address
  entries: readonly unknown[]
  idOrigin: string
}): SliceWalletRecoveryStop[] => {
  if (entries.length > sliceWalletRelayLimits.storedStops) return []
  return entries.flatMap((entry) => {
    let stop: SliceWalletRecoveryStop
    try {
      stop = parseSliceWalletRecoveryStop(entry)
    } catch {
      // Another form of entry, or none.
      return []
    }
    return isAddressEqual(stop.userOperation.sender, account) &&
      verifySliceWalletRecoveryStop({ idOrigin, stop })
      ? [stop]
      : []
  })
}
