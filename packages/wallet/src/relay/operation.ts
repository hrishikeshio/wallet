import { type Address, isAddressEqual, size } from "viem"
import { getSliceWalletExecutionSafetyEnvelope } from "../executionSafety"
import { parseSliceWalletAccountTargetProof } from "../protocol/accountTarget"
import type { SliceWalletAccountTargetRow } from "../protocol/index"
import { decodeKernelNonce, kernelValidationMode } from "../protocol/kernel"
import {
  parseSliceWalletRecoveryStop,
  verifySliceWalletRecoveryStop
} from "../recoveryStop"
import type { SliceWalletRecoveryStop } from "../types/recoveryStop"
import type {
  SliceWalletRelayOperation,
  SliceWalletRelayOperationRefusal,
  SliceWalletRelayOperationRequest,
  SliceWalletRelayPasskey
} from "../types/relay"
import { getSliceWalletRelayOperationBatchGas } from "./batch"
import {
  isSliceWalletRelayChangeNonce,
  isSliceWalletRelayCopyNonce,
  readSliceWalletRelayChangeOperation,
  readSliceWalletRelayCopyOperation,
  storedTargetOf
} from "./changeOperation"
import { isSliceWalletRelayFeeWithinCaps } from "./fees"
import { sliceWalletRelayLimits } from "./limits"
import {
  isSliceWalletRelayStopNonce,
  readSliceWalletRelayStopOperation
} from "./stop"

type JsonRecord = { readonly [key: string]: unknown }

const isRecord = (value: unknown): value is JsonRecord =>
  typeof value === "object" && value !== null && !Array.isArray(value)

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

/** A quantity as JSON carries one, or null. */
const readQuantity = (value: unknown) => {
  if (typeof value !== "string" || !/^0x(0|[1-9a-f][0-9a-f]*)$/.test(value))
    return null
  return BigInt(value)
}

/**
 * A relay request's operation read from JSON: exactly
 * `{ chainIds, signer, userOperation }`, the last two in the wire shape of
 * a target's proof (`parseSliceWalletAccountTargetProof`): signed for no
 * chain where its nonce is replayable (no deployment, no paymaster), and
 * for its one chain otherwise, with its deployment and paymaster where it
 * has them. Null for anything else, any other key included.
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
    !areRelayChainIds(value.chainIds) ||
    !isRecord(value.userOperation)
  )
    return null
  const nonce = readQuantity(value.userOperation.nonce)
  if (nonce === null || nonce >> 256n !== 0n) return null
  const replayable =
    decodeKernelNonce(nonce).validationMode === kernelValidationMode.replayable
  const [only, ...others] = value.chainIds
  if (!replayable && (only === undefined || others.length > 0)) return null
  try {
    const { signer, userOperation } = parseSliceWalletAccountTargetProof({
      chainId: replayable ? null : only,
      signer: value.signer,
      userOperation: value.userOperation
    })
    return { chainIds: [...value.chainIds], signer, userOperation }
  } catch {
    // A signer or an operation that isn't one.
    return null
  }
}

/**
 * Whether the Slice relayer sends `operation` for `account`, with no chain
 * read, and as which kind. Every check must hold, in this order, and each
 * refusal names the first that does not:
 *
 * 1. it is within the relay's bounds (`malformed`);
 * 2. its sender is the account (`not_account_operation`);
 * 3. its fees are within the caps of every chain it names, its priority
 *    fee no more than its most, or both 0 (`fee_above_cap`);
 * 4. its signed gas limits are within the relay's (a copy, which charges
 *    no fee, within a change's call gas and `signedGas`' verification gas;
 *    a stop within `signedGas`), its paymaster's within its chain's, and
 *    what its transaction executes with them
 *    (`getSliceWalletRelayOperationBatchGas`) within `transactionGas`
 *    (`gas_above_cap`);
 * 5. it is a kind the relayer sends, each on keys of its own and read by
 *    a predicate of its own; anything else is `not_admitted`:
 *    - a chain's own operation of a change (`change`,
 *      `readSliceWalletRelayChangeOperation`), for exactly one chain: with a
 *      fee, or with none where another chain's operation pays for it;
 *    - with no fee, a catch-up copy (`copy`,
 *      `readSliceWalletRelayCopyOperation`);
 *    - with no fee, a one-prompt stop (`stop`,
 *      `readSliceWalletRelayStopOperation`). A recovery request's own
 *      proposal and execution run on the recovery permission's keys and
 *      are refused;
 * 6. its signer is a passkey the account's rows hold, with that key
 *    (`signer_unknown`), and not removed (`signer_removed`). A removed
 *    passkey still an owner on a stale chain validates there; only the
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
  const { chainIds, signer, userOperation } = operation
  const limits = sliceWalletRelayLimits.operation
  if (
    !areRelayChainIds(chainIds) ||
    size(userOperation.callData) > limits.callData ||
    size(userOperation.signature) > limits.signature
  )
    return refuse("malformed")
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
  // A chain's own change, with a fee or covered by another chain's, is
  // signed at a change's limits; a copy, at the call gas its calls take, a
  // change's at most, and a stop at no more than Slice signs one with
  // (`signedGas`). Neither deploys, so neither verifies more than
  // `signedGas` allows.
  const change = paid || isSliceWalletRelayChangeNonce(userOperation.nonce)
  const copy = !change && isSliceWalletRelayCopyNonce(userOperation.nonce)
  const { signedGas } = sliceWalletRelayLimits
  if (
    userOperation.verificationGasLimit >
      (change ? limits.verificationGasLimit : signedGas.verificationGasLimit) ||
    userOperation.callGasLimit >
      (change || copy ? limits.callGasLimit : signedGas.callGasLimit) ||
    userOperation.preVerificationGas > limits.preVerificationGas ||
    !chainIds.every((chainId) => {
      const envelope = getSliceWalletExecutionSafetyEnvelope(chainId)
      return (
        (userOperation.paymasterVerificationGasLimit ?? 0n) <=
          envelope.maxPaymasterVerificationGasLimit &&
        (userOperation.paymasterPostOpGasLimit ?? 0n) <=
          envelope.maxPaymasterPostOpGasLimit
      )
    }) ||
    // Sent alone, its transaction executes with no more than any other.
    getSliceWalletRelayOperationBatchGas(userOperation) >
      sliceWalletRelayLimits.transactionGas
  )
    return refuse("gas_above_cap")
  // Each kind the relayer sends runs on keys of its own and is read on its
  // own; an operation that is none of them is refused here, before anything
  // the kinds share.
  const readKind = ():
    | NonNullable<ReturnType<typeof readSliceWalletRelayChangeOperation>>
    | NonNullable<ReturnType<typeof readSliceWalletRelayCopyOperation>>
    | NonNullable<ReturnType<typeof readSliceWalletRelayStopOperation>>
    | { refused: SliceWalletRelayOperationRefusal } => {
    const [only, ...others] = chainIds
    if (change)
      return only === undefined || others.length > 0
        ? refuse("not_admitted")
        : (readSliceWalletRelayChangeOperation({
            account,
            chainId: only,
            idOrigin,
            operation: { signer, userOperation },
            row
          }) ?? refuse("not_admitted"))
    if (copy)
      return (
        readSliceWalletRelayCopyOperation({
          account,
          chainIds,
          idOrigin,
          operation: { signer, userOperation },
          row
        }) ?? refuse("not_admitted")
      )
    if (isSliceWalletRelayStopNonce(userOperation.nonce))
      return (
        readSliceWalletRelayStopOperation({
          idOrigin,
          operation: { signer, userOperation }
        }) ?? refuse("not_admitted")
      )
    return refuse("not_admitted")
  }
  const kind = readKind()
  if ("refused" in kind) return { refused: kind.refused }

  const held = passkeys.find(
    ({ credential }) =>
      credential.credentialIdHash.toLowerCase() ===
      signer.credentialIdHash.toLowerCase()
  )
  if (
    held === undefined ||
    held.credential.publicKey.toLowerCase() !== signer.publicKey.toLowerCase()
  )
    return refuse("signer_unknown")
  if (held.removed) return refuse("signer_removed")
  return {
    operation: { chainIds: [...chainIds], ...kind, signer, userOperation }
  }
}

/**
 * The account's stored catch-up copies the relayer sends, among `entries`
 * as they are kept beside the account's target, in the order of their
 * versions: each one that reads as a copy of the account
 * (`readSliceWalletRelayCopyOperation`, for `chainIds`) and was signed by
 * its signer, with no chain read. Any other entry is left out, never
 * refused, and so is a copy at a version another already holds.
 *
 * Whoever signed it: a stored copy was checked against the account's
 * passkeys when it was written, and keeps working after its signer was
 * removed, which is when a chain brought up by copies most needs the ones
 * that came before. It runs only where the chain stands at its index, and
 * holds its signer then.
 *
 * At most one copy for each version up to the stored target's.
 */
export const getSliceWalletRelayStoredCopies = ({
  account,
  chainIds,
  entries,
  idOrigin,
  row
}: {
  account: Address
  chainIds: readonly number[]
  entries: readonly unknown[]
  idOrigin: string
  row: SliceWalletAccountTargetRow | null
}): Extract<SliceWalletRelayOperation, { kind: "copy" }>[] => {
  const stored = storedTargetOf(account, row)
  if (stored === null || entries.length > stored.version) return []
  const copies = new Map<
    number,
    Extract<SliceWalletRelayOperation, { kind: "copy" }>
  >()
  for (const entry of entries) {
    if (!isRecord(entry)) continue
    let signed: ReturnType<typeof parseSliceWalletAccountTargetProof>
    try {
      signed = parseSliceWalletAccountTargetProof({ chainId: null, ...entry })
    } catch {
      // Another form of entry, or none.
      continue
    }
    const read = readSliceWalletRelayCopyOperation({
      account,
      chainIds,
      idOrigin,
      operation: signed,
      row
    })
    if (read === null || "refused" in read || copies.has(read.version)) continue
    copies.set(read.version, {
      chainIds: [...chainIds],
      kind: "copy",
      signer: signed.signer,
      userOperation: signed.userOperation,
      version: read.version
    })
  }
  return [...copies.values()].sort(
    (left, right) => left.version - right.version
  )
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
 * removed, which is when a chain it missed most needs it. It runs only
 * where the chain still holds its signer as an owner, and its whole effect
 * is to end one recovery request.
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
