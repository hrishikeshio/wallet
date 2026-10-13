import { type Address, decodeFunctionData, type Hex, size } from "viem"
import { entryPoint09Abi } from "viem/account-abstraction"
import { getSliceWalletAccountTargetAuthority } from "./accountTarget"
import { decodeKernelCalls, encodeKernelCalls } from "./kernel/execution"
import {
  parseSliceWalletAccountTargetProof,
  serializeSliceWalletAccountTargetProof,
  verifySliceWalletSignedOperation
} from "./protocol/accountTarget"
import { getSliceWalletDevicePermissionId } from "./protocol/devicePermission"
import type { SliceWalletAccountTargetSigner } from "./protocol/index"
import {
  getKernelPermissionNonceKey,
  getKernelReplayableRootNonceKey,
  parseKernelReplayablePermissionNonce,
  splitKernelNonce
} from "./protocol/kernel"
import {
  buildRecoveryRequestBurnCalls,
  getSliceWalletRecoveryNonceKey
} from "./recovery"
import { sliceWalletRelayLimits } from "./relay/limits"
import {
  assertSliceWalletReplayableUserOperation,
  getSliceWalletReplayableOperationHash
} from "./rotation/operation"
import type { SliceWalletDeviceApproval } from "./types/device"
import type {
  SliceWalletRecoveryStop,
  SliceWalletRecoveryStopAction,
  SliceWalletRecoveryStopRequest
} from "./types/recoveryStop"
import type {
  SliceWalletAccountState,
  SliceWalletReplayableUserOperation,
  SliceWalletRotationGas
} from "./types/rotation"

type JsonRecord = { readonly [key: string]: unknown }

const isRecord = (value: unknown): value is JsonRecord =>
  typeof value === "object" && value !== null && !Array.isArray(value)

const sameHex = (left: Hex, right: Hex) =>
  left.toLowerCase() === right.toLowerCase()

/** EntryPoint's sequences are 64 bits. */
const maximumSequence = (1n << 64n) - 1n

/**
 * The EntryPoint key a stop of the request on `requestKey` runs on: its
 * signer's replayable key under the request's own nonce key.
 *
 * - the main passkey's: `0x40 ‖ 0x00 ‖ 20 zero bytes ‖ request key`;
 * - a device's: `0x40 ‖ 0x02 ‖ its permission id ‖ 16 zero bytes ‖ request
 *   key`.
 *
 * Nothing else of the account is signed there: every account change runs
 * on nonce key 0, and a request's own operations under the recovery
 * permission's id. So it stands at 0 on every chain until this passkey
 * stops a request on that nonce key, whatever each chain ran before.
 */
export const getSliceWalletRecoveryStopNonceKey = ({
  requestKey,
  signer
}: {
  requestKey: bigint
  signer: Pick<SliceWalletAccountTargetSigner, "credentialIdHash" | "kind">
}) => {
  // Nonce key 0 is the one account changes run on, never a request's.
  if (requestKey < 1n)
    throw new Error("A recovery request's nonce key is 1 to 65,535.")
  if (signer.kind === "root") return getKernelReplayableRootNonceKey(requestKey)
  if (signer.kind === "device")
    return getKernelPermissionNonceKey({
      customKey: requestKey,
      permissionId: getSliceWalletDevicePermissionId(signer.credentialIdHash),
      replayable: true
    })
  throw new Error("A stop is signed by the main passkey or a device passkey.")
}

/** The request whose key a stop's first call burns. It throws for none. */
const readBurnedRequest = (callData: Hex): SliceWalletRecoveryStopRequest => {
  const [first] = decodeKernelCalls(callData)
  const burn = decodeFunctionData({
    abi: entryPoint09Abi,
    data: first?.data ?? "0x"
  })
  if (burn.functionName !== "incrementNonce")
    throw new Error("A stop's calls are burns.")
  const parsed = parseKernelReplayablePermissionNonce(burn.args[0] << 64n)
  if (parsed === null || parsed.customKey < 1n)
    throw new Error("A stop burns a recovery request's key.")
  return { permissionId: parsed.permissionId, requestKey: parsed.customKey }
}

/**
 * A signer and its operation read as a stop, or a throw. Each check names
 * what a stop is, and the first that fails refuses it:
 *
 * 1. replayable mode exactly, with no deployment and no paymaster, and a
 *    signature within the relayer's bound;
 * 2. no fee, and gas limits within the relayer's terms;
 * 3. call data that is, byte for byte, the account's batch of the two burns
 *    of one recovery request's key (`buildRecoveryRequestBurnCalls`): the
 *    request is read from the first call and the whole batch rebuilt from
 *    it, so a third call, a cancel, a value, two different keys or a key
 *    that is no request's all differ;
 * 4. a signer whose device permission is not the request's own permission;
 * 5. a nonce on the signer's replayable key under that same request key
 *    (`getSliceWalletRecoveryStopNonceKey`): never the signer's key 0,
 *    another request's key, or another validation's.
 */
const readStop = ({
  signer,
  userOperation
}: {
  signer: SliceWalletAccountTargetSigner
  userOperation: SliceWalletReplayableUserOperation
}): SliceWalletRecoveryStop => {
  const limits = sliceWalletRelayLimits.operation
  assertSliceWalletReplayableUserOperation(userOperation)
  if (size(userOperation.signature) > limits.signature)
    throw new Error("A stop's signature is too long.")
  if (
    userOperation.maxFeePerGas !== 0n ||
    userOperation.maxPriorityFeePerGas !== 0n
  )
    throw new Error("A stop charges no fee.")
  if (
    userOperation.verificationGasLimit > limits.verificationGasLimit ||
    userOperation.callGasLimit > limits.callGasLimit ||
    userOperation.preVerificationGas > limits.preVerificationGas
  )
    throw new Error("A stop's gas is within the relayer's terms.")
  const request = readBurnedRequest(userOperation.callData)
  if (
    !sameHex(
      encodeKernelCalls(buildRecoveryRequestBurnCalls(request)),
      userOperation.callData
    )
  )
    throw new Error(
      "A stop's calls are the two burns of one recovery request's key."
    )
  if (
    signer.kind === "device" &&
    sameHex(
      getSliceWalletDevicePermissionId(signer.credentialIdHash),
      request.permissionId
    )
  )
    throw new Error("A stop's signer is not the request's own permission.")
  const { key, sequence } = splitKernelNonce(userOperation.nonce)
  if (
    key !==
    getSliceWalletRecoveryStopNonceKey({
      requestKey: request.requestKey,
      signer
    })
  )
    throw new Error(
      "A stop runs on its signer's replayable key under the request's own nonce key."
    )
  return { request, sequence, signer, userOperation }
}

/**
 * The one-prompt stop of `request` by `signer`, unsigned, and the hash the
 * passkey signs once for every chain
 * (`getSliceWalletReplayableOperationHash`): the account's batch of the two
 * burns of the request's key and nothing else, with no fee and `gas` (the
 * relayer's terms), at `sequence` of the stop's own key
 * (`getSliceWalletRecoveryStopNonceKey`). The sequence is 0 unless this
 * passkey already stopped a request on the same nonce key: then it is that
 * key's next sequence.
 *
 * It is determined by the account, the signer, the request and the
 * sequence, and it throws for anything `parseSliceWalletRecoveryStop` would
 * not read back.
 */
export const buildSliceWalletRecoveryStop = ({
  account,
  gas,
  request,
  sequence,
  signer
}: {
  account: Address
  gas: Pick<
    SliceWalletRotationGas,
    "callGasLimit" | "preVerificationGas" | "verificationGasLimit"
  >
  request: SliceWalletRecoveryStopRequest
  sequence: bigint
  signer: SliceWalletAccountTargetSigner
}) => {
  if (sequence < 0n || sequence > maximumSequence)
    throw new Error("A stop's sequence is an EntryPoint sequence.")
  const { userOperation } = readStop({
    signer,
    userOperation: {
      callData: encodeKernelCalls(buildRecoveryRequestBurnCalls(request)),
      callGasLimit: gas.callGasLimit,
      maxFeePerGas: 0n,
      maxPriorityFeePerGas: 0n,
      nonce:
        (getSliceWalletRecoveryStopNonceKey({
          requestKey: request.requestKey,
          signer
        }) <<
          64n) |
        sequence,
      preVerificationGas: gas.preVerificationGas,
      sender: account,
      signature: "0x",
      verificationGasLimit: gas.verificationGasLimit
    }
  })
  return {
    hash: getSliceWalletReplayableOperationHash(userOperation),
    userOperation
  }
}

/**
 * A stored or received stop read from JSON: exactly
 * `{ signer, userOperation }`, in the wire shape of a target's proof signed
 * for no chain (`parseSliceWalletAccountTargetProof`), so with no
 * `chainId`, no deployment and no paymaster. It answers the request the
 * stop ends, its signer and its sequence, and it throws for anything that
 * is not a one-prompt stop, any other key included:
 *
 * - replayable mode exactly, no fee, gas within the relayer's terms;
 * - call data that is, byte for byte, the account's batch of the two burns
 *   of one recovery request's key, rebuilt from the request and compared;
 * - a nonce on the signer's replayable key under that request's own nonce
 *   key, the signer's device permission not being the request's.
 *
 * The sequence is read, not judged: EntryPoint takes only the next. Whether
 * the signer signed it is `verifySliceWalletRecoveryStop`'s to say, and
 * whose account it is, the reader's.
 */
export const parseSliceWalletRecoveryStop = (
  value: unknown
): SliceWalletRecoveryStop => {
  if (
    !isRecord(value) ||
    Object.keys(value).sort().join(",") !== "signer,userOperation"
  )
    throw new Error("A stop is a signer and its operation.")
  const { signer, userOperation } = parseSliceWalletAccountTargetProof({
    chainId: null,
    signer: value.signer,
    userOperation: value.userOperation
  })
  return readStop({
    signer,
    // The fields an operation is hashed and sent with, and no other.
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
  })
}

/**
 * Whether a stop's signer signed it, with no chain read: its signature
 * holds the signer's passkey assertion, made at Slice ID's origin, over the
 * operation's chain-agnostic hash, under the validation its nonce names
 * (`verifySliceWalletSignedOperation`). The stop is read again first, so
 * anything that is not a one-prompt stop answers false.
 *
 * It says nothing of any chain, nor whose passkey the signer is: a root's
 * signature names no credential, so a reader that knows the signer by its
 * `credentialIdHash` compares the key it holds for it.
 */
export const verifySliceWalletRecoveryStop = ({
  idOrigin,
  stop
}: {
  idOrigin: string
  stop: Pick<SliceWalletRecoveryStop, "signer" | "userOperation">
}) => {
  try {
    const { signer, userOperation } = serializeSliceWalletAccountTargetProof({
      chainId: null,
      signer: stop.signer,
      userOperation: stop.userOperation
    })
    const checked = parseSliceWalletRecoveryStop({ signer, userOperation })
    return verifySliceWalletSignedOperation({
      idOrigin,
      operation: {
        chainId: null,
        signer: checked.signer,
        userOperation: checked.userOperation
      }
    })
  } catch {
    // An operation that is no stop proves nothing.
    return false
  }
}

/**
 * What a stop comes to on the chain `state` was read from
 * (`SliceWalletRecoveryStopAction`), from that state alone. Checked in this
 * order:
 *
 * 1. `no_code` where the account has no code: a stop deploys nothing;
 * 2. `ended`, for a stop at sequence 0, where the request's key stands at 2
 *    or more: past both of the request's nonces, whoever moved it. A stop
 *    at a later sequence answers a request signed again on a stopped key,
 *    whose nonces start where that key stood, so nothing but the stop's own
 *    nonce tells;
 * 3. `spent` where the stop's own key is past its sequence, and
 *    `earlier_stop_missing` where it is short of it: EntryPoint takes only
 *    the next. A stop at sequence 0 that is `spent` never ran there (the
 *    request is not ended): this passkey stopped another request on the
 *    same nonce key, and the request takes a stop at the key's next
 *    sequence. At a later sequence the bytes ran there, or cannot;
 * 4. `signer_without_authority` unless the chain holds the signer the way
 *    it signed: its root for a root's signature, a device for a device's.
 *    A device the chain's root approved (`approvals`, its registry row's)
 *    and the chain does not hold yet is `install_then_send`;
 * 5. `send`.
 *
 * `state` must cover the stop's own key, the request's key, and the
 * signer's device permission with the key of each of `approvals`.
 */
export const resolveSliceWalletRecoveryStopAction = ({
  approvals = [],
  idOrigin,
  state,
  stop: { request, sequence, signer, userOperation }
}: {
  /** The approvals the signer holds as a device: without, none counts. */
  approvals?: readonly SliceWalletDeviceApproval[]
  idOrigin: string
  state: SliceWalletAccountState
  stop: SliceWalletRecoveryStop
}): SliceWalletRecoveryStopAction => {
  if (!state.deployed) return "no_code"
  const sequenceOf = (key: bigint) => {
    const stands = state.nonces.get(key)
    if (stands === undefined)
      throw new Error("The chain was read without a stop's keys.")
    return stands
  }
  const stands = sequenceOf(
    getSliceWalletRecoveryStopNonceKey({
      requestKey: request.requestKey,
      signer
    })
  )
  const requestStands = sequenceOf(getSliceWalletRecoveryNonceKey(request))
  if (sequence === 0n && requestStands >= 2n) return "ended"
  if (stands > sequence) return "spent"
  if (stands < sequence) return "earlier_stop_missing"
  const credential = {
    credentialIdHash: signer.credentialIdHash,
    publicKey: signer.publicKey
  }
  const authority = getSliceWalletAccountTargetAuthority({
    account: userOperation.sender,
    approvals,
    // Read only where the account has no code, which is settled above.
    creationRoot: credential,
    credential,
    idOrigin,
    state
  })
  // The validation the signature was made under must be how the signer
  // holds this chain: Kernel checks no other.
  if (authority === null || (signer.kind === "root") !== (authority === "root"))
    return "signer_without_authority"
  return authority === "approved" ? "install_then_send" : "send"
}
