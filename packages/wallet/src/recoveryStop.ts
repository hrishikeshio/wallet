import {
  type Address,
  decodeFunctionData,
  encodeAbiParameters,
  encodeFunctionData,
  type Hex,
  isAddressEqual,
  keccak256,
  size
} from "viem"
import { entryPoint09Abi, entryPoint09Address } from "viem/account-abstraction"
import { getSliceWalletAccountTargetAuthority } from "./accountTarget"
import { decodeKernelCalls, encodeKernelCalls } from "./kernel/execution"
import {
  parseSliceWalletAccountTargetProof,
  serializeSliceWalletAccountTargetProof,
  verifySliceWalletSignedOperation
} from "./protocol/accountTarget"
import { getSliceWalletDevicePermissionId } from "./protocol/devicePermission"
import {
  type SliceKernelCall,
  type SliceWalletAccountTargetSigner,
  sliceWalletTimelockPolicyAddress
} from "./protocol/index"
import {
  decodeKernelNonce,
  getKernelPermissionNonceKey,
  getKernelReplayableRootNonceKey,
  parseKernelReplayablePermissionNonce,
  splitKernelNonce
} from "./protocol/kernel"
import { sliceWalletTimelockPolicyAbi } from "./protocol/recoveryAbi"
import {
  buildRecoveryRequestBurnCalls,
  getSliceWalletRecoveryNonceKey
} from "./recovery"
import { sliceWalletRecoveryStopLimits } from "./recoveryStopLimits"
import { sliceWalletRelayLimits } from "./relay/limits"
import {
  assertSliceWalletReplayableUserOperation,
  getSliceWalletReplayableOperationHash,
  getSliceWalletRotationNonceKey
} from "./rotation/operation"
import type { SliceWalletDeviceApproval } from "./types/device"
import type {
  SliceWalletRecoveryStop,
  SliceWalletRecoveryStopAction,
  SliceWalletRecoveryStopEntry,
  SliceWalletRecoveryStopEvidence,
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

/**
 * The recovery request whose key a call burns, or null for any other call:
 * the account's `EntryPoint.incrementNonce` of a request's own key (a
 * permission's replayable key under a nonce key of 1 to 65,535, in
 * canonical form), with no value and in its one encoding.
 */
const readRequestBurn = (
  call: SliceKernelCall
): SliceWalletRecoveryStopRequest | null => {
  if (
    (call.value ?? 0n) !== 0n ||
    !isAddressEqual(call.to, entryPoint09Address)
  )
    return null
  try {
    const data = call.data ?? "0x"
    const burn = decodeFunctionData({ abi: entryPoint09Abi, data })
    if (burn.functionName !== "incrementNonce") return null
    const [key] = burn.args
    const parsed = parseKernelReplayablePermissionNonce(key << 64n)
    return parsed !== null &&
      parsed.customKey >= 1n &&
      sameHex(
        encodeFunctionData({
          abi: entryPoint09Abi,
          args: [key],
          functionName: "incrementNonce"
        }),
        data
      )
      ? { permissionId: parsed.permissionId, requestKey: parsed.customKey }
      : null
  } catch {
    // Data that is no call of EntryPoint's burns nothing.
    return null
  }
}

/**
 * Whether a call is the account's own cancel of one of its recovery
 * proposals: `TimelockPolicy.cancelProposal` naming `account`, with no
 * value and in its one encoding.
 */
const isOwnProposalCancel = (call: SliceKernelCall, account: Address) => {
  if (
    (call.value ?? 0n) !== 0n ||
    !isAddressEqual(call.to, sliceWalletTimelockPolicyAddress)
  )
    return false
  try {
    const data = call.data ?? "0x"
    const cancel = decodeFunctionData({
      abi: sliceWalletTimelockPolicyAbi,
      data
    })
    return (
      cancel.functionName === "cancelProposal" &&
      isAddressEqual(cancel.args[1], account) &&
      sameHex(
        encodeFunctionData({
          abi: sliceWalletTimelockPolicyAbi,
          args: cancel.args,
          functionName: "cancelProposal"
        }),
        data
      )
    )
  } catch {
    // Data that is no call of TimelockPolicy's cancels nothing.
    return false
  }
}

/**
 * Whether an operation does nothing but stop recoveries, read from its call
 * data alone: the account's batch, in its one encoding, of at least one
 * call, each a burn of a recovery request's key or the account's own cancel
 * of a proposal on its TimelockPolicy. A change mixing in any other call is
 * no stop. It says nothing of who signed it, nor of the requests it ends
 * (`getSliceWalletRecoveryStopRequests`).
 */
export const isSliceWalletRecoveryStopCalls = ({
  userOperation: { callData, sender }
}: {
  userOperation: Pick<SliceWalletReplayableUserOperation, "callData" | "sender">
}) => {
  let calls: readonly SliceKernelCall[]
  try {
    calls = decodeKernelCalls(callData)
  } catch {
    return false
  }
  return (
    calls.length > 0 &&
    sameHex(encodeKernelCalls(calls), callData) &&
    calls.every(
      (call) =>
        readRequestBurn(call) !== null || isOwnProposalCancel(call, sender)
    )
  )
}

/**
 * The recovery requests an entry of an account's stored stops ends, read
 * from its call data and from nothing else: each recovery request's key
 * its batch burns at least twice, in the order the batch first names them.
 * One burn ends no request (it would leave a chain the proposal never
 * reached at the execution's own nonce), so a key burned once is left out.
 *
 * A one-prompt stop ends exactly one; the evidence of a fee-paying stop,
 * each request that stop ended. It answers none for call data that is no
 * batch of the account's. It says nothing of who signed the entry:
 * `verifySliceWalletRecoveryStopEntry` does.
 */
export const getSliceWalletRecoveryStopRequests = ({
  userOperation: { callData }
}: {
  userOperation: Pick<SliceWalletReplayableUserOperation, "callData">
}): SliceWalletRecoveryStopRequest[] => {
  let calls: readonly SliceKernelCall[]
  try {
    calls = decodeKernelCalls(callData)
  } catch {
    return []
  }
  const burned = new Map<
    bigint,
    { burns: number; request: SliceWalletRecoveryStopRequest }
  >()
  for (const call of calls) {
    const request = readRequestBurn(call)
    if (request === null) continue
    const key = getSliceWalletRecoveryNonceKey(request)
    const held = burned.get(key)
    if (held === undefined) burned.set(key, { burns: 1, request })
    else held.burns += 1
  }
  return [...burned.values()]
    .filter(({ burns }) => burns >= 2)
    .map(({ request }) => request)
}

/** The request whose key a stop's first call burns. It throws for none. */
const readBurnedRequest = (callData: Hex): SliceWalletRecoveryStopRequest => {
  const [first] = decodeKernelCalls(callData)
  const request = first === undefined ? null : readRequestBurn(first)
  if (request === null)
    throw new Error("A stop burns a recovery request's key.")
  return request
}

/**
 * A signer and its operation in the wire shape of a target's proof signed
 * for no chain: exactly `{ signer, userOperation }`, with no `chainId`, no
 * deployment and no paymaster. It throws for any other key or shape.
 */
const readSignedOperation = (value: unknown) => {
  if (
    !isRecord(value) ||
    Object.keys(value).sort().join(",") !== "signer,userOperation"
  )
    throw new Error("A stored stop is a signer and its operation.")
  const { signer, userOperation } = parseSliceWalletAccountTargetProof({
    chainId: null,
    signer: value.signer,
    userOperation: value.userOperation
  })
  return {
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
  }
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
  // Charging nothing, a stop asks for no more than what Slice signs an
  // operation that charges no fee with.
  const { signedGas } = sliceWalletRelayLimits
  if (
    userOperation.verificationGasLimit > signedGas.verificationGasLimit ||
    userOperation.callGasLimit > signedGas.callGasLimit ||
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
): SliceWalletRecoveryStop => readStop(readSignedOperation(value))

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
 * A signer and its operation read as the evidence of a fee-paying stop, or
 * a throw. Each check names what the evidence is, and the first that fails
 * refuses it:
 *
 * 1. replayable mode exactly, with no deployment and no paymaster, and call
 *    data and a signature within the bounds of a stored stop
 *    (`sliceWalletRecoveryStopLimits`);
 * 2. a nonce on the signer's own change key: the root's replayable key or
 *    the signer's device permission's, under nonce key 0
 *    (`getSliceWalletRotationNonceKey`). Never a request's key, where a
 *    one-prompt stop runs;
 * 3. call data that is the account's batch in its one encoding, each call
 *    one of two and no other: the account's own cancel of one of its
 *    recovery proposals (`TimelockPolicy.cancelProposal`), or the burn of a
 *    recovery request's key (`EntryPoint.incrementNonce`). No install, no
 *    uninstall, no marker, no value, no call to anything else;
 * 4. at least one request's key burned twice
 *    (`getSliceWalletRecoveryStopRequests`): a cancel alone, or one burn,
 *    ends no request.
 *
 * Its fee and gas are not judged: the account paid them where it ran.
 */
const readEvidence = ({
  signer,
  userOperation
}: {
  signer: SliceWalletAccountTargetSigner
  userOperation: SliceWalletReplayableUserOperation
}): SliceWalletRecoveryStopEvidence => {
  assertSliceWalletReplayableUserOperation(userOperation)
  if (
    size(userOperation.callData) > sliceWalletRecoveryStopLimits.callDataBytes
  )
    throw new Error("A stored stop's call data is too long.")
  if (
    size(userOperation.signature) > sliceWalletRecoveryStopLimits.signatureBytes
  )
    throw new Error("A stored stop's signature is too long.")
  if (
    splitKernelNonce(userOperation.nonce).key !==
    getSliceWalletRotationNonceKey(
      signer.kind === "root"
        ? { kind: "root" }
        : {
            kind: "permission",
            permissionId: getSliceWalletDevicePermissionId(
              signer.credentialIdHash
            )
          }
    )
  )
    throw new Error(
      "The evidence of a stop runs on its signer's own change key."
    )
  if (!isSliceWalletRecoveryStopCalls({ userOperation }))
    throw new Error(
      "The evidence of a stop only cancels the account's proposals and burns recovery requests' keys."
    )
  const requests = getSliceWalletRecoveryStopRequests({ userOperation })
  if (requests.length === 0)
    throw new Error("The evidence of a stop burns a request's key twice.")
  return { requests, signer, userOperation }
}

/**
 * The evidence of a fee-paying stop read from JSON: exactly
 * `{ signer, userOperation }`, in the wire shape of a target's proof signed
 * for no chain (`parseSliceWalletAccountTargetProof`), so with no
 * `chainId`, no deployment and no paymaster. It answers the requests it
 * ends and its signer, and it throws for anything else, any other key
 * included:
 *
 * - replayable mode exactly, on the signer's own change key (the root's
 *   replayable key or the signer's device permission's, under nonce key 0);
 * - call data that is the account's batch in its one encoding, whose calls
 *   are only the account's own proposal cancels and recovery-request burns;
 * - at least one request's key burned twice;
 * - at most 4,096 bytes of call data and 2,048 of signature.
 *
 * Its fee and gas are not judged. Whether the signer signed it is
 * `verifySliceWalletRecoveryStopEvidence`'s to say, and whose account it
 * is, the reader's.
 */
export const parseSliceWalletRecoveryStopEvidence = (
  value: unknown
): SliceWalletRecoveryStopEvidence => readEvidence(readSignedOperation(value))

/**
 * Whether the evidence's signer signed it, with no chain read: its
 * signature holds the signer's passkey assertion, made at Slice ID's
 * origin, over the operation's chain-agnostic hash, under the validation
 * its nonce names (`verifySliceWalletSignedOperation`). It is read again
 * first, so anything that is not the evidence of a stop answers false.
 *
 * It says nothing of any chain, nor whose passkey the signer is: a root's
 * signature names no credential, so a reader that knows the signer by its
 * `credentialIdHash` compares the key it holds for it.
 */
export const verifySliceWalletRecoveryStopEvidence = ({
  evidence,
  idOrigin
}: {
  evidence: Pick<SliceWalletRecoveryStopEvidence, "signer" | "userOperation">
  idOrigin: string
}) => {
  try {
    const checked = parseSliceWalletRecoveryStopEvidence(
      serializeSliceWalletRecoveryStopEntry(evidence)
    )
    return verifySliceWalletSignedOperation({
      idOrigin,
      operation: {
        chainId: null,
        signer: checked.signer,
        userOperation: checked.userOperation
      }
    })
  } catch {
    // An operation that is no evidence proves nothing.
    return false
  }
}

/**
 * One entry of an account's stored stops read from JSON: exactly
 * `{ signer, userOperation }`, and exactly one of the two forms an entry
 * takes, told apart by the nonce key its operation runs on:
 *
 * - under nonce key 0, the evidence of a fee-paying stop
 *   (`parseSliceWalletRecoveryStopEvidence`);
 * - under any other, a one-prompt stop (`parseSliceWalletRecoveryStop`).
 *
 * It throws for anything that is neither. Whether its signer signed it is
 * `verifySliceWalletRecoveryStopEntry`'s to say.
 */
export const parseSliceWalletRecoveryStopEntry = (
  value: unknown
): SliceWalletRecoveryStopEntry => {
  const signed = readSignedOperation(value)
  return decodeKernelNonce(signed.userOperation.nonce).customKey === 0n
    ? { form: "evidence", ...readEvidence(signed) }
    : { form: "stop", ...readStop(signed) }
}

/**
 * An entry as the ID registry and a browser store it, and as a request
 * carries it: `{ signer, userOperation }` in plain JSON, quantities as hex,
 * hex in lowercase, addresses checksummed
 * (`serializeSliceWalletAccountTargetProof`'s form, with no `chainId`).
 * `parseSliceWalletRecoveryStopEntry` reads it back. It throws for a signer
 * or an operation that is not one.
 */
export const serializeSliceWalletRecoveryStopEntry = ({
  signer,
  userOperation
}: Pick<SliceWalletRecoveryStop, "signer" | "userOperation">) => {
  const wire = serializeSliceWalletAccountTargetProof({
    chainId: null,
    signer,
    userOperation
  })
  return { signer: wire.signer, userOperation: wire.userOperation }
}

/**
 * What names one entry among an account's stored stops:
 * `keccak256(abi.encode(bytes32 operationHash, bytes32 credentialIdHash))`,
 * the operation's chain-agnostic hash
 * (`getSliceWalletReplayableOperationHash`, which leaves the signature out)
 * with the credential of the passkey that signed it.
 *
 * The operation's hash alone would not do. A one-prompt stop by the main
 * passkey is determined by the account, the request and the sequence, so
 * the main passkey before a change and the one after sign the same
 * operation, and each one's entry runs where that passkey is the chain's
 * root: both are kept. The same passkey signing the same operation again
 * makes other signature bytes and the same entry.
 */
export const hashSliceWalletRecoveryStopEntry = ({
  signer,
  userOperation
}: Pick<SliceWalletRecoveryStop, "signer" | "userOperation">) =>
  keccak256(
    encodeAbiParameters(
      [{ type: "bytes32" }, { type: "bytes32" }],
      [
        getSliceWalletReplayableOperationHash(userOperation),
        signer.credentialIdHash.toLowerCase() as Hex
      ]
    )
  )

/**
 * Whether an entry's signer signed it, with no chain read, by its form
 * (`verifySliceWalletRecoveryStop`, `verifySliceWalletRecoveryStopEvidence`).
 * The entry is read again first, so anything that is neither form answers
 * false. It says nothing of any chain, nor whose passkey the signer is.
 */
export const verifySliceWalletRecoveryStopEntry = ({
  entry,
  idOrigin
}: {
  entry: Pick<SliceWalletRecoveryStop, "signer" | "userOperation">
  idOrigin: string
}) => {
  try {
    const checked = parseSliceWalletRecoveryStopEntry(
      serializeSliceWalletRecoveryStopEntry(entry)
    )
    return checked.form === "stop"
      ? verifySliceWalletRecoveryStop({ idOrigin, stop: checked })
      : verifySliceWalletRecoveryStopEvidence({ evidence: checked, idOrigin })
  } catch {
    // What is no entry proves nothing.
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
