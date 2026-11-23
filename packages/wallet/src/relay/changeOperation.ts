import {
  type Address,
  decodeFunctionData,
  encodeFunctionData,
  type Hex,
  isAddressEqual
} from "viem"
import { entryPoint09Abi, entryPoint09Address } from "viem/account-abstraction"
import { decodeKernelCalls, encodeKernelCalls } from "../kernel/execution"
import {
  hashSliceWalletAccountTarget,
  parseSliceWalletAccountTarget,
  verifySliceWalletSignedOperation
} from "../protocol/accountTarget"
import {
  getSliceWalletAccountTargetKey,
  readSliceWalletAccountTargetMarkers
} from "../protocol/accountTargetMarkers"
import {
  classifySliceSmartAccountCall,
  isAcceptedSliceRotationCall
} from "../protocol/execution/utils/sliceCallPolicy"
import type {
  SliceWalletAccountTargetRow,
  SliceWalletAccountTargetUserOperation
} from "../protocol/index"
import {
  decodeKernelNonce,
  decodeKernelStakerFactoryArgs,
  kernelValidationMode,
  kernelValidationType,
  resolveSliceWalletDeployment,
  splitKernelNonce
} from "../protocol/kernel"
import {
  sliceWalletChainRotationNonceKey,
  sliceWalletReplayableRotationNonceKey
} from "../protocol/rotationNonce"
import { assertSliceWalletAccountCreation } from "../rotation/creation"
import type { SliceWalletRelayOperationRequest } from "../types/relay"

/** Whether a nonce asks for the root's validation in `mode`. */
const isRootNonce = (nonce: bigint, mode: number) => {
  if (nonce < 0n || nonce >> 256n !== 0n) return false
  const { validationMode, validationType } = decodeKernelNonce(nonce)
  return validationType === kernelValidationType.root && validationMode === mode
}

/**
 * Whether a nonce is on the key each chain's own operation of an account
 * change runs on: the root's, bound to its chain, under nonce key 1
 * (`sliceWalletChainRotationNonceKey`). No other key is a change's.
 */
export const isSliceWalletRelayChangeNonce = (nonce: bigint) =>
  isRootNonce(nonce, kernelValidationMode.normal) &&
  splitKernelNonce(nonce).key === sliceWalletChainRotationNonceKey

/**
 * Whether a nonce is on the key an account change's catch-up copy runs on:
 * the root's replayable key under nonce key 0
 * (`sliceWalletReplayableRotationNonceKey`).
 */
export const isSliceWalletRelayCopyNonce = (nonce: bigint) =>
  isRootNonce(nonce, kernelValidationMode.replayable) &&
  splitKernelNonce(nonce).key === sliceWalletReplayableRotationNonceKey

/** A call of the account's batch as the call policy reads it. */
const policedCallsOf = (callData: Hex) => {
  try {
    const calls = decodeKernelCalls(callData)
    if (encodeKernelCalls(calls).toLowerCase() !== callData.toLowerCase())
      return null
    return calls.map((call) => ({
      data: call.data ?? "0x",
      target: call.to,
      value: call.value ?? 0n
    }))
  } catch {
    return null
  }
}

/** The account's move on its chain-bound rotation key, exactly: a copy's first call. */
const rotationKeyMove = encodeFunctionData({
  abi: entryPoint09Abi,
  args: [sliceWalletChainRotationNonceKey],
  functionName: "incrementNonce"
})

/** Whether a call is EntryPoint's `incrementNonce` of any key. */
const isBurn = ({ data, target }: { data: Hex; target: Address }) => {
  if (!isAddressEqual(target, entryPoint09Address)) return false
  try {
    return (
      decodeFunctionData({ abi: entryPoint09Abi, data }).functionName ===
      "incrementNonce"
    )
  } catch {
    return false
  }
}

/** The stored target's version and marker key, or null for none or another account's. */
export const storedTargetOf = (
  account: Address,
  row: SliceWalletAccountTargetRow | null
) => {
  if (row === null) return null
  try {
    const target = parseSliceWalletAccountTarget(row.target)
    return isAddressEqual(target.account, account)
      ? {
          key: getSliceWalletAccountTargetKey(
            hashSliceWalletAccountTarget(target)
          ),
          version: target.version
        }
      : null
  } catch {
    // A row that holds no target names none.
    return null
  }
}

/**
 * Whether an operation is an account change's catch-up copy, and admitted
 * as one, with no chain read. A copy is exactly:
 *
 * - replayable on the copy key (`isSliceWalletRelayCopyNonce`), at a
 *   sequence that is its target's version less 1: its index in the
 *   account's copies;
 * - the account's batch, in its one encoding, of the account's move on its
 *   chain-bound rotation key (`sliceWalletChainRotationNonceKey`), then the
 *   change, calls a replayable change may make on every chain it names
 *   (`isAcceptedSliceRotationCall`) and none a burn or a cancel, then the
 *   two markers of the target it sets
 *   (`readSliceWalletAccountTargetMarkers`). The change may be no call: a
 *   target that keeps the owners and recovery method it starts from (one
 *   that uninstalls a method only an index knew of) moves the key and sets
 *   the markers alone. Whether it is the change its target makes from the
 *   settings before it is for whoever holds those settings to say: the ID
 *   registry, before it stores the copy;
 * - signed by its signer (`verifySliceWalletSignedOperation`;
 *   `signature_invalid`).
 *
 * A copy that sets the stored target's version must name that target
 * (`target_mismatch`); one of an earlier version names a target no longer
 * stored, which only the chains it runs on judge. One above the stored
 * version is `target_mismatch`, and any copy with no target stored
 * `target_missing`. Null for an operation that is no copy: it is not this
 * kind.
 */
export const readSliceWalletRelayCopyOperation = ({
  account,
  chainIds,
  idOrigin,
  operation: { signer, userOperation },
  row
}: {
  account: Address
  chainIds: readonly number[]
  idOrigin: string
  operation: Pick<SliceWalletRelayOperationRequest, "signer" | "userOperation">
  /** The account's stored target and its proof, or null for none. */
  row: SliceWalletAccountTargetRow | null
}):
  | { kind: "copy"; version: number }
  | { refused: "signature_invalid" | "target_mismatch" | "target_missing" }
  | null => {
  if (!isSliceWalletRelayCopyNonce(userOperation.nonce)) return null
  const calls = policedCallsOf(userOperation.callData)
  const markers = readSliceWalletAccountTargetMarkers({
    account,
    callData: userOperation.callData
  })
  const [first, ...rest] = calls ?? []
  const change = rest.slice(0, -2)
  if (
    calls === null ||
    markers === null ||
    first === undefined ||
    first.value !== 0n ||
    !isAddressEqual(first.target, entryPoint09Address) ||
    first.data.toLowerCase() !== rotationKeyMove ||
    !change.every(
      (call) =>
        !isBurn(call) &&
        chainIds.every((chainId) =>
          isAcceptedSliceRotationCall(call, { chainId, sender: account })
        )
    ) ||
    BigInt(markers.version) !==
      splitKernelNonce(userOperation.nonce).sequence + 1n
  )
    return null
  const stored = storedTargetOf(account, row)
  if (stored === null) return { refused: "target_missing" }
  if (
    markers.version > stored.version ||
    (markers.version === stored.version && markers.targetKey !== stored.key)
  )
    return { refused: "target_mismatch" }
  return verifySliceWalletSignedOperation({
    idOrigin,
    operation: { chainId: null, signer, userOperation }
  })
    ? { kind: "copy", version: markers.version }
    : { refused: "signature_invalid" }
}

/**
 * Whether a change's deployment is the account's own through the chain's
 * Slice Staker: `deployWithFactory` of a KernelFactory call that creates
 * exactly this account (`assertSliceWalletAccountCreation`). An operation
 * that deploys nothing passes.
 */
const deploysOnlyTheAccount = ({
  account,
  chainId,
  userOperation: { factory, factoryData }
}: {
  account: Address
  chainId: number
  userOperation: SliceWalletAccountTargetUserOperation
}) => {
  if (factory == null) return factoryData == null
  try {
    const { staker } = resolveSliceWalletDeployment({ chainId })
    const call =
      staker === null || factoryData == null
        ? null
        : decodeKernelStakerFactoryArgs({ factory, factoryData, staker })
    if (call === null) return false
    assertSliceWalletAccountCreation({
      account,
      chainId,
      creation: { account, ...call }
    })
    return true
  } catch {
    return false
  }
}

/**
 * Whether an operation is a chain's own operation of an account change,
 * and admitted as one, with no chain read. A change is exactly:
 *
 * - bound to its one chain, on the change key
 *   (`isSliceWalletRelayChangeNonce`);
 * - deploying nothing, or the account itself through the chain's Slice
 *   Staker (`deploysOnlyTheAccount`), with a paymaster or none;
 * - the account's batch, in its one encoding, of calls each one an account
 *   change may make (`isAcceptedSliceRotationCall`) or the root's own
 *   administration of the account (`classifySliceSmartAccountCall`'s
 *   `account`);
 * - where it ends with a target's markers, the stored target's
 *   (`target_missing`, `target_mismatch`);
 * - signed by its signer for that chain (`verifySliceWalletSignedOperation`;
 *   `signature_invalid`).
 *
 * What its calls do beyond that is the account's to pay for. Null for an
 * operation that is no change: it is not this kind.
 */
export const readSliceWalletRelayChangeOperation = ({
  account,
  chainId,
  idOrigin,
  operation: { signer, userOperation },
  row
}: {
  account: Address
  chainId: number
  idOrigin: string
  operation: Pick<SliceWalletRelayOperationRequest, "signer" | "userOperation">
  row: SliceWalletAccountTargetRow | null
}):
  | { kind: "change" }
  | { refused: "signature_invalid" | "target_mismatch" | "target_missing" }
  | null => {
  if (!isSliceWalletRelayChangeNonce(userOperation.nonce)) return null
  const calls = policedCallsOf(userOperation.callData)
  if (
    calls === null ||
    calls.length === 0 ||
    !deploysOnlyTheAccount({ account, chainId, userOperation }) ||
    !calls.every(
      (call) =>
        isAcceptedSliceRotationCall(call, { chainId, sender: account }) ||
        classifySliceSmartAccountCall(call, {
          allowAccountAdministration: true,
          chainId,
          sender: account
        }) === "account"
    )
  )
    return null
  const markers = readSliceWalletAccountTargetMarkers({
    account,
    callData: userOperation.callData
  })
  if (markers !== null) {
    const stored = storedTargetOf(account, row)
    if (stored === null) return { refused: "target_missing" }
    if (markers.version !== stored.version || markers.targetKey !== stored.key)
      return { refused: "target_mismatch" }
  }
  return verifySliceWalletSignedOperation({
    idOrigin,
    operation: { chainId, signer, userOperation }
  })
    ? { kind: "change" }
    : { refused: "signature_invalid" }
}
