import {
  type Address,
  decodeAbiParameters,
  decodeFunctionData,
  encodeAbiParameters,
  encodeFunctionData,
  type Hex,
  isAddressEqual,
  isHex,
  numberToHex,
  size
} from "viem"
import { kernelAccountAbi, kernelValidationManagementAbi } from "./kernel/abi"
import { kernelBatchExecutionMode } from "./kernel/constants"
import type {
  SliceWalletAccountTargetCall,
  SliceWalletAccountTargetMarkerCalls,
  SliceWalletInstallNonceKeyKind
} from "./types/accountTarget"

/**
 * The first byte of each kind of Kernel install-nonce key Slice uses. Kernel
 * counts every key on its own, so the kinds never meet: key 0 for app
 * grants, `0x01` for a device passkey's approvals
 * (`getSliceWalletDeviceInstallNonceKey`), `0x02` for the version of the
 * account's target, `0x03` for a target's own marker.
 */
const deviceApprovalKeyKind = 0x01n
const targetVersionKeyKind = 0x02n
const targetKeyKind = 0x03n

const maximumKey = (1n << 192n) - 1n
const batchCallsAbiParameter = {
  components: [
    { name: "to", type: "address" },
    { name: "value", type: "uint256" },
    { name: "data", type: "bytes" }
  ],
  name: "calls",
  type: "tuple[]"
} as const

/**
 * The install-nonce key whose sequence is the version of the target a chain
 * holds: `0x02` and 23 zero bytes. Kernel refuses to lower a key or leave it
 * where it stands, so a chain's version only grows.
 */
export const sliceWalletAccountTargetVersionKey = targetVersionKeyKind << 184n

/** Throws unless `version` is one a target can carry: 1 to 2^53 − 1. */
export const assertSliceWalletAccountTargetVersion = (version: number) => {
  if (!Number.isSafeInteger(version) || version < 1)
    throw new Error("A target's version is an integer from 1.")
}

/**
 * A target's own install-nonce key: `0x03`, then the first 23 bytes of the
 * target's hash. A chain that holds it at sequence 1 was brought to exactly
 * that target.
 */
export const getSliceWalletAccountTargetKey = (targetHash: Hex) => {
  if (!isHex(targetHash, { strict: true }) || size(targetHash) !== 32)
    throw new Error("A target's hash is 32 bytes.")
  return (targetKeyKind << 184n) | (BigInt(targetHash) >> 72n)
}

/**
 * What an install-nonce key is for, or null for a key Slice gives no
 * meaning: any first byte but the four above, a version key with anything
 * after its first byte, or a device approval's key outside its one layout
 * (`[0x01][4-byte permission id][15 zero bytes][4-byte approval index]`).
 */
export const readSliceWalletInstallNonceKey = (
  key: bigint
): SliceWalletInstallNonceKeyKind | null => {
  if (key < 0n || key > maximumKey) return null
  if (key === 0n) return { kind: "grants" }
  const kind = key >> 184n
  if (kind === targetKeyKind) return { kind: "target" }
  if (kind === targetVersionKeyKind)
    return key === sliceWalletAccountTargetVersionKey
      ? { kind: "targetVersion" }
      : null
  if (kind !== deviceApprovalKeyKind) return null
  // Fifteen zero bytes between the permission id and the approval index.
  if (((key >> 32n) & ((1n << 120n) - 1n)) !== 0n) return null
  return {
    approvalIndex: Number(key & 0xffff_ffffn),
    kind: "deviceApproval",
    permissionId: numberToHex((key >> 152n) & 0xffff_ffffn, { size: 4 })
  }
}

const setNonceCall = (
  account: Address,
  key: bigint,
  sequence: bigint
): SliceWalletAccountTargetCall => ({
  data: encodeFunctionData({
    abi: kernelValidationManagementAbi,
    args: [key, sequence],
    functionName: "setNonce"
  }),
  to: account,
  value: 0n
})

/**
 * The two calls that end the batch of a change leading to a target, both
 * the account's own `setNonce`: the version key set to the target's
 * version, then the target's key set to 1. They sit in the calldata the
 * passkey signs, so its signature names the version and the target's hash.
 * A version not above the chain's reverts the whole batch.
 */
export const buildSliceWalletAccountTargetMarkerCalls = ({
  account,
  targetHash,
  version
}: {
  account: Address
  targetHash: Hex
  version: number
}): readonly [SliceWalletAccountTargetCall, SliceWalletAccountTargetCall] => {
  assertSliceWalletAccountTargetVersion(version)
  return [
    setNonceCall(account, sliceWalletAccountTargetVersionKey, BigInt(version)),
    setNonceCall(account, getSliceWalletAccountTargetKey(targetHash), 1n)
  ]
}

/** The account's own `setNonce`, in its one encoding, or null. */
const readSetNonce = (
  account: Address,
  call: { data: Hex; to: Address; value: bigint }
) => {
  if (call.value !== 0n || !isAddressEqual(call.to, account)) return null
  try {
    const decoded = decodeFunctionData({
      abi: kernelValidationManagementAbi,
      data: call.data
    })
    if (decoded.functionName !== "setNonce") return null
    const [key, sequence] = decoded.args
    return setNonceCall(account, key, sequence).data === call.data.toLowerCase()
      ? { key, sequence }
      : null
  } catch {
    return null
  }
}

/**
 * The target a signed change names, read from its calldata alone, or null
 * for anything else. The calldata must be the account's `execute` of a
 * batch, in its one encoding, whose last two calls are the account's
 * `setNonce` on the version key and on a target's key at 1
 * (`buildSliceWalletAccountTargetMarkerCalls`), and which sets neither kind
 * of key anywhere else: one operation names one target.
 */
export const readSliceWalletAccountTargetMarkers = ({
  account,
  callData
}: {
  account: Address
  callData: Hex
}): SliceWalletAccountTargetMarkerCalls | null => {
  try {
    const given = callData.toLowerCase() as Hex
    const { args, functionName } = decodeFunctionData({
      abi: kernelAccountAbi,
      data: given
    })
    if (functionName !== "execute") return null
    const [mode, executionData] = args
    if (mode !== kernelBatchExecutionMode) return null
    const [calls] = decodeAbiParameters([batchCallsAbiParameter], executionData)
    if (
      encodeFunctionData({
        abi: kernelAccountAbi,
        args: [mode, encodeAbiParameters([batchCallsAbiParameter], [calls])],
        functionName: "execute"
      }) !== given
    )
      return null
    const settings = calls.map((call) => {
      const set = readSetNonce(account, call)
      const kind =
        set === null ? null : readSliceWalletInstallNonceKey(set.key)?.kind
      return set !== null && (kind === "targetVersion" || kind === "target")
        ? { ...set, kind }
        : null
    })
    const [versionCall, targetCall] = settings.slice(-2)
    if (
      settings.length < 2 ||
      settings.slice(0, -2).some((setting) => setting !== null) ||
      versionCall?.kind !== "targetVersion" ||
      targetCall?.kind !== "target" ||
      targetCall.sequence !== 1n ||
      versionCall.sequence < 1n ||
      versionCall.sequence > BigInt(Number.MAX_SAFE_INTEGER)
    )
      return null
    return {
      targetKey: targetCall.key,
      version: Number(versionCall.sequence)
    }
  } catch {
    // Calldata that decodes as none of the above names no target.
    return null
  }
}
