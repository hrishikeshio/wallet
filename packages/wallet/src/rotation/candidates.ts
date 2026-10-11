import { type Address, isAddressEqual, toHex } from "viem"
import { assertSliceWalletExecutionSafety } from "../executionSafety"
import { isAcceptedSliceRotationUserOperation } from "../protocol/execution/utils/sliceUserOperationPolicy"
import { splitKernelNonce } from "../protocol/kernel"
import { sliceWalletAccountChangeReplayLimit } from "../rpc/accountChangeRpc"
import type {
  SliceWalletAccountChangeCandidate,
  SliceWalletAccountChangeScope,
  SliceWalletAccountState,
  SliceWalletReplayableUserOperation,
  SliceWalletStoredAccountChange
} from "../types/rotation"
import { getSliceWalletChangeInstallKeys } from "./installs"
import { getSliceWalletRotationEntryBurns } from "./log"
import {
  adaptSliceWalletReplayableSignature,
  assertSliceWalletReplayableUserOperation,
  getSliceWalletRotationGroup,
  sliceWalletRotationGroups
} from "./operation"
import { parseSliceWalletReplayableUserOperation } from "./serialization"
import { isSliceWalletRecoveryNonceKey } from "./state"

type JsonRecord = { readonly [key: string]: unknown }

const isRecord = (value: unknown): value is JsonRecord =>
  typeof value === "object" && value !== null && !Array.isArray(value)

/**
 * The signed operations the ID registry answers (`items` of
 * `POST /v1/registry/account-changes` and of its `/list`), read back with
 * every field checked: a group it names, the order it recorded the operation
 * in, and the operation as `serializeSliceWalletReplayableUserOperation`
 * writes one. Anything else throws: an answer is taken whole or not at all.
 */
export const parseSliceWalletStoredAccountChanges = (
  value: unknown
): SliceWalletStoredAccountChange[] => {
  if (!Array.isArray(value))
    throw new Error("The account's stored changes are not a list.")
  return value.map((item: unknown) => {
    if (
      !isRecord(item) ||
      typeof item.group !== "string" ||
      !(sliceWalletRotationGroups as readonly string[]).includes(item.group) ||
      typeof item.ordinal !== "number" ||
      !Number.isSafeInteger(item.ordinal) ||
      item.ordinal < 0
    )
      throw new Error("A stored account change is not one the registry keeps.")
    return {
      group: item.group,
      ordinal: item.ordinal,
      userOperation: parseSliceWalletReplayableUserOperation(item.userOperation)
    }
  })
}

/**
 * Stored operations as the changes they sign: one per nonce and callData,
 * with every operation kept for it (a group's, or the same group's again at
 * other fees). Two callDatas at one nonce are two candidates: the account
 * signed that nonce twice, and only a chain tells which one ran.
 */
export const groupSliceWalletStoredAccountChanges = (
  stored: readonly SliceWalletStoredAccountChange[]
): SliceWalletAccountChangeCandidate[] => {
  const candidates = new Map<string, SliceWalletAccountChangeCandidate>()
  for (const { group, ordinal, userOperation } of stored) {
    const id = `${userOperation.nonce}:${userOperation.callData.toLowerCase()}`
    const known = candidates.get(id)
    const operation = { group, ordinal, userOperation }
    candidates.set(
      id,
      known === undefined
        ? {
            callData: userOperation.callData,
            nonce: userOperation.nonce,
            operations: [operation]
          }
        : { ...known, operations: [...known.operations, operation] }
    )
  }
  return [...candidates.values()]
}

/**
 * Whether an operation kept for an account is one of its changes a chain
 * may be sent: the account's own, replayable, never deploying or sponsored,
 * within the chain's gas envelope, admitted as Slice's bundler relay admits
 * a rotation (`isAcceptedSliceRotationUserOperation`), and read whole by the
 * strict install parser. A store's entry that isn't is dropped: it is never
 * simulated, sent, or used to tell what a state read covers.
 */
export const isSliceWalletAccountChangeAdmitted = ({
  account,
  chainId,
  userOperation
}: {
  account: Address
  chainId: number
  userOperation: SliceWalletReplayableUserOperation
}) => {
  if (
    !isAddressEqual(userOperation.sender, account) ||
    userOperation.signature === "0x"
  )
    return false
  try {
    assertSliceWalletReplayableUserOperation(userOperation)
    assertSliceWalletExecutionSafety({ chainId, userOperation })
    getSliceWalletChangeInstallKeys(userOperation)
  } catch {
    return false
  }
  return isAcceptedSliceRotationUserOperation({
    chainId,
    userOperation: {
      callData: userOperation.callData,
      nonce: toHex(userOperation.nonce),
      sender: userOperation.sender
    }
  })
}

/**
 * The changes kept for an account that some chain of `chainIds` may be sent
 * (`isSliceWalletAccountChangeAdmitted`), each with the operations that
 * are. What a store answers goes through here before anything else reads
 * it: an entry dropped here tells nothing, not even which keys to read.
 */
export const admitSliceWalletAccountChangeCandidates = ({
  account,
  candidates,
  chainIds
}: {
  account: Address
  candidates: readonly SliceWalletAccountChangeCandidate[]
  chainIds: readonly number[]
}): SliceWalletAccountChangeCandidate[] =>
  candidates.flatMap((candidate) => {
    const operations = candidate.operations.filter(
      ({ userOperation }) =>
        userOperation.nonce === candidate.nonce &&
        userOperation.callData.toLowerCase() ===
          candidate.callData.toLowerCase() &&
        chainIds.some((chainId) =>
          isSliceWalletAccountChangeAdmitted({
            account,
            chainId,
            userOperation
          })
        )
    )
    return operations.length === 0 ? [] : [{ ...candidate, operations }]
  })

/** Oldest first; one this device hasn't stored yet comes after every other. */
const byOrdinal = (left: number | null, right: number | null) =>
  (left ?? Number.POSITIVE_INFINITY) - (right ?? Number.POSITIVE_INFINITY)

/**
 * A candidate's operations for one chain, newest first: its group's, and
 * any that charges the account nothing (a recovery's fits every chain),
 * each signed for the chain and admitted there.
 */
const getCandidateOperations = ({
  account,
  candidate,
  chainId,
  groupOf
}: {
  account: Address
  candidate: SliceWalletAccountChangeCandidate
  chainId: number
  groupOf: (chainId: number) => string
}) => {
  const group = groupOf(chainId)
  return candidate.operations
    .filter(
      (operation) =>
        operation.group === group || operation.userOperation.maxFeePerGas === 0n
    )
    .map(({ ordinal, userOperation }) => ({
      ordinal,
      userOperation: {
        ...userOperation,
        signature: adaptSliceWalletReplayableSignature({
          chainId,
          signature: userOperation.signature
        })
      }
    }))
    .filter(
      ({ userOperation }) =>
        userOperation.nonce === candidate.nonce &&
        userOperation.callData.toLowerCase() ===
          candidate.callData.toLowerCase() &&
        isSliceWalletAccountChangeAdmitted({ account, chainId, userOperation })
    )
    .sort((left, right) => byOrdinal(right.ordinal, left.ordinal))
}

/**
 * The operations kept for an account that a chain could run from its live
 * counters, bounded. Each slot holds the admitted alternatives for one
 * nonce, the most recently kept first, in the order the slots were
 * recorded. Future nonce cohorts separated by gaps are left out; reference
 * counters never define a gap that must be replayed.
 *
 * Not every slot is a change the chain misses: one may hold a change that
 * was signed and kept and never ran anywhere. Nothing here tells them
 * apart. The slots are what Kernel's simulation chooses from
 * (`verifySliceWalletAccountChangeReplay`), which may leave any of them out.
 */
export const planSliceWalletAccountChangeReplay = ({
  account,
  candidates,
  chainId,
  groupOf = getSliceWalletRotationGroup,
  reference,
  scope,
  state
}: {
  account: Address
  candidates: readonly SliceWalletAccountChangeCandidate[]
  chainId: number
  groupOf?: (chainId: number) => string
  reference: Pick<SliceWalletAccountState, "nonces">
  scope: Pick<SliceWalletAccountChangeScope, "recoveryPermissionIds">
  state: Pick<SliceWalletAccountState, "nonces">
}):
  | { error: string; status: "blocked" | "pending" }
  | {
      slots: readonly (readonly SliceWalletReplayableUserOperation[])[]
      status: "ready"
    } => {
  const slots = new Map<
    bigint,
    {
      ordinal: number | null
      userOperation: SliceWalletReplayableUserOperation
    }[]
  >()
  /**
   * The most a key's sequence can move through burns in the kept changes:
   * per nonce, the most any change kept for it burns the key.
   */
  const burnsByNonce = new Map<bigint, Map<bigint, bigint>>()
  for (const candidate of candidates) {
    const { key, sequence } = splitKernelNonce(candidate.nonce)
    const from = state.nonces.get(key)
    if (from === undefined || sequence < from) continue
    const operations = getCandidateOperations({
      account,
      candidate,
      chainId,
      groupOf
    })
    if (operations.length === 0) continue
    slots.set(candidate.nonce, [
      ...(slots.get(candidate.nonce) ?? []),
      ...operations
    ])
    const burned = new Map<bigint, bigint>()
    for (const key of getSliceWalletRotationEntryBurns(candidate))
      burned.set(key, (burned.get(key) ?? 0n) + 1n)
    const most = burnsByNonce.get(candidate.nonce) ?? new Map<bigint, bigint>()
    for (const [key, count] of burned)
      if (count > (most.get(key) ?? 0n)) most.set(key, count)
    burnsByNonce.set(candidate.nonce, most)
  }
  const newest = (
    operations: readonly { ordinal: number | null }[]
  ): number | null =>
    operations.some(({ ordinal }) => ordinal === null)
      ? null
      : Math.max(...operations.map(({ ordinal }) => ordinal ?? 0))
  const sequences = new Map(state.nonces)
  const ordered: ReturnType<typeof getCandidateOperations>[] = []
  while (ordered.length < sliceWalletAccountChangeReplayLimit) {
    const [next] = [...slots]
      .filter(([nonce]) => {
        const { key, sequence } = splitKernelNonce(nonce)
        return sequence === (sequences.get(key) ?? 0n)
      })
      .sort(([, left], [, right]) => byOrdinal(newest(left), newest(right)))
    if (next === undefined) break
    const [nonce, operations] = next
    slots.delete(nonce)
    ordered.push(operations)
    const { key, sequence } = splitKernelNonce(nonce)
    sequences.set(key, sequence + 1n)
    // Alternatives may burn differently. This is only a reachability bound;
    // every actual chosen sequence and burn is checked by EntryPoint.
    for (const [burned, count] of burnsByNonce.get(nonce) ?? [])
      sequences.set(burned, (sequences.get(burned) ?? 0n) + count)
  }
  if (ordered.length === 0) {
    const different = [...reference.nonces].filter(
      ([key, sequence]) => sequence !== state.nonces.get(key)
    )
    return different.length > 0 &&
      different.every(([key]) => isSliceWalletRecoveryNonceKey(scope, key))
      ? {
          error:
            "A recovery operation must go through there first, and only its guardians hold it.",
          status: "blocked"
        }
      : {
          error: "A change the chain misses isn't kept at its current nonce.",
          status: "pending"
        }
  }
  return {
    slots: ordered.map((operations) => {
      // The same signed bytes kept twice (this device's and the
      // registry's copy) are one operation.
      const seen = new Set<string>()
      return operations
        .sort((left, right) => byOrdinal(right.ordinal, left.ordinal))
        .map(({ userOperation }) => userOperation)
        .filter((userOperation) => {
          const id = JSON.stringify(userOperation, (_key, value) =>
            typeof value === "bigint" ? value.toString() : value
          ).toLowerCase()
          if (seen.has(id)) return false
          seen.add(id)
          return true
        })
    }),
    status: "ready"
  }
}
