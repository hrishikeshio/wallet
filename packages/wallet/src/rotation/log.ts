import { getAddress, isAddressEqual } from "viem"
import { splitKernelNonce } from "../protocol/kernel"
import type {
  SliceWalletRotationAuthority,
  SliceWalletRotationChainPlan,
  SliceWalletRotationChainState,
  SliceWalletRotationEntry,
  SliceWalletRotationLog
} from "../types/rotation"
import {
  assertSliceWalletReplayableUserOperation,
  getSliceWalletRotationNonceKey
} from "./operation"

/** The EntryPoint keys a log's entries use, in the order they first appear. */
export const getSliceWalletRotationLogKeys = (
  entries: readonly SliceWalletRotationEntry[]
) => [...new Set(entries.map(({ nonce }) => splitKernelNonce(nonce).key))]

/**
 * The nonce the account's next change signed by `authority` takes: one past
 * the log's last on its key. Each key's sequence starts at 0, and only the
 * log ever uses it.
 */
export const getSliceWalletRotationNextNonce = ({
  authority,
  entries
}: {
  authority: SliceWalletRotationAuthority
  entries: readonly SliceWalletRotationEntry[]
}) => {
  const key = getSliceWalletRotationNonceKey(authority)
  const used = entries.filter(
    ({ nonce }) => splitKernelNonce(nonce).key === key
  ).length
  return (key << 64n) | BigInt(used)
}

/**
 * Checks what every chain relies on: each entry's operations share the
 * entry's sender, nonce and calls; each is replayable; and each key's
 * sequence runs 0, 1, 2… in log order.
 */
export const assertSliceWalletRotationLog = (log: SliceWalletRotationLog) => {
  if (!isAddressEqual(log.creation.account, log.account)) {
    throw new Error("The log's creation deploys another account.")
  }
  const sequences = new Map<bigint, bigint>()
  log.entries.forEach((entry, position) => {
    const { key, sequence } = splitKernelNonce(entry.nonce)
    const expected = sequences.get(key) ?? 0n
    if (sequence !== expected) {
      throw new Error(
        `Log entry ${position} skips its key's sequence (${sequence}, expected ${expected}).`
      )
    }
    sequences.set(key, expected + 1n)
    if (entry.operations.length === 0) {
      throw new Error(`Log entry ${position} has no operation.`)
    }
    const groups = new Set<string>()
    for (const { group, userOperation } of entry.operations) {
      assertSliceWalletReplayableUserOperation(userOperation)
      if (
        groups.has(group) ||
        !isAddressEqual(userOperation.sender, log.account) ||
        userOperation.nonce !== entry.nonce ||
        userOperation.callData.toLowerCase() !== entry.callData.toLowerCase() ||
        userOperation.signature === "0x"
      ) {
        throw new Error(`Log entry ${position} has an inconsistent operation.`)
      }
      groups.add(group)
    }
  })
}

/** The log with `entry` after its last one, checked. */
export const appendSliceWalletRotationEntry = (
  log: SliceWalletRotationLog,
  entry: SliceWalletRotationEntry
): SliceWalletRotationLog => {
  const next = { ...log, entries: [...log.entries, entry] }
  assertSliceWalletRotationLog(next)
  return next
}

const sameEntry = (
  left: SliceWalletRotationEntry,
  right: SliceWalletRotationEntry
) =>
  left.nonce === right.nonce &&
  left.callData.toLowerCase() === right.callData.toLowerCase()

/**
 * Two copies of one account's log merged: the longer, where the shorter is
 * its prefix, with each entry's operations from both (a group signed in one
 * copy only is kept). Copies that disagree are refused: one of them is not
 * the account's history.
 */
export const mergeSliceWalletRotationLogs = (
  left: SliceWalletRotationLog,
  right: SliceWalletRotationLog
): SliceWalletRotationLog => {
  if (!isAddressEqual(left.account, right.account)) {
    throw new Error("Rotation logs of different accounts cannot merge.")
  }
  const [longer, shorter] =
    left.entries.length >= right.entries.length ? [left, right] : [right, left]
  const entries = longer.entries.map((entry, position) => {
    const other = shorter.entries[position]
    if (other === undefined) return entry
    if (!sameEntry(entry, other)) {
      throw new Error(`The rotation logs disagree at entry ${position}.`)
    }
    const groups = new Set(entry.operations.map(({ group }) => group))
    return {
      ...entry,
      operations: [
        ...entry.operations,
        ...other.operations.filter(({ group }) => !groups.has(group))
      ]
    }
  })
  const merged = { ...longer, account: getAddress(longer.account), entries }
  assertSliceWalletRotationLog(merged)
  return merged
}

/**
 * Where a chain stands against the log. An entry is applied on a chain once
 * the chain's EntryPoint sequence for the entry's key is past it; a chain
 * applies entries strictly in log order, so applied entries form a prefix.
 */
export const planSliceWalletRotationChain = ({
  entries,
  state
}: {
  entries: readonly SliceWalletRotationEntry[]
  state: SliceWalletRotationChainState
}): SliceWalletRotationChainPlan => {
  const { chainId } = state
  const consumed = (key: bigint) =>
    splitKernelNonce(state.nonces.get(key) ?? key << 64n).sequence
  const applied = entries.map(({ nonce }) => {
    const { key, sequence } = splitKernelNonce(nonce)
    return consumed(key) > sequence
  })
  const next = applied.indexOf(false)
  if (next !== -1 && applied.slice(next).some(Boolean)) {
    return {
      chainId,
      reason: `Entry ${applied.lastIndexOf(true)} is applied before entry ${next}.`,
      status: "diverged"
    }
  }
  for (const key of getSliceWalletRotationLogKeys(entries)) {
    const inLog = BigInt(
      entries.filter(({ nonce }) => splitKernelNonce(nonce).key === key).length
    )
    if (consumed(key) > inLog) {
      return {
        chainId,
        reason: `The chain consumed ${consumed(key)} replayable nonces on a key the log holds ${inLog} of.`,
        status: "diverged"
      }
    }
  }
  if (next === -1) return { chainId, status: "synced" }
  if (!state.deployed && next > 0) {
    return {
      chainId,
      reason: "The chain shows applied entries but the account has no code.",
      status: "diverged"
    }
  }
  return { chainId, deploy: !state.deployed, next, status: "behind" }
}
