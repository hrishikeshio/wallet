import type { Address, Hex } from "viem"
import { splitKernelNonce } from "../protocol/kernel"
import type {
  SliceWalletAccountChangeCandidate,
  SliceWalletAccountChangeOutcome,
  SliceWalletAccountChangeScope,
  SliceWalletAccountChangeTarget,
  SliceWalletAccountCreation,
  SliceWalletAccountState,
  SliceWalletReplayableUserOperation,
  SliceWalletRotationAuthority,
  SliceWalletRotationChainOutcome,
  SliceWalletRotationEntry,
  SliceWalletRotationInclusion
} from "../types/rotation"
import { planSliceWalletAccountChangeReplay } from "./candidates"
import { assertSliceWalletAccountCreation } from "./creation"
import {
  SliceWalletRotationRelayRequiredError,
  SliceWalletRotationUnfundedError
} from "./errors"
import { getSliceWalletRotationEntryBurns } from "./log"
import {
  getSliceWalletRotationGroup,
  getSliceWalletRotationNonceKey,
  getSliceWalletRotationOperation
} from "./operation"
import { verifySliceWalletAccountChangeReplay } from "./replay"
import {
  compareSliceWalletAccountNonces,
  isSliceWalletRecoveryNonceKey,
  readSliceWalletAccountState
} from "./state"

const describe = (error: unknown) =>
  error instanceof Error ? error.message : String(error)

/**
 * A reference among deployed chains the acting passkey holds, or null.
 * Equal security digests prefer a clear all-key nonce dominator, otherwise
 * the first chain. Different digests prefer owner-counter dominance, then
 * recovery-counter dominance. Mixed counters retain the first anchor;
 * counters alone never prove which configuration is the intended target.
 */
export const resolveSliceWalletAccountChangeReference = ({
  anchorChainIds,
  scope,
  states
}: {
  anchorChainIds: readonly number[]
  /** What every state here was read through. */
  scope: Pick<SliceWalletAccountChangeScope, "recoveryPermissionIds">
  states: readonly SliceWalletAccountState[]
}): SliceWalletAccountState | null => {
  const anchors = states.filter(
    ({ chainId, deployed }) => deployed && anchorChainIds.includes(chainId)
  )
  const recovery = (key: bigint) => isSliceWalletRecoveryNonceKey(scope, key)
  let reference: SliceWalletAccountState | null = null
  for (const anchor of anchors) {
    if (reference === null) {
      reference = anchor
      continue
    }
    if (anchor.digest === reference.digest) {
      if (compareSliceWalletAccountNonces(anchor, reference) === "ahead")
        reference = anchor
      continue
    }
    const owner = compareSliceWalletAccountNonces(
      anchor,
      reference,
      (key) => !recovery(key)
    )
    if (
      owner === "ahead" ||
      (owner === "equal" &&
        compareSliceWalletAccountNonces(anchor, reference, recovery) ===
          "ahead")
    )
      reference = anchor
  }
  return reference
}

/**
 * Expected counters after `pending`: advance each entry's key and its burns.
 * Refuses an entry that does not continue that key's current sequence.
 */
export const getSliceWalletAccountChangeSequences = ({
  pending,
  reference
}: {
  pending: readonly Pick<SliceWalletRotationEntry, "callData" | "nonce">[]
  reference: Pick<SliceWalletAccountState, "nonces">
}) => {
  const sequences = new Map(reference.nonces)
  for (const { callData, nonce } of pending) {
    const { key, sequence } = splitKernelNonce(nonce)
    if ((sequences.get(key) ?? 0n) !== sequence)
      throw new Error(
        `A pending change is at sequence ${sequence} where its key stands at ${sequences.get(key) ?? 0n}.`
      )
    sequences.set(key, sequence + 1n)
    for (const burned of getSliceWalletRotationEntryBurns({
      callData,
      nonce,
      operations: []
    }))
      sequences.set(burned, (sequences.get(burned) ?? 0n) + 1n)
  }
  return sequences
}

/**
 * Split signed entries into consumed nonces and contiguous pending entries.
 * Stop at the first gap, since nothing after it can run.
 */
export const splitSliceWalletAccountChanges = <
  Entry extends Pick<SliceWalletRotationEntry, "callData" | "nonce">
>({
  entries,
  reference
}: {
  entries: readonly Entry[]
  reference: Pick<SliceWalletAccountState, "nonces">
}) => {
  const sequences = new Map(reference.nonces)
  const before: Entry[] = []
  const pending: Entry[] = []
  for (const entry of entries) {
    const { key, sequence } = splitKernelNonce(entry.nonce)
    if (sequence < (reference.nonces.get(key) ?? 0n)) {
      before.push(entry)
      continue
    }
    if (sequence !== (sequences.get(key) ?? 0n)) break
    pending.push(entry)
    sequences.set(key, sequence + 1n)
    for (const burned of getSliceWalletRotationEntryBurns({
      callData: entry.callData,
      nonce: entry.nonce,
      operations: []
    }))
      sequences.set(burned, (sequences.get(burned) ?? 0n) + 1n)
  }
  return { before, pending }
}

/**
 * The acting key's next nonce after this device's pending entries.
 */
export const getSliceWalletAccountChangeNonce = ({
  authority,
  pending = [],
  reference
}: {
  authority: SliceWalletRotationAuthority
  pending?: readonly Pick<SliceWalletRotationEntry, "callData" | "nonce">[]
  reference: Pick<SliceWalletAccountState, "nonces">
}) => {
  const key = getSliceWalletRotationNonceKey(authority)
  const sequence = getSliceWalletAccountChangeSequences({
    pending,
    reference
  }).get(key)
  if (sequence === undefined)
    throw new Error("The signer's key is outside the state that was read.")
  return (key << 64n) | sequence
}

/** How often a chain's state is read again after sending, at most. */
const confirmationReads = 3

/**
 * Align current security state without fetching chain history. Matching
 * digests need no replay; each pending entry must fit the target's own nonce.
 * Different states use bounded candidate simulation against the exact
 * reference before replay. Recovery operations require guardian authority.
 * Read sent changes back at their receipt block, check local expected counters
 * and a common final digest, and refuse reverted pending calls as failed.
 * `applied` counts included operations; `reverted` holds their queue positions.
 */
export const syncSliceWalletAccountChanges = async ({
  account,
  attempts,
  candidates = [],
  creation,
  groupOf = getSliceWalletRotationGroup,
  pending = [],
  reference,
  scope,
  targets,
  unavailable
}: {
  account: Address
  /** The simulations one chain's replay is checked with at most. */
  attempts?: number
  /** Changes a chain may have missed: this device's and the registry's. */
  candidates?: readonly SliceWalletAccountChangeCandidate[]
  /** How the account was created: without it, no chain is given the account. */
  creation?: SliceWalletAccountCreation
  groupOf?: (chainId: number) => string
  /** This device's own entries no chain ran yet, each the next of its key. */
  pending?: readonly SliceWalletRotationEntry[]
  /** The up-to-date chain's state, or the state of an account deployed nowhere. */
  reference: SliceWalletAccountState
  /** What every state here was read through. */
  scope: SliceWalletAccountChangeScope
  targets: readonly SliceWalletAccountChangeTarget[]
  /** Why changes this device doesn't hold couldn't be had, when they couldn't. */
  unavailable?: string
}): Promise<SliceWalletAccountChangeOutcome[]> => {
  const expected = getSliceWalletAccountChangeSequences({ pending, reference })
  const alignedSequences = new Map<number, Map<bigint, bigint>>()

  const run = async ({
    chainId,
    client,
    payer,
    state: initial
  }: SliceWalletAccountChangeTarget): Promise<SliceWalletAccountChangeOutcome> => {
    let state = initial
    let applied = 0
    const reverted: number[] = []
    const outcome = (
      status: SliceWalletRotationChainOutcome["status"],
      error?: string
    ): SliceWalletAccountChangeOutcome => ({
      applied,
      chainId,
      ...(error === undefined ? {} : { error }),
      ...(reverted.length === 0 ? {} : { reverted }),
      state,
      status
    })
    let behind: boolean
    if (state.deployed && state.digest === reference.digest) {
      // Equal configuration needs no replay. Only the pending entry's own
      // nonce must fit; unrelated keys keep this chain's counters.
      try {
        alignedSequences.set(
          chainId,
          getSliceWalletAccountChangeSequences({ pending, reference: state })
        )
      } catch (cause) {
        return outcome("diverged", describe(cause))
      }
      behind = false
    } else if (state.deployed) {
      // A different configuration may be aligned by an operation at its
      // actual nonce, whatever the reference's counter direction.
      behind = true
    } else {
      if ([...state.nonces.values()].some((sequence) => sequence > 0n))
        return outcome(
          "diverged",
          "The chain shows applied changes but the account has no code."
        )
      // Without code it misses every change that ran anywhere.
      behind = [...reference.nonces.values()].some((sequence) => sequence > 0n)
    }
    if (!behind && pending.length === 0) return outcome("synced")
    if (payer === null) return outcome("unpaid")
    if (
      !state.deployed &&
      (payer.deploy === undefined || creation === undefined)
    )
      return outcome("undeployed")

    // What it misses, checked against the reference before anything is sent.
    let missed: readonly SliceWalletReplayableUserOperation[] = []
    if (behind || (!state.deployed && reference.deployed)) {
      let slots: readonly (readonly SliceWalletReplayableUserOperation[])[] = []
      if (behind) {
        const plan = planSliceWalletAccountChangeReplay({
          account,
          candidates,
          chainId,
          groupOf,
          reference,
          scope,
          state
        })
        if (plan.status !== "ready")
          return outcome(
            plan.status,
            plan.status === "pending" && unavailable !== undefined
              ? `${plan.error} ${unavailable}`
              : plan.error
          )
        slots = plan.slots
      }
      try {
        const verified = await verifySliceWalletAccountChangeReplay({
          account,
          ...(attempts === undefined ? {} : { attempts }),
          chainId,
          client,
          ...(state.deployed || creation === undefined ? {} : { creation }),
          reference,
          scope,
          slots
        })
        if (verified.status !== "verified")
          return outcome(verified.ran ? "diverged" : "pending", verified.reason)
        missed = verified.operations
        alignedSequences.set(
          chainId,
          getSliceWalletAccountChangeSequences({
            pending,
            reference: verified.state
          })
        )
      } catch (error) {
        // Unchecked is unsent.
        return outcome("pending", describe(error))
      }
    }

    let status: SliceWalletRotationChainOutcome["status"] = "synced"
    let error: string | undefined
    let block: bigint | undefined
    let sent = false
    /** An operation the payer has no record of, whose send failed. */
    let absent: SliceWalletReplayableUserOperation | undefined
    const confirm = async () => {
      for (let attempt = 1; ; attempt += 1) {
        try {
          return await readSliceWalletAccountState({
            account,
            ...(block === undefined ? {} : { blockNumber: block }),
            chainId,
            client,
            scope
          })
        } catch (cause) {
          // A node may not hold the receipt's block yet.
          if (attempt >= confirmationReads) throw cause
          await new Promise((resolve) => setTimeout(resolve, 400 * attempt))
        }
      }
    }
    if (
      !state.deployed &&
      payer.deploy !== undefined &&
      creation !== undefined
    ) {
      try {
        assertSliceWalletAccountCreation({ account, chainId, creation })
        await payer.deploy(creation)
      } catch (cause) {
        // Someone else's deployment of the same creation counts.
        const deployed = await confirm().then(
          (read) => read.deployed,
          () => false
        )
        if (!deployed) return outcome("failed", describe(cause))
      }
      sent = true
    }
    const queue = [
      ...missed.map((operation) => () => operation),
      ...pending.map(
        (entry) => () =>
          getSliceWalletRotationOperation({ chainId, entry, groupOf })
      )
    ]
    for (const [position, next] of queue.entries()) {
      const operation = next()
      if (operation === null) {
        status = "unsigned"
        break
      }
      let inclusion: SliceWalletRotationInclusion
      try {
        inclusion = await payer.submit(operation)
      } catch (cause) {
        if (cause instanceof SliceWalletRotationUnfundedError) {
          status = "unfunded"
          error = cause.message
          break
        }
        if (cause instanceof SliceWalletRotationRelayRequiredError) {
          status = "blocked"
          error = cause.message
          break
        }
        // Recover a lost confirmation from the payer's record by exact hash.
        const found =
          payer.find === undefined
            ? undefined
            : await payer.find(operation).catch(() => undefined)
        if (found === undefined || found === null) {
          status = "failed"
          error = describe(cause)
          if (found === null) absent = operation
          break
        }
        inclusion = found
      }
      sent = true
      applied += 1
      if (!inclusion.success) reverted.push(position)
      if (
        inclusion.blockNumber !== undefined &&
        (block === undefined || inclusion.blockNumber > block)
      )
        block = inclusion.blockNumber
    }
    // The same read as before, once, at the block of the last receipt: no
    // history is read after sending.
    if (sent || absent !== undefined) {
      try {
        state = await confirm()
      } catch (cause) {
        return outcome(
          "failed",
          `The chain's state couldn't be read after sending: ${describe(cause)}`
        )
      }
    }
    if (absent !== undefined) {
      const { key, sequence } = splitKernelNonce(absent.nonce)
      if ((state.nonces.get(key) ?? 0n) > sequence) {
        // An unseen operation consumed the nonce. Accept only an exact
        // reference reached meanwhile, with no pending work left.
        if (pending.length === 0 && state.digest === reference.digest) {
          alignedSequences.set(chainId, new Map(state.nonces))
          return outcome("synced")
        }
        return outcome(
          "diverged",
          `A change's nonce was consumed by another operation (${error}).`
        )
      }
    }
    // Pending calls must run; replay already verified any reverted calls.
    if (
      status === "synced" &&
      reverted.some((position) => position >= missed.length)
    )
      return outcome(
        "failed",
        "A change was included there, but its calls reverted."
      )
    return outcome(status, error)
  }

  const outcomes = await Promise.all(targets.map(run))
  // Confirm expected counters and one final state across synced chains.
  let standard: Hex | undefined =
    pending.length === 0 && reference.deployed ? reference.digest : undefined
  return outcomes.map((outcome) => {
    if (outcome.status !== "synced" || !outcome.state.deployed) return outcome
    const sequences = alignedSequences.get(outcome.chainId) ?? expected
    const moved =
      compareSliceWalletAccountNonces(outcome.state, {
        nonces: new Map(
          [...sequences].filter(([key]) => scope.keys.includes(key))
        )
      }) !== "equal"
    if (moved)
      return {
        ...outcome,
        error: "The chain's sequences aren't where the changes leave them.",
        status: "diverged" as const
      }
    standard ??= outcome.state.digest
    return outcome.state.digest === standard
      ? outcome
      : {
          ...outcome,
          error: "The chain ended in another state than the others.",
          status: "diverged" as const
        }
  })
}
