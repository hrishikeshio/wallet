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
  SliceWalletRotationForkError,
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
  isSameSliceWalletAccountState,
  isSliceWalletRecoveryNonceKey,
  readSliceWalletAccountState
} from "./state"

const describe = (error: unknown) =>
  error instanceof Error ? error.message : String(error)

/**
 * The state every other chain is measured against: among the chains the
 * acting passkey holds the account on (`anchorChainIds`), the one that ran
 * the most of the owner's changes and, among those, the most of a
 * recovery's (its guardians' operations, on its own keys); the first of
 * `states` when several stand there. Null without such a chain.
 *
 * Two held chains that each ran an owner's change the other didn't follow
 * different histories: nothing can be signed on top of both
 * (`SliceWalletRotationForkError`). A recovery's operation that reached one
 * chain and not another is no such thing: it is a recovery under way, and
 * the chains it is ahead on are told as `blocked` by the sync.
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
    const owner = compareSliceWalletAccountNonces(
      anchor,
      reference,
      (key) => !recovery(key)
    )
    if (owner === "forked")
      throw new SliceWalletRotationForkError(
        `The account's changes on chain ${anchor.chainId} disagree with chain ${reference.chainId}.`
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
 * Where every key stands once `pending` ran on top of `reference`: each
 * entry moves its own key by one and each key it burns by one. Throws when
 * an entry isn't the next of its key: it doesn't continue the reference.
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
 * This device's own entries against a reference, in the order it signed
 * them: `before` holds those whose nonce the reference is past (they ran
 * there, or another operation took their nonce), `pending` those that
 * continue it, each the next of its key. It stops at the first entry that
 * does neither: nothing after a gap can run.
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
 * The nonce the next change signed by `authority` takes: its key's sequence
 * on the reference, after this device's own pending entries.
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
 * Brings every chain up to an account's changes without reading any
 * history: each chain's state was read once (`readSliceWalletAccountState`),
 * and a chain is where the reference is when its sequences and digest are
 * the reference's.
 *
 * A chain behind gets the changes it misses from `candidates` (this
 * device's own and the registry's), and only once they are checked, by what
 * they do, against the reference (`verifySliceWalletAccountChangeReplay`):
 * nothing kept by anyone is sent on trust. Then `pending`, this device's own
 * entries no chain ran yet, go to every chain that stands at the reference,
 * in order. A chain that received anything is read again, once, at the
 * block of its last receipt: `synced` means its sequences stand exactly
 * where the changes leave them and its state is the one the other synced
 * chains hold. Nothing is sent to a chain that stands elsewhere than the
 * reference (`diverged`), and a change whose calls reverted there is
 * `failed`, never done.
 *
 * A recovery's own life is never `diverged`. Its guardians' operations move
 * its keys alone, so a chain that misses one, or ran one the reference
 * didn't, is `blocked`: it waits for an operation only they hold. And a
 * proposal counts in the digest only by whether it can still run, so chains
 * where it ended differently (stopped here, never proposed there) are the
 * same.
 *
 * `applied` counts the operations this sync got included on the chain;
 * `reverted` the positions, among them, of those whose calls reverted.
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
    if (state.deployed) {
      const standing = compareSliceWalletAccountNonces(state, reference)
      if (standing === "ahead" || standing === "forked") {
        // Past the reference on a recovery's keys alone: an operation of
        // its guardians ran here and not there yet. That is a recovery
        // under way, not another history, and only its guardians can send
        // it where it is missing.
        const owner = compareSliceWalletAccountNonces(
          state,
          reference,
          (key) => !isSliceWalletRecoveryNonceKey(scope, key)
        )
        if (owner === "equal" || owner === "behind")
          return outcome(
            "blocked",
            "A recovery operation ran there that the up-to-date chain hasn't run, and only its guardians hold it."
          )
        return outcome(
          "diverged",
          standing === "ahead"
            ? "The chain ran changes the up-to-date chain doesn't hold."
            : "The chain ran other changes than the up-to-date chain."
        )
      }
      // Equal sequences are not enough: the state they left must be the same.
      if (standing === "equal" && state.digest !== reference.digest)
        return outcome(
          "diverged",
          "The chain stands at the same sequences in another state."
        )
      behind = standing === "behind"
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
        // Its confirmation may be all that was lost: the payer's own record
        // of the operation, by its hash, tells. No log is searched.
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
        // The nonce is used and the payer never saw this operation. Someone
        // else brought the chain to the reference meanwhile, with their own
        // copy of what it missed; or another operation took the nonce, and
        // the chain no longer follows these changes.
        if (
          pending.length === 0 &&
          isSameSliceWalletAccountState(state, reference)
        )
          return outcome("synced")
        return outcome(
          "diverged",
          `A change's nonce was consumed by another operation (${error}).`
        )
      }
    }
    // What the chain missed was checked by where it leaves the chain,
    // reverted calls included. This device's own change is done only where
    // its calls ran.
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
  // Synced is what the chain shows, not what was sent: every sequence where
  // the changes leave it, and one state across the chains that got there.
  let standard: Hex | undefined =
    pending.length === 0 && reference.deployed ? reference.digest : undefined
  return outcomes.map((outcome) => {
    if (outcome.status !== "synced" || !outcome.state.deployed) return outcome
    // Every key that was read. One a pending change burns outside the scope
    // can't be told here: the scope is what the caller chose to read.
    const moved = [...outcome.state.nonces].some(
      ([key, sequence]) => expected.get(key) !== sequence
    )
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
