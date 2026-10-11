import {
  type Address,
  decodeEventLog,
  encodeFunctionData,
  type Hex,
  isAddressEqual,
  toHex
} from "viem"
import {
  entryPoint09Abi,
  entryPoint09Address,
  toPackedUserOperation
} from "viem/account-abstraction"
import { sliceWalletSimulationCaller } from "../protocol/constants"
import { splitKernelNonce } from "../protocol/kernel"
import {
  sliceWalletAccountChangeReplayBalance,
  sliceWalletAccountChangeReplayCallGas,
  sliceWalletAccountChangeReplayLimit,
  sliceWalletAccountChangeReplayReadGas
} from "../rpc/accountChangeRpc"
import type { SliceWalletPublicClient } from "../types/account"
import type {
  SliceWalletAccountChangeScope,
  SliceWalletAccountCreation,
  SliceWalletAccountState,
  SliceWalletReplayableUserOperation
} from "../types/rotation"
import {
  getSliceWalletReplayableEntryPointHash,
  toSliceWalletReplayableViemUserOperation
} from "./operation"
import { encodeSliceWalletAccountStateRead } from "./state"

/** The simulations one chain's replay is checked with at most. */
export const sliceWalletAccountChangeReplayAttempts = 8

/** Room above an operation's own gas for EntryPoint's handling of it. */
const handleOpsOverhead = 500_000n
/** KernelFactory's deployment of an account with a few installs. */
const deployGas = 5_000_000n

type SimulatedCall = {
  returnData?: Hex
  status?: Hex
  logs?: readonly { address: Address; data: Hex; topics: readonly Hex[] }[]
}

/**
 * Runs `operations` on a chain as it stands, without sending anything: one
 * `eth_simulateV1`, at the chain's head, of the account's deployment (when
 * `creation` is given), each operation alone in a `handleOps` sent by an
 * externally owned address (EntryPoint takes no other caller), and last the
 * account's state read.
 *
 * An operation EntryPoint refuses (it doesn't validate there, or its nonce
 * isn't the next) reverts its own `handleOps` and changes nothing, so the
 * operations after it run as if it had been left out. Returns what became of
 * each operation and the state the ones EntryPoint took leave.
 */
export const simulateSliceWalletAccountChanges = async ({
  account,
  chainId,
  client,
  creation,
  operations,
  scope
}: {
  account: Address
  chainId: number
  client: SliceWalletPublicClient
  creation?: SliceWalletAccountCreation
  operations: readonly SliceWalletReplayableUserOperation[]
  scope: SliceWalletAccountChangeScope
}): Promise<{
  /**
   * Each operation, in order. `included`: EntryPoint took it, which uses its
   * nonce. `executed`: its calls ran too, as its `UserOperationEvent` says.
   */
  operations: readonly { executed: boolean; included: boolean }[]
  /** The state after every operation EntryPoint took. */
  state: SliceWalletAccountState
}> => {
  if (operations.length > sliceWalletAccountChangeReplayLimit)
    throw new Error(
      `One simulation accepts at most ${sliceWalletAccountChangeReplayLimit} account changes.`
    )
  const read = encodeSliceWalletAccountStateRead({ account, scope })
  const call = (to: Address, data: Hex, gas: bigint) => ({
    data,
    from: sliceWalletSimulationCaller,
    gas: toHex(gas),
    to
  })
  const calls = [
    ...(creation === undefined
      ? []
      : [call(creation.factory, creation.factoryData, deployGas)]),
    ...operations.map((operation) => {
      const gas =
        operation.callGasLimit +
        operation.verificationGasLimit +
        operation.preVerificationGas +
        handleOpsOverhead
      return call(
        entryPoint09Address,
        encodeFunctionData({
          abi: entryPoint09Abi,
          args: [
            [
              toPackedUserOperation(
                toSliceWalletReplayableViemUserOperation(operation)
              )
            ],
            sliceWalletSimulationCaller
          ],
          functionName: "handleOps"
        }),
        gas < sliceWalletAccountChangeReplayCallGas
          ? gas
          : sliceWalletAccountChangeReplayCallGas
      )
    }),
    call(read.to, read.data, sliceWalletAccountChangeReplayReadGas)
  ]
  const request = client.request as (parameters: {
    method: "eth_simulateV1"
    params: readonly unknown[]
  }) => Promise<unknown>
  const blocks = (await request({
    method: "eth_simulateV1",
    params: [
      {
        blockStateCalls: [
          {
            calls,
            // The prefund never decides: whether the account can pay is the
            // payer's question, when it sends.
            stateOverrides: {
              [account]: { balance: sliceWalletAccountChangeReplayBalance }
            }
          }
        ],
        traceTransfers: true,
        validation: false
      },
      "latest"
    ]
  })) as readonly { calls?: readonly SimulatedCall[] }[] | null
  const results = blocks?.[0]?.calls
  if (blocks?.length !== 1 || results?.length !== calls.length)
    throw new Error(`Chain ${chainId} answered another simulation.`)
  const offset = creation === undefined ? 0 : 1
  if (offset === 1 && results[0]?.status !== "0x1")
    throw new Error(`The account's deployment fails on chain ${chainId}.`)
  const answer = results.at(-1)
  if (answer?.status !== "0x1" || answer.returnData === undefined)
    throw new Error(`The account's state can't be read on chain ${chainId}.`)
  return {
    operations: operations.map((operation, index) => {
      const result = results[index + offset]
      if (result?.status !== "0x1") return { executed: false, included: false }
      const hash = getSliceWalletReplayableEntryPointHash({
        chainId,
        userOperation: operation
      })
      const executed =
        result.logs?.some((log) => {
          if (!isAddressEqual(log.address, entryPoint09Address)) return false
          try {
            const [topic, ...topics] = log.topics
            if (topic === undefined) return false
            const event = decodeEventLog({
              abi: entryPoint09Abi,
              data: log.data,
              topics: [topic, ...topics]
            })
            return (
              event.eventName === "UserOperationEvent" &&
              event.args.userOpHash === hash &&
              isAddressEqual(event.args.sender, account) &&
              event.args.nonce === operation.nonce &&
              event.args.success
            )
          } catch {
            return false
          }
        }) ?? false
      return { executed, included: true }
    }),
    state: read.decode({ chainId, returnData: answer.returnData })
  }
}

/**
 * Checks, before anything is sent, that operations kept for a chain bring
 * its security state to the reference's digest. Its nonce counters remain
 * this chain's own.
 *
 * Each of `slots` is one nonce the chain may take, in the order to run them,
 * with the operations kept for it, the most recently kept first: several
 * when the account signed that nonce more than once. What is kept is not
 * all what the chain misses: a change may have been signed and kept, and
 * never run anywhere. So no slot has to run. One simulation runs a choice of
 * slots, each from one of its operations on: EntryPoint takes the first that
 * validates there and refuses the rest, and a slot none of whose operations
 * validates is left out by the chain itself. The choices, in order:
 *
 * 1. the slots the reference is already past, which is what a chain that
 *    only lags misses;
 * 2. every slot;
 * 3. then, from a run that ends in another state: with the next operation
 *    of a slot that has one, the last such slot first, and without one of
 *    the slots that ran, the last first.
 *
 * At most `attempts` simulations.
 *
 * What a match proves: each operation returned validates on this chain
 * against the account's authority there (EntryPoint runs Kernel's own
 * validation, and so the signers'), and together they bring the chain to
 * the reference's validation state. What it doesn't: that these are the
 * very bytes the reference ran. Two operations the account signed for one
 * nonce that end in the same digest (one change at other fees; two changes
 * that differ only outside the digest) can't be told apart, and the first
 * that matches is returned.
 */
export const verifySliceWalletAccountChangeReplay = async ({
  account,
  attempts = sliceWalletAccountChangeReplayAttempts,
  chainId,
  client,
  creation,
  reference,
  scope,
  slots
}: {
  account: Address
  attempts?: number
  chainId: number
  client: SliceWalletPublicClient
  /** The account's creation, for a chain without its code: deployed first. */
  creation?: SliceWalletAccountCreation
  /** The state the chain must end in: an up-to-date chain's. */
  reference: Pick<SliceWalletAccountState, "digest" | "nonces">
  scope: SliceWalletAccountChangeScope
  slots: readonly (readonly SliceWalletReplayableUserOperation[])[]
}): Promise<
  | {
      operations: readonly SliceWalletReplayableUserOperation[]
      state: SliceWalletAccountState
      status: "verified"
    }
  | {
      /** Whether choices were left untried when the simulations ran out. */
      exhausted: boolean
      reason: string
      status: "unverified"
    }
> => {
  if (slots.length > sliceWalletAccountChangeReplayLimit)
    return {
      exhausted: false,
      reason: `The chain misses ${slots.length} changes, more than the ${sliceWalletAccountChangeReplayLimit} one sync replays.`,
      status: "unverified"
    }
  if (slots.some((candidates) => candidates.length === 0))
    return {
      exhausted: false,
      reason: "No operation is kept for a change the chain misses.",
      status: "unverified"
    }
  /** Per slot: the operation it is tried from, or -1 to leave it out. */
  type Choice = readonly number[]
  const queue: Choice[] = []
  const seen = new Set<string>()
  const add = (choice: Choice, first = false) => {
    // Nothing chosen is the chain as it stands: only an account that has to
    // be deployed first is checked that way.
    if (slots.length > 0 && choice.every((from) => from < 0)) return
    const id = choice.join(",")
    if (seen.has(id)) return
    seen.add(id)
    if (first) queue.unshift(choice)
    else queue.push(choice)
  }
  const past = slots.map(([operation]) => {
    if (operation === undefined) return false
    const { key, sequence } = splitKernelNonce(operation.nonce)
    return (reference.nonces.get(key) ?? 0n) > sequence
  })
  add(slots.map((_, slot) => (past[slot] ? 0 : -1)))
  add(slots.map(() => 0))
  let simulations = 0
  while (simulations < attempts) {
    const choice = queue.shift()
    if (choice === undefined) break
    simulations += 1
    // One operation of every chosen slot first; what room one simulation
    // has left goes to the operations kept after it, slot by slot.
    const chosen = choice.filter((from) => from >= 0).length
    let room = sliceWalletAccountChangeReplayLimit - chosen
    const run: {
      alternative: number
      operation: SliceWalletReplayableUserOperation
      slot: number
    }[] = []
    /** Per slot: the first operation this simulation did not reach. */
    const ends: number[] = []
    for (const [slot, from] of choice.entries()) {
      const candidates = slots[slot] ?? []
      if (from < 0) {
        ends.push(candidates.length)
        continue
      }
      const more = Math.min(candidates.length - from - 1, room)
      room -= more
      ends.push(from + 1 + more)
      for (
        let alternative = from;
        alternative <= from + more;
        alternative += 1
      ) {
        const operation = candidates[alternative]
        if (operation !== undefined) run.push({ alternative, operation, slot })
      }
    }
    const outcome = await simulateSliceWalletAccountChanges({
      account,
      chainId,
      client,
      ...(creation === undefined ? {} : { creation }),
      operations: run.map(({ operation }) => operation),
      scope
    })
    const included = run.filter(
      (_, index) => outcome.operations[index]?.included === true
    )
    if (outcome.state.digest === reference.digest)
      return {
        operations: included.map(({ operation }) => operation),
        state: outcome.state,
        status: "verified"
      }
    /** Per slot: the operation EntryPoint took, or -1 when it took none. */
    const took = slots.map(
      (_, slot) =>
        included.find((entry) => entry.slot === slot)?.alternative ?? -1
    )
    /** A slot's operations this simulation didn't reach, none of them taken. */
    const unreached = (slot: number) =>
      (choice[slot] ?? -1) >= 0 &&
      took[slot] === -1 &&
      (ends[slot] ?? 0) < (slots[slot]?.length ?? 0)
    // The same choice, on from where this simulation stopped.
    if (slots.some((_, slot) => unreached(slot)))
      add(
        choice.map((from, slot) =>
          unreached(slot) ? (ends[slot] ?? -1) : from
        ),
        true
      )
    /**
     * This choice with one slot changed. The slots before it run after the
     * same operations as they did here, so each keeps what it did: the
     * operation it took, or nothing. The slots after it start over: what
     * runs before them is no longer the same, and an operation EntryPoint
     * refused here (it was signed by a passkey the change before it adds)
     * may validate there.
     */
    const change = (slot: number, from: number) =>
      choice.map((start, index) =>
        index === slot
          ? from
          : index > slot
            ? start
            : (took[index] ?? -1) >= 0
              ? (took[index] ?? -1)
              : unreached(index)
                ? (ends[index] ?? -1)
                : -1
      )
    const ran = took.flatMap((alternative, slot) =>
      alternative >= 0 ? [slot] : []
    )
    // Another operation kept for a nonce before a nonce left out: the
    // account signing one nonce twice is likelier kept than a change that
    // never ran at a nonce the reference is past.
    for (const slot of ran.toReversed())
      if ((took[slot] ?? 0) + 1 < (slots[slot]?.length ?? 0))
        add(change(slot, (took[slot] ?? 0) + 1))
    for (const slot of ran.toReversed()) add(change(slot, -1))
  }
  return {
    exhausted: queue.length > 0,
    reason:
      queue.length > 0
        ? `No operation kept for the chain matched in ${attempts} simulations.`
        : "The operations kept for the chain don't bring it to the up-to-date chain's state.",
    status: "unverified"
  }
}
