import type { Address, Hex } from "viem"
import { getSliceWalletRecoveryNonceKey } from "../recovery"
import { encodeSliceWalletAccountStateRead } from "../rotation/state"
import type { SliceWalletPublicClient } from "../types/account"
import type {
  SliceWalletRelaySimulation,
  SliceWalletRelayStep,
  SliceWalletRelayTransaction,
  SliceWalletUserOperationEvent
} from "../types/relay"
import type {
  SliceWalletAccountChangeScope,
  SliceWalletAccountState
} from "../types/rotation"
import { readSliceWalletUserOperationEvents } from "./batch"
import { sliceWalletRelayLimits } from "./limits"
import {
  readSliceWalletRelaySimulatedGas,
  simulateSliceWalletRelayCalls
} from "./simulateCalls"

/**
 * Whether the account's state, read after a plan's transactions, and a
 * step's own `UserOperationEvent` show what the step is for. A transaction
 * that succeeds proves nothing by itself: `handleOps` succeeds when an
 * operation validates and its calls revert, the signer's nonce is spent and
 * nothing changed.
 *
 * - a deployment: the account has code;
 * - a change or a copy: its `UserOperationEvent` says its calls ran
 *   (`event`): a copy's end with the markers of the target it sets, so
 *   they ran whole; what a change's calls change is the account's to pay
 *   for;
 * - a stop: the request's key stands exactly two higher than in `before`,
 *   the account's state read just before the stop's transaction. Wherever
 *   it stood, both of the request's nonces are then behind it.
 *
 * Every other step shows no effect, so it is never sent.
 */
export const showsSliceWalletRelayEffect = ({
  before = null,
  event = null,
  state,
  step
}: {
  /** The state just before the step's transaction: a stop's is judged by it. */
  before?: SliceWalletAccountState | null
  /** The step's `UserOperationEvent`, where its transaction emitted one. */
  event?: SliceWalletUserOperationEvent | null
  state: SliceWalletAccountState
  step: SliceWalletRelayStep
}) => {
  if (step.kind === "deploy") return state.deployed
  if (step.kind !== "operation") return false
  const { operation } = step
  if (operation.kind === "change" || operation.kind === "copy")
    return event?.success === true
  if (operation.kind === "stop") {
    if (before === null) return false
    const key = getSliceWalletRecoveryNonceKey(operation.request)
    const stood = before.nonces.get(key)
    const stands = state.nonces.get(key)
    return stood !== undefined && stands !== undefined && stands === stood + 2n
  }
  // No other kind's effect is known, so none is shown.
  return false
}

/**
 * Runs a chain's plan on the chain as it stands, without sending anything:
 * one `eth_simulateV1` at the chain's head (`simulateSliceWalletRelayCalls`),
 * every call from the relayer's own account (`sender`: EntryPoint takes
 * `handleOps` from no contract), with the gas each transaction executes
 * with at most, and the account's state read after them, and before a
 * stop, for where it found the request's key.
 *
 * It answers `ok` only when every call succeeds and each step shows its
 * effect (`showsSliceWalletRelayEffect`), with the gas each transaction
 * used and the last operation's `UserOperationEvent`: the chain's own
 * change where the plan has one.
 * Nothing of the chain is overridden: a change the account pays for takes
 * its prefund from the account's own balance and deposit.
 *
 * It throws when the chain's answer is not this simulation's (another
 * number of calls, a state read that fails): nothing is sent on a chain
 * that cannot be simulated.
 */
export const simulateSliceWalletRelay = async ({
  account,
  chainId,
  client,
  scope,
  sender,
  steps,
  transactions
}: {
  account: Address
  chainId: number
  client: SliceWalletPublicClient
  /** The scope the chain was read through (`getSliceWalletRelayScope`). */
  scope: SliceWalletAccountChangeScope
  /** The relayer's own account on this chain. */
  sender: Address
  steps: readonly SliceWalletRelayStep[]
  /** The steps' transactions (`buildSliceWalletRelayTransactions`). */
  transactions: readonly SliceWalletRelayTransaction[]
}): Promise<SliceWalletRelaySimulation> => {
  if (
    steps.length === 0 ||
    steps.length !== transactions.length ||
    steps.some((step, index) => step.kind !== transactions[index]?.kind)
  )
    throw new Error("A simulation takes each step with its transaction.")
  const read = encodeSliceWalletAccountStateRead({ account, scope })
  const call = (to: Address, data: Hex, gas: bigint) => ({
    data,
    from: sender,
    gas,
    to
  })
  const readCall = call(read.to, read.data, sliceWalletRelayLimits.readGas)
  // A stop's effect is a difference: the state is read before it too.
  const stopAt = steps.findIndex(
    (step) => step.kind === "operation" && step.operation.kind === "stop"
  )
  const calls = transactions.flatMap(({ data, gas, to }, index) => [
    ...(index === stopAt ? [readCall] : []),
    call(to, data, gas)
  ])
  calls.push(readCall)
  /** Where each transaction's answer is, among the calls. */
  const answerAt = (index: number) =>
    stopAt >= 0 && index >= stopAt ? index + 1 : index

  const results = await simulateSliceWalletRelayCalls({
    calls,
    chainId,
    client
  })

  const gasUsed: bigint[] = []
  for (const index of transactions.keys()) {
    const result = results[answerAt(index)]
    if (result?.status !== "0x1")
      return { failed: index, ok: false, reason: "call_failed" }
    gasUsed.push(readSliceWalletRelaySimulatedGas(chainId, result))
  }
  const stateAt = (index: number) => {
    const answer = results[index]
    if (answer?.status !== "0x1" || answer.returnData === undefined)
      throw new Error(`The account's state can't be read on chain ${chainId}.`)
    return read.decode({ chainId, returnData: answer.returnData })
  }
  const state = stateAt(calls.length - 1)
  const before = stopAt >= 0 ? stateAt(stopAt) : null
  /** Each operation's own event, from its own transaction's logs. */
  const events = transactions.map((transaction, index) =>
    transaction.kind !== "operation"
      ? null
      : (readSliceWalletUserOperationEvents(
          results[answerAt(index)]?.logs ?? []
        ).find(
          ({ userOperationHash }) =>
            userOperationHash.toLowerCase() ===
            transaction.subject.toLowerCase()
        ) ?? null)
  )
  for (const [index, step] of steps.entries())
    if (
      !showsSliceWalletRelayEffect({
        before,
        event: events[index] ?? null,
        state,
        step
      })
    )
      return { failed: index, ok: false, reason: "effect_missing" }
  return {
    gasUsed,
    ok: true,
    operation: events.findLast((event) => event !== null) ?? null,
    state
  }
}
