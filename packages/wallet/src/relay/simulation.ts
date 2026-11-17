import { type Address, type Hex, toHex } from "viem"
import {
  getSliceWalletAccountTargetAuthority,
  getSliceWalletAccountTargetMarkers
} from "../accountTarget"
import { hashSliceWalletAccountTarget } from "../protocol/accountTarget"
import type { SliceWalletAccountTargetRow } from "../protocol/index"
import { getSliceWalletRecoveryNonceKey } from "../recovery"
import { encodeSliceWalletAccountStateRead } from "../rotation/state"
import type { SliceWalletPublicClient } from "../types/account"
import type {
  SliceWalletRelayCreation,
  SliceWalletRelaySimulation,
  SliceWalletRelayStep,
  SliceWalletRelayTransaction
} from "../types/relay"
import type {
  SliceWalletAccountChangeScope,
  SliceWalletAccountState
} from "../types/rotation"
import { readSliceWalletUserOperationEvents } from "./batch"
import { sliceWalletRelayLimits } from "./limits"
import { holdsSliceWalletRelayTarget } from "./plan"

type SimulatedCall = {
  gasUsed?: unknown
  logs?: readonly { address: Address; data: Hex; topics: readonly Hex[] }[]
  returnData?: Hex
  status?: Hex
}

/**
 * Whether the account's state, read after a step's transaction, shows what
 * the step is for. A transaction that succeeds proves nothing by itself:
 * `handleOps` succeeds when an operation validates and its calls revert,
 * the signer's nonce is spent and nothing changed.
 *
 * - a deployment: the account has code;
 * - an installation: the chain holds that passkey as a device;
 * - a target operation: the chain is in line with the stored target, its
 *   state showing every field applied (`holdsSliceWalletRelayTarget`), and
 *   carries both of its markers under a floor of 0. The markers say the
 *   operation's batch ran, which ends with them; they never say the chain
 *   is in line;
 * - a stop: the request's key stands exactly two higher than in `before`,
 *   the account's state read just before the stop's transaction. Wherever
 *   it stood, both of the request's nonces are then behind it;
 * - a change the account pays for: its `UserOperationEvent` says its calls
 *   ran (`ran`). What they change is the account's to pay for.
 *
 * Every other step shows no effect, so it is never sent.
 */
export const showsSliceWalletRelayEffect = ({
  account,
  before = null,
  creation,
  idOrigin,
  ran = false,
  row,
  state,
  step
}: {
  account: Address
  /** The state just before the step's transaction: a stop's is judged by it. */
  before?: SliceWalletAccountState | null
  creation: SliceWalletRelayCreation | null
  idOrigin: string
  /** For a change: whether its `UserOperationEvent` reported success. */
  ran?: boolean
  row: SliceWalletAccountTargetRow | null
  state: SliceWalletAccountState
  step: SliceWalletRelayStep
}) => {
  if (step.kind === "deploy") return state.deployed
  if (step.kind === "install")
    return (
      getSliceWalletAccountTargetAuthority({
        account,
        // Read only where the account has no code: never after a step.
        creationRoot: creation?.root ?? step.credential,
        credential: step.credential,
        idOrigin,
        state
      }) === "device"
    )
  if (step.kind !== "operation") return false
  const { operation } = step
  if (operation.kind === "change") return ran
  if (operation.kind === "target") {
    if (row === null) return false
    const markers = getSliceWalletAccountTargetMarkers({
      state,
      targetHash: hashSliceWalletAccountTarget(row.target)
    })
    return (
      // Its batch ran: the markers that end it stand, under a floor of 0.
      markers.floor === 0n &&
      markers.version === BigInt(row.target.version) &&
      markers.holdsTarget === true &&
      // And the chain is in line, which only its state says.
      holdsSliceWalletRelayTarget({ creation, state, target: row.target })
    )
  }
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
 * one `eth_simulateV1` at the chain's head, every call from the relayer's
 * own account (`sender`: EntryPoint takes `handleOps` from no contract),
 * with the gas each transaction is capped at, and the account's state read
 * after them. The state is read twice when an operation follows other
 * steps, or is a stop: before it, for the steps before it and for where
 * the stop found the request's key, and at the end.
 *
 * It answers `ok` only when every call succeeds and the state read after
 * each step shows that step's effect (`showsSliceWalletRelayEffect`), with
 * the gas each transaction used and the operation's `UserOperationEvent`.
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
  creation,
  idOrigin,
  row,
  scope,
  sender,
  steps,
  transactions
}: {
  account: Address
  chainId: number
  client: SliceWalletPublicClient
  creation: SliceWalletRelayCreation | null
  idOrigin: string
  row: SliceWalletAccountTargetRow | null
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
    gas: toHex(gas),
    to
  })
  const readCall = call(read.to, read.data, sliceWalletRelayLimits.readGas)
  // The state before an operation that follows other steps, and before a
  // stop: its effect is a difference.
  const operationAt = steps.findIndex(({ kind }) => kind === "operation")
  const operationStep = steps[operationAt]
  const readsBefore =
    operationAt > 0 ||
    (operationStep?.kind === "operation" &&
      operationStep.operation.kind === "stop")
  const calls = transactions.flatMap(({ data, gas, to }, index) => [
    ...(readsBefore && index === operationAt ? [readCall] : []),
    call(to, data, gas)
  ])
  calls.push(readCall)
  /** Where each transaction's answer is, among the calls. */
  const answerAt = (index: number) =>
    readsBefore && index >= operationAt ? index + 1 : index

  const request = client.request as (parameters: {
    method: "eth_simulateV1"
    params: readonly unknown[]
  }) => Promise<unknown>
  const blocks = (await request({
    method: "eth_simulateV1",
    params: [{ blockStateCalls: [{ calls }], validation: false }, "latest"]
  })) as readonly { calls?: readonly SimulatedCall[] }[] | null
  const results = blocks?.[0]?.calls
  if (blocks?.length !== 1 || results?.length !== calls.length)
    throw new Error(`Chain ${chainId} answered another simulation.`)

  const gasUsed: bigint[] = []
  for (const index of transactions.keys()) {
    const result = results[answerAt(index)]
    if (result?.status !== "0x1")
      return { failed: index, ok: false, reason: "call_failed" }
    if (
      typeof result.gasUsed !== "string" ||
      !/^0x[0-9a-f]+$/i.test(result.gasUsed)
    )
      throw new Error(`Chain ${chainId} answered a call without its gas.`)
    gasUsed.push(BigInt(result.gasUsed))
  }
  const stateAt = (index: number) => {
    const answer = results[index]
    if (answer?.status !== "0x1" || answer.returnData === undefined)
      throw new Error(`The account's state can't be read on chain ${chainId}.`)
    return read.decode({ chainId, returnData: answer.returnData })
  }
  const state = stateAt(calls.length - 1)
  const before = readsBefore ? stateAt(operationAt) : state
  const operationTransaction = transactions[operationAt]
  const operation =
    operationTransaction === undefined
      ? null
      : (readSliceWalletUserOperationEvents(
          results[answerAt(operationAt)]?.logs ?? []
        ).find(
          ({ userOperationHash }) =>
            userOperationHash.toLowerCase() ===
            operationTransaction.subject.toLowerCase()
        ) ?? null)
  for (const [index, step] of steps.entries())
    if (
      !showsSliceWalletRelayEffect({
        account,
        before: readsBefore ? before : null,
        creation,
        idOrigin,
        ran: operation?.success === true,
        row,
        state: step.kind === "operation" ? state : before,
        step
      })
    )
      return { failed: index, ok: false, reason: "effect_missing" }
  return { gasUsed, ok: true, operation, state }
}
