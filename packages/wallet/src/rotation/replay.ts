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
export { sliceWalletAccountChangeReplayLimit } from "../rpc/accountChangeRpc"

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
 * account's state read. Returns that state, or the first operation that
 * could not run.
 */
export const simulateSliceWalletAccountChanges = async ({
  account,
  chainId,
  client,
  creation,
  operations,
  requireSuccessfulExecution = false,
  scope
}: {
  account: Address
  chainId: number
  client: SliceWalletPublicClient
  creation?: SliceWalletAccountCreation
  operations: readonly SliceWalletReplayableUserOperation[]
  /** Pending changes have no reference digest: their execution events must also succeed. */
  requireSuccessfulExecution?: boolean
  scope: SliceWalletAccountChangeScope
}): Promise<
  | { failed: number; state?: never }
  | { failed: null; state: SliceWalletAccountState }
> => {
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
  const failed = results.findIndex(({ status }) => status !== "0x1")
  if (failed !== -1) {
    if (failed < offset)
      throw new Error(`The account's deployment fails on chain ${chainId}.`)
    if (failed === results.length - 1)
      throw new Error(`The account's state can't be read on chain ${chainId}.`)
    return { failed: failed - offset }
  }
  if (requireSuccessfulExecution) {
    for (const [index, operation] of operations.entries()) {
      const hash = getSliceWalletReplayableEntryPointHash({
        chainId,
        userOperation: operation
      })
      const included = results[index + offset]?.logs?.some((log) => {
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
      })
      if (!included) return { failed: index }
    }
  }
  const returnData = results.at(-1)?.returnData
  if (returnData === undefined)
    throw new Error(`Chain ${chainId} answered another simulation.`)
  return { failed: null, state: read.decode({ chainId, returnData }) }
}

/**
 * Checks, before anything is sent, that the operations kept for a chain's
 * changes align current security state: a validated prefix must reach the
 * reference digest. Its nonce counters remain this chain's own.
 *
 * Each of `slots` is one nonce the chain misses, in the order to run them,
 * with the operations kept for it: several when the account signed that
 * nonce more than once. They are tried in turn: an operation that can't
 * run (it doesn't validate there, or its nonce isn't next) gives way to the
 * next kept for its slot; a run that ends in another state changes the last
 * slot that has another. At most `attempts` simulations.
 *
 * What a match proves: each operation validates on this chain against the
 * account's authority there (EntryPoint runs Kernel's own validation, and
 * so the signers'), and together they bring the chain to the reference's
 * validation state. What it doesn't: that these are the very
 * bytes the reference ran. Two operations the account signed for one nonce
 * that end in the same digest (one change at other fees; two changes that
 * differ only outside the digest) can't be told apart, and the first that
 * matches is returned.
 *
 * `unverified` says whether any run got through every operation (`ran`):
 * then the kept operations are the account's and still lead elsewhere.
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
      exhausted: boolean
      ran: boolean
      reason: string
      status: "unverified"
    }
> => {
  if (slots.length > sliceWalletAccountChangeReplayLimit)
    return {
      exhausted: false,
      ran: false,
      reason: `The chain misses ${slots.length} changes, more than the ${sliceWalletAccountChangeReplayLimit} one sync replays.`,
      status: "unverified"
    }
  if (slots.some((candidates) => candidates.length === 0))
    return {
      exhausted: false,
      ran: false,
      reason: "No operation is kept for a change the chain misses.",
      status: "unverified"
    }
  const queue = [{ choice: slots.map(() => 0), length: slots.length }]
  const seen = new Set<string>()
  /** Preserve another branch when a shorter validated prefix is checked. */
  const advance = (choice: readonly number[], from: number) => {
    const next = [...choice]
    for (let slot = from; slot >= 0; slot -= 1) {
      if ((next[slot] ?? 0) + 1 < (slots[slot]?.length ?? 0)) {
        next[slot] = (next[slot] ?? 0) + 1
        next.fill(0, slot + 1)
        return next
      }
    }
    return null
  }
  let ran = false
  let simulations = 0
  while (simulations < attempts && queue.length > 0) {
    const branch = queue.shift()
    if (branch === undefined) break
    const { choice, length } = branch
    const id = `${length}:${choice.slice(0, length).join(",")}`
    if (seen.has(id)) continue
    seen.add(id)
    simulations += 1
    const operations = slots.slice(0, length).flatMap((candidates, slot) => {
      const operation = candidates[choice[slot] ?? 0]
      return operation === undefined ? [] : [operation]
    })
    const outcome = await simulateSliceWalletAccountChanges({
      account,
      chainId,
      client,
      ...(creation === undefined ? {} : { creation }),
      operations,
      scope
    })
    if (outcome.failed === null) {
      if (outcome.state.digest === reference.digest)
        return { operations, state: outcome.state, status: "verified" }
      ran = true
    }
    const from = outcome.failed ?? length - 1
    // Check the earlier prefix before spending the budget on a later nonce's
    // alternatives. Every returned prefix has its own complete simulation.
    if (from > 0) queue.push({ choice, length: from })
    const next = advance(choice, from)
    if (next !== null) queue.push({ choice: next, length })
  }
  return {
    exhausted: queue.length > 0,
    ran: queue.length > 0 ? false : ran,
    reason:
      queue.length > 0
        ? `No operation kept for the chain matched in ${attempts} simulations.`
        : ran
          ? "The operations kept for the chain leave it in another state than the up-to-date chain's."
          : "An operation kept for the chain can't run there.",
    status: "unverified"
  }
}
