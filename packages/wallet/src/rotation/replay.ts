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
import {
  encodeSliceWalletAccountStateRead,
  isSameSliceWalletAccountState
} from "./state"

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
 * missing changes are the ones the reference ran, by what they do: run in
 * order on the chain as it stands (`eth_simulateV1`), they must leave it
 * with the reference's sequences and digest.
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
 * sequences and validation state. What it doesn't: that these are the very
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
      status: "verified"
    }
  | { ran: boolean; reason: string; status: "unverified" }
> => {
  if (slots.length > sliceWalletAccountChangeReplayLimit)
    return {
      ran: false,
      reason: `The chain misses ${slots.length} changes, more than the ${sliceWalletAccountChangeReplayLimit} one sync replays.`,
      status: "unverified"
    }
  if (slots.some((candidates) => candidates.length === 0))
    return {
      ran: false,
      reason: "No operation is kept for a change the chain misses.",
      status: "unverified"
    }
  const choice = slots.map(() => 0)
  /** The next combination: another operation at `from`, or before it. */
  const advance = (from: number) => {
    for (let slot = from; slot >= 0; slot -= 1) {
      if ((choice[slot] ?? 0) + 1 < (slots[slot]?.length ?? 0)) {
        choice[slot] = (choice[slot] ?? 0) + 1
        choice.fill(0, slot + 1)
        return true
      }
    }
    return false
  }
  let ran = false
  for (let attempt = 0; attempt < attempts; attempt += 1) {
    const operations = slots.flatMap((candidates, slot) => {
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
      if (isSameSliceWalletAccountState(outcome.state, reference))
        return { operations, status: "verified" }
      ran = true
    }
    if (!advance(outcome.failed ?? slots.length - 1))
      return {
        ran,
        reason: ran
          ? "The operations kept for the chain leave it in another state than the up-to-date chain's."
          : "An operation kept for the chain can't run there.",
        status: "unverified"
      }
  }
  return {
    ran: false,
    reason: `No operation kept for the chain matched in ${attempts} simulations.`,
    status: "unverified"
  }
}
