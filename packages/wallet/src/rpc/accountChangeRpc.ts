import {
  type Address,
  decodeFunctionData,
  encodeFunctionData,
  type Hex,
  isAddress,
  isAddressEqual,
  isHex,
  multicall3Abi,
  toHex
} from "viem"
import { entryPoint09Abi, entryPoint09Address } from "viem/account-abstraction"
import { sliceWalletChainManifests } from "../protocol/chains"
import {
  sliceWalletKernelAddresses,
  sliceWalletSimulationCaller,
  sliceWalletSimulationMulticall
} from "../protocol/constants"
import { isAcceptedSliceRotationUserOperation } from "../protocol/execution/utils/sliceUserOperationPolicy"
import { assertSliceWalletAccountCreation } from "../rotation/creation"
import type { SliceWalletRpcValue as JsonRpcValue } from "../types/rpc"
import { isSliceWalletAccountDeployCall } from "./recoveryRpc"

type JsonRpcRecord = { readonly [key: string]: JsonRpcValue }

/** The most changes one replay simulation runs: what one sync replays. */
export const sliceWalletAccountChangeReplayLimit = 16

/**
 * The most views one state read makes. The call and its answer must fit one
 * request through Slice's RPC relay, alone and as the last call of a replay
 * simulation.
 */
export const sliceWalletAccountStateReadLimit = 192

/**
 * The balance a replay simulation gives the account (1,000 ETH), so an
 * operation's prefund never decides what the simulation shows: whether the
 * account can pay is the payer's question, when it sends.
 */
export const sliceWalletAccountChangeReplayBalance =
  "0x3635c9adc5dea00000" as const

/** The gas a replay simulation's deployment or operation call takes at most. */
export const sliceWalletAccountChangeReplayCallGas = 16_000_000n
/** The gas a replay simulation's state read takes at most. */
export const sliceWalletAccountChangeReplayReadGas = 10_000_000n

const isRecord = (value: JsonRpcValue | undefined): value is JsonRpcRecord =>
  typeof value === "object" && value !== null && !Array.isArray(value)

const hasKeys = (value: JsonRpcRecord, keys: string) =>
  Object.keys(value).sort().join(",") === keys

/** A call of the simulation: its data, sender, gas and target, nothing else. */
const readCall = (value: JsonRpcValue | undefined, maximumGas: bigint) => {
  if (
    !isRecord(value) ||
    !hasKeys(value, "data,from,gas,to") ||
    typeof value.data !== "string" ||
    !isHex(value.data, { strict: true }) ||
    typeof value.from !== "string" ||
    !isAddress(value.from) ||
    !isAddressEqual(value.from, sliceWalletSimulationCaller) ||
    typeof value.to !== "string" ||
    !isAddress(value.to) ||
    typeof value.gas !== "string" ||
    !/^0x[1-9a-f][0-9a-f]{0,7}$/i.test(value.gas) ||
    BigInt(value.gas) > maximumGas
  )
    return null
  return { data: value.data, to: value.to as Address }
}

const chainIds = Object.keys(sliceWalletChainManifests).map(Number)

/** KernelFactory's deployment of `account` itself, on some Slice chain. */
const isAccountDeployment = (
  call: { data: Hex; to: Address },
  account: Address
) =>
  isSliceWalletAccountDeployCall(call.data) &&
  chainIds.some((chainId) => {
    try {
      assertSliceWalletAccountCreation({
        account,
        chainId,
        creation: { account, factory: call.to, factoryData: call.data }
      })
      return true
    } catch {
      return false
    }
  })

/**
 * `handleOps` of one of `account`'s changes, alone: what Slice's bundler
 * relay admits as a replayable rotation, with no deployment and no
 * paymaster, exactly encoded.
 */
const isAccountChangeRun = (
  call: { data: Hex; to: Address },
  account: Address
) => {
  if (!isAddressEqual(call.to, entryPoint09Address)) return false
  try {
    const decoded = decodeFunctionData({
      abi: entryPoint09Abi,
      data: call.data
    })
    if (decoded.functionName !== "handleOps") return false
    const [operations, beneficiary] = decoded.args
    const [operation] = operations
    return (
      operations.length === 1 &&
      operation !== undefined &&
      isAddressEqual(beneficiary, sliceWalletSimulationCaller) &&
      isAddressEqual(operation.sender, account) &&
      operation.initCode === "0x" &&
      operation.paymasterAndData === "0x" &&
      encodeFunctionData({
        abi: entryPoint09Abi,
        args: decoded.args,
        functionName: "handleOps"
      }).toLowerCase() === call.data.toLowerCase() &&
      chainIds.some((chainId) =>
        isAcceptedSliceRotationUserOperation({
          chainId,
          userOperation: {
            callData: operation.callData,
            nonce: toHex(operation.nonce),
            sender: operation.sender
          }
        })
      )
    )
  } catch {
    return false
  }
}

/** The contracts an account's state is read from, besides the account. */
const stateTargets = [
  entryPoint09Address,
  sliceWalletKernelAddresses.webAuthnRootValidator,
  sliceWalletKernelAddresses.webAuthnSigner,
  sliceWalletKernelAddresses.weightedEcdsaSigner,
  sliceWalletKernelAddresses.timelockPolicy,
  sliceWalletKernelAddresses.callPolicy
] as const

/**
 * Multicall3's `aggregate3` of views on `account` and the modules that keep
 * its validation state: each allowed to fail, exactly encoded.
 */
const isAccountStateRead = (
  call: { data: Hex; to: Address },
  account: Address
) => {
  if (!isAddressEqual(call.to, sliceWalletSimulationMulticall)) return false
  try {
    const decoded = decodeFunctionData({
      abi: multicall3Abi,
      data: call.data
    })
    if (decoded.functionName !== "aggregate3") return false
    const [reads] = decoded.args
    return (
      reads.length > 0 &&
      reads.length <= sliceWalletAccountStateReadLimit &&
      reads.every(
        ({ allowFailure, target }) =>
          allowFailure &&
          (isAddressEqual(target, account) ||
            stateTargets.some((candidate) => isAddressEqual(candidate, target)))
      ) &&
      encodeFunctionData({
        abi: multicall3Abi,
        args: decoded.args,
        functionName: "aggregate3"
      }).toLowerCase() === call.data.toLowerCase()
    )
  } catch {
    return false
  }
}

/**
 * Whether a simulated block is the replay of one account's changes on a
 * chain that missed them, as an account change checks them before sending
 * any: in one block, KernelFactory's deployment of the account where it has
 * no code, then up to `sliceWalletAccountChangeReplayLimit` of its changes,
 * each alone in a `handleOps`, then one read of its state. A canonical
 * deployment followed by its state read also verifies an unchanged genesis.
 * Every call is from the simulation's caller and bounded in gas; the one override is the
 * account's own balance, at a fixed amount. Nothing else is simulated: no
 * other sender, no code or storage override, no other target.
 */
export const isSliceWalletAccountChangeReplayBlock = (block: JsonRpcRecord) => {
  if (
    !hasKeys(block, "calls,stateOverrides") ||
    !Array.isArray(block.calls) ||
    !isRecord(block.stateOverrides)
  )
    return false
  const [override, ...others] = Object.entries(block.stateOverrides)
  if (override === undefined || others.length > 0) return false
  const [account, balance] = override
  if (
    !isAddress(account) ||
    !isRecord(balance) ||
    !hasKeys(balance, "balance") ||
    balance.balance !== sliceWalletAccountChangeReplayBalance
  )
    return false
  const calls = block.calls
  if (
    calls.length < 2 ||
    calls.length > sliceWalletAccountChangeReplayLimit + 2
  )
    return false
  const state = readCall(calls.at(-1), sliceWalletAccountChangeReplayReadGas)
  if (state === null || !isAccountStateRead(state, account)) return false
  const runs = calls
    .slice(0, -1)
    .map((call) => readCall(call, sliceWalletAccountChangeReplayCallGas))
  const [first] = runs
  const deploys =
    first !== null &&
    first !== undefined &&
    !isAddressEqual(first.to, entryPoint09Address)
  const changes = deploys ? runs.slice(1) : runs
  return (
    (!deploys || (first !== null && isAccountDeployment(first, account))) &&
    (deploys || changes.length > 0) &&
    changes.length <= sliceWalletAccountChangeReplayLimit &&
    changes.every((call) => call !== null && isAccountChangeRun(call, account))
  )
}
