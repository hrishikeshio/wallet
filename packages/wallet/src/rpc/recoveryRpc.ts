import {
  decodeFunctionData,
  encodeFunctionData,
  getAbiItem,
  type Hex,
  isAddressEqual,
  isHex,
  parseTransaction,
  toEventSelector
} from "viem"
import { entryPoint09Abi, entryPoint09Address } from "viem/account-abstraction"
import { sliceWalletChainManifests } from "../protocol/chains"
import { sliceWalletKernelAddresses } from "../protocol/constants"
import type { SliceWalletRpcValue as JsonRpcValue } from "../types/rpc"

/** A recovery operation bundle is small; anything larger is not one. */
const maximumRawTransactionBytes = 64 * 1024

/**
 * Whether a signed transaction is one a recovery signer sends: to EntryPoint
 * 0.9, exactly a `depositTo` (funding the account's deposit) or a `handleOps`
 * without value. Contract creation, other targets, other calls, trailing
 * bytes, unsigned, chainless, blob and authorization-list transactions are
 * refused.
 */
export const isSliceWalletRecoveryRawTransaction = (serialized: string) => {
  if (
    !isHex(serialized, { strict: true }) ||
    (serialized.length - 2) / 2 > maximumRawTransactionBytes
  )
    return false
  let transaction: ReturnType<typeof parseTransaction>
  try {
    transaction = parseTransaction(serialized as Hex)
  } catch {
    return false
  }
  if (
    (transaction.type !== "legacy" &&
      transaction.type !== "eip2930" &&
      transaction.type !== "eip1559") ||
    transaction.chainId === undefined ||
    transaction.r === undefined ||
    transaction.s === undefined ||
    transaction.to === undefined ||
    transaction.to === null ||
    !isAddressEqual(transaction.to, entryPoint09Address)
  )
    return false
  const data = transaction.data ?? "0x"
  let call: ReturnType<typeof decodeFunctionData<typeof entryPoint09Abi>>
  try {
    call = decodeFunctionData({ abi: entryPoint09Abi, data })
  } catch {
    return false
  }
  if (call.functionName !== "depositTo" && call.functionName !== "handleOps")
    return false
  // The exact encoding: nothing appended to the call.
  if (
    encodeFunctionData({
      abi: entryPoint09Abi,
      args: call.args,
      functionName: call.functionName
    } as Parameters<typeof encodeFunctionData>[0]).toLowerCase() !==
    data.toLowerCase()
  )
    return false
  return call.functionName === "depositTo" || (transaction.value ?? 0n) === 0n
}

const timelockConfigUpdatedTopic = toEventSelector(
  "TimelockConfigUpdated(address,bytes32,uint256,uint256,address,uint256)"
)
const accountDeployedTopic = toEventSelector(
  getAbiItem({ abi: entryPoint09Abi, name: "AccountDeployed" })
)
const timelockPolicies = new Set(
  [
    sliceWalletKernelAddresses.timelockPolicy,
    ...Object.values(sliceWalletChainManifests).map(
      (manifest) => manifest.contracts.timelockPolicy?.address
    )
  ]
    .filter((address): address is `0x${string}` => address !== undefined)
    .map((address) => address.toLowerCase())
)
const logFilterKeys = new Set(["address", "fromBlock", "toBlock", "topics"])
const isTopic = (value: JsonRpcValue | undefined) =>
  typeof value === "string" && /^0x[0-9a-fA-F]{64}$/.test(value)
const isBlockTag = (value: JsonRpcValue | undefined) =>
  value === undefined ||
  value === "latest" ||
  value === "earliest" ||
  value === "safe" ||
  value === "finalized" ||
  (typeof value === "string" && /^0x(?:0|[1-9a-f][0-9a-f]*)$/i.test(value))

/**
 * Whether a log query is one that finds a recovery wallet's accounts: the
 * timelock policy's installs of one permission id, or the EntryPoint's
 * deployment of one account. Nothing broader.
 */
export const isSliceWalletRecoveryDiscoveryLogFilter = (
  filter: JsonRpcValue | undefined
) => {
  if (typeof filter !== "object" || filter === null || Array.isArray(filter))
    return false
  const input = filter as { readonly [key: string]: JsonRpcValue }
  const { address, topics } = input
  if (
    !Object.keys(input).every((key) => logFilterKeys.has(key)) ||
    typeof address !== "string" ||
    !isBlockTag(input.fromBlock) ||
    !isBlockTag(input.toBlock) ||
    !Array.isArray(topics) ||
    topics.length < 3 ||
    topics.length > 4 ||
    !topics.every((topic) => topic === null || isTopic(topic))
  )
    return false
  const [event, , subject] = topics
  if (timelockPolicies.has(address.toLowerCase()))
    // Installs of one permission id: the id is the second indexed topic.
    return event === timelockConfigUpdatedTopic && isTopic(subject)
  if (address.toLowerCase() === entryPoint09Address.toLowerCase())
    // One account's deployment: the sender is the second indexed topic.
    return event === accountDeployedTopic && isTopic(subject)
  return false
}
