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
import { kernelFactoryAbi } from "../protocol/kernel/abi"
import { kernelModuleType } from "../protocol/kernel/constants"
import type { SliceWalletRpcValue as JsonRpcValue } from "../types/rpc"

/** A recovery operation bundle is small; anything larger is not one. */
const maximumRawTransactionBytes = 64 * 1024

const kernelFactories = new Set(
  [
    sliceWalletKernelAddresses.factory,
    ...Object.values(sliceWalletChainManifests).map(
      (manifest) => manifest.contracts.kernelFactory?.address
    )
  ]
    .filter((address): address is `0x${string}` => address !== undefined)
    .map((address) => address.toLowerCase())
)
const rootValidators = new Set(
  [
    sliceWalletKernelAddresses.webAuthnRootValidator,
    ...Object.values(sliceWalletChainManifests).map(
      (manifest) => manifest.contracts.webAuthnRootValidator?.address
    )
  ]
    .filter((address): address is `0x${string}` => address !== undefined)
    .map((address) => address.toLowerCase())
)

/**
 * KernelFactory's `deploy` of a Slice account (its root the WebAuthn root
 * validator), exactly encoded: a payer deploys an account with its creation
 * before replaying its rotation log there.
 */
const isSliceWalletAccountDeployCall = (data: Hex) => {
  try {
    const call = decodeFunctionData({ abi: kernelFactoryAbi, data })
    if (call.functionName !== "deploy") return false
    const [packages] = call.args
    const root = packages[0]
    return (
      root !== undefined &&
      root.moduleType === kernelModuleType.validator &&
      root.internalData === "0x" &&
      rootValidators.has(root.module.toLowerCase()) &&
      encodeFunctionData({
        abi: kernelFactoryAbi,
        args: call.args,
        functionName: "deploy"
      }).toLowerCase() === data.toLowerCase()
    )
  } catch {
    return false
  }
}

/**
 * Whether a signed transaction is one a recovery signer sends: to EntryPoint
 * 0.9, exactly a `depositTo` (funding the account's deposit) or a `handleOps`
 * without value; or to Slice's KernelFactory, exactly a value-free `deploy`
 * of a Slice account. Contract creation, other targets, other calls,
 * trailing bytes, unsigned, chainless, blob and authorization-list
 * transactions are refused.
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
    transaction.to === null
  )
    return false
  const data = transaction.data ?? "0x"
  if (kernelFactories.has(transaction.to.toLowerCase()))
    return (
      (transaction.value ?? 0n) === 0n && isSliceWalletAccountDeployCall(data)
    )
  if (!isAddressEqual(transaction.to, entryPoint09Address)) return false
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
const userOperationEventTopic = toEventSelector(
  getAbiItem({ abi: entryPoint09Abi, name: "UserOperationEvent" })
)
const kernelDeployedTopic = toEventSelector("KernelDeployed(address)")
const guardianAddedTopic = toEventSelector(
  "GuardianAdded(address,address,uint24)"
)
const weightedEcdsaSigners = new Set(
  [
    sliceWalletKernelAddresses.weightedEcdsaSigner,
    ...Object.values(sliceWalletChainManifests).map(
      (manifest) => manifest.contracts.weightedEcdsaSigner?.address
    )
  ]
    .filter((address): address is `0x${string}` => address !== undefined)
    .map((address) => address.toLowerCase())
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
/** Topics after `count` are absent or null: nothing filtered there. */
const noTopicsAfter = (topics: readonly JsonRpcValue[], count: number) =>
  topics.slice(count).every((topic) => topic === null)

/**
 * Whether a log query is one recovery or a rotation log needs, about one
 * account or one permission alone:
 * - the timelock policy's installs of one permission id;
 * - the EntryPoint's deployment of one account;
 * - the EntryPoint's operations of one account (its rotation history), or
 *   one operation by its hash;
 * - KernelFactory's direct deployment of one account;
 * - WeightedECDSASigner's additions of one guardian.
 * Nothing broader.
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
    topics.length < 2 ||
    topics.length > 4 ||
    !topics.every((topic) => topic === null || isTopic(topic))
  )
    return false
  const [event, first, second] = topics
  const contract = address.toLowerCase()
  if (timelockPolicies.has(contract))
    // Installs of one permission id: the id is the second indexed topic.
    return (
      event === timelockConfigUpdatedTopic &&
      first === null &&
      isTopic(second) &&
      noTopicsAfter(topics, 3)
    )
  if (contract === entryPoint09Address.toLowerCase()) {
    // One account's deployment or operations: the sender is the second
    // indexed topic.
    if (event === accountDeployedTopic || event === userOperationEventTopic)
      if (first === null && isTopic(second) && noTopicsAfter(topics, 3))
        return true
    // One operation, by its hash.
    return (
      event === userOperationEventTopic &&
      isTopic(first) &&
      noTopicsAfter(topics, 2)
    )
  }
  if (kernelFactories.has(contract))
    // One account's direct deployment.
    return (
      event === kernelDeployedTopic &&
      isTopic(first) &&
      noTopicsAfter(topics, 2)
    )
  if (weightedEcdsaSigners.has(contract))
    // One guardian's additions: the guardian is the first indexed topic.
    return (
      event === guardianAddedTopic && isTopic(first) && noTopicsAfter(topics, 2)
    )
  return false
}
