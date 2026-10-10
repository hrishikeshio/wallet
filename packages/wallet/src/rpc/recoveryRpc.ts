import {
  decodeFunctionData,
  encodeFunctionData,
  getAbiItem,
  type Hex,
  isAddressEqual,
  isHex,
  parseTransaction,
  toEventSelector,
  toFunctionSelector
} from "viem"
import { entryPoint09Abi, entryPoint09Address } from "viem/account-abstraction"
import { sliceWalletChainManifests } from "../protocol/chains"
import { sliceWalletKernelAddresses } from "../protocol/constants"
import { kernelFactoryAbi } from "../protocol/kernel/abi"
import { kernelModuleType } from "../protocol/kernel/constants"
import type { SliceWalletRpcValue as JsonRpcValue } from "../types/rpc"

/** A recovery operation bundle is small; anything larger is not one. */
const maximumRawTransactionBytes = 64 * 1024
/** A Slice account's creation: its root and recovery, a few installs. */
const maximumDeployPackages = 8
const maximumDeployCallBytes = 8 * 1024
/** A payer submits one operation per transaction. */
const handleOpsCount = 1n
/** `depositTo(address)`: the selector and one word. */
const depositToCallBytes = 4 + 32

/**
 * The word at `offset` of an ABI-encoded call's arguments (after its
 * selector), read without decoding: null past the end.
 */
const readArgumentWord = (data: Hex, offset: bigint) => {
  if (offset < 0n || offset > BigInt(maximumRawTransactionBytes)) return null
  const start = 2 + 8 + Number(offset) * 2
  if (data.length < start + 64) return null
  return BigInt(`0x${data.slice(start, start + 64)}`)
}

/**
 * The length of the call's first argument when it is a dynamic array, read
 * from its head before anything is decoded: so an oversized array is refused
 * without decoding it.
 */
const readFirstArrayLength = (data: Hex) => {
  const offset = readArgumentWord(data, 0n)
  return offset === null ? null : readArgumentWord(data, offset)
}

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
export const isSliceWalletAccountDeployCall = (data: Hex) => {
  // Bounds first: the call's size and its packages count, from the head.
  if ((data.length - 2) / 2 > maximumDeployCallBytes) return false
  const packages = readFirstArrayLength(data)
  if (packages === null || packages < 1n || packages > maximumDeployPackages)
    return false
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
  // The size before anything reads the bytes.
  if (
    typeof serialized !== "string" ||
    serialized.length > 2 + maximumRawTransactionBytes * 2 ||
    !isHex(serialized, { strict: true })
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
  // Shape bounds before decoding: a deposit is exactly one word; a handleOps
  // carries exactly one operation.
  const selector = data.slice(0, 10).toLowerCase()
  if (selector === depositToSelector) {
    if ((data.length - 2) / 2 !== depositToCallBytes) return false
  } else if (selector === handleOpsSelector) {
    if (readFirstArrayLength(data) !== handleOpsCount) return false
  } else return false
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

const depositToSelector = toFunctionSelector(
  getAbiItem({ abi: entryPoint09Abi, name: "depositTo" })
).toLowerCase()
const handleOpsSelector = toFunctionSelector(
  getAbiItem({ abi: entryPoint09Abi, name: "handleOps" })
).toLowerCase()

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
/**
 * The widest block range one account's operations are read over: an
 * account's whole history is read window by window, each window's results
 * bounded by its span.
 */
export const sliceWalletRotationLogBlockSpan = 500_000n
const blockNumber = (value: JsonRpcValue | undefined) =>
  typeof value === "string" && /^0x(?:0|[1-9a-f][0-9a-f]{0,15})$/i.test(value)
    ? BigInt(value)
    : null
const isAddressString = (value: JsonRpcValue | undefined) =>
  typeof value === "string" && /^0x[0-9a-fA-F]{40}$/.test(value)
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
  // Shape bounds before anything else: known keys, one address, 2–4 topics.
  if (
    !Object.keys(input).every((key) => logFilterKeys.has(key)) ||
    !isAddressString(address) ||
    !Array.isArray(topics) ||
    topics.length < 2 ||
    topics.length > 4 ||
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
    const oneSender =
      first === null && isTopic(second) && noTopicsAfter(topics, 3)
    // One account's deployment: the sender is the second indexed topic.
    if (event === accountDeployedTopic) return oneSender
    // One account's operations, over a bounded window: an account's
    // operations aren't one, so the range is what bounds the result.
    if (event === userOperationEventTopic && oneSender) {
      const from = blockNumber(input.fromBlock)
      const to = blockNumber(input.toBlock)
      return (
        from !== null &&
        to !== null &&
        from <= to &&
        to - from < sliceWalletRotationLogBlockSpan
      )
    }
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
