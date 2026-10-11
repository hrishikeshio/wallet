import {
  decodeFunctionData,
  encodeFunctionData,
  getAbiItem,
  type Hex,
  isAddressEqual,
  isHex,
  parseTransaction,
  toFunctionSelector
} from "viem"
import { entryPoint09Abi, entryPoint09Address } from "viem/account-abstraction"
import { sliceWalletChainManifests } from "../protocol/chains"
import { sliceWalletKernelAddresses } from "../protocol/constants"
import { kernelFactoryAbi } from "../protocol/kernel/abi"
import { kernelModuleType } from "../protocol/kernel/constants"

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
 * before applying signed changes there.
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
