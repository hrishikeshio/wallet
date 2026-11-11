import {
  type Address,
  decodeFunctionData,
  erc20Abi,
  type Hex,
  hexToBigInt,
  isAddress,
  isAddressEqual,
  isHex,
  multicall3Abi,
  size,
  sliceHex
} from "viem"
import { sliceWalletChainManifests } from "../protocol/chains"
import {
  decodeKernelStakerFactoryArgs,
  kernelFactoryAbi,
  predictKernelAddress
} from "../protocol/kernel"
import {
  sliceWalletEntryPoint,
  sliceWalletSimulationCaller,
  sliceWalletSimulationMulticall,
  sliceWalletSimulationStaticCallCode,
  sliceWalletSimulationStaticCallProxy,
  sliceWalletSimulationValidatorCode
} from "../protocol/server"
import {
  getSliceWalletSimulationBlockGasLimit,
  getSliceWalletSimulationOperationGas,
  getSliceWalletSimulationSnapshotGas,
  getSliceWalletSimulationValidatorAddresses,
  isSliceWalletSimulationOperationGasSupported,
  isSliceWalletSimulationSignature
} from "../simulationExecution"
import type { SliceWalletRpcValue as JsonRpcValue } from "../types/rpc"

type JsonRpcRecord = { readonly [key: string]: JsonRpcValue }
type BoundedTransaction = {
  readonly data: `0x${string}`
  readonly from: Address
  readonly gas: string
  readonly to: Address
}
type MulticallCall3 = {
  allowFailure: boolean
  callData: `0x${string}`
  target: Address
}

const isJsonRpcRecord = (
  value: JsonRpcValue | undefined
): value is JsonRpcRecord =>
  typeof value === "object" && value !== null && !Array.isArray(value)

const isCanonicalQuantity = (
  value: JsonRpcValue | undefined
): value is string =>
  typeof value === "string" && /^0x(?:0|[1-9a-f][0-9a-f]*)$/i.test(value)

const isBoundedTransaction = (
  value: JsonRpcValue | undefined
): value is BoundedTransaction => {
  if (!isJsonRpcRecord(value)) return false
  const gas = value.gas
  return (
    Object.keys(value).sort().join(",") === "data,from,gas,to" &&
    typeof value.data === "string" &&
    isHex(value.data, { strict: true }) &&
    value.data.length <= 524_290 &&
    typeof value.from === "string" &&
    isAddress(value.from) &&
    typeof value.to === "string" &&
    isAddress(value.to) &&
    typeof gas === "string" &&
    /^0x(?:0|[1-9a-f][0-9a-f]*)$/i.test(gas) &&
    BigInt(gas) > 0n
  )
}

/**
 * The phase limits a packed operation declares: its account's, and with a
 * paymaster the paymaster's. Null for paymaster data too short to hold them.
 */
const getPackedOperationGasLimits = ({
  accountGasLimits,
  paymasterAndData
}: {
  accountGasLimits: Hex
  paymasterAndData: Hex
}) => {
  if (paymasterAndData !== "0x" && size(paymasterAndData) < 52) return null
  return {
    callGasLimit: hexToBigInt(sliceHex(accountGasLimits, 16, 32)),
    verificationGasLimit: hexToBigInt(sliceHex(accountGasLimits, 0, 16)),
    ...(paymasterAndData === "0x"
      ? {}
      : {
          paymasterPostOpGasLimit: hexToBigInt(
            sliceHex(paymasterAndData, 36, 52)
          ),
          paymasterVerificationGasLimit: hexToBigInt(
            sliceHex(paymasterAndData, 20, 36)
          )
        })
  }
}

// Deployments a simulation may carry: a Slice Staker forwarding to its
// chain's KernelFactory. The payload names no chain, so any provisioned
// Staker is accepted; the account must still derive the sender.
const sliceStakerDeployments = Object.values(sliceWalletChainManifests).flatMap(
  ({ contracts }) =>
    contracts.sliceStaker.address === null
      ? []
      : [
          {
            factory: contracts.kernelFactory.address,
            implementation: contracts.kernelImplementation.address,
            rootValidator: contracts.webAuthnRootValidator.address,
            staker: contracts.sliceStaker.address
          }
        ]
)

const isCanonicalSliceWalletInitCode = (
  initCode: `0x${string}`,
  sender: Address
) => {
  if (initCode === "0x") return true
  if (initCode.length <= 42) return false
  const staker = sliceHex(initCode, 0, 20)
  const factoryData = sliceHex(initCode, 20)
  return sliceStakerDeployments.some((deployment) => {
    const kernelDeployment = decodeKernelStakerFactoryArgs({
      factory: staker,
      factoryData,
      staker: deployment.staker
    })
    if (
      kernelDeployment === null ||
      !isAddressEqual(kernelDeployment.factory, deployment.factory)
    ) {
      return false
    }
    try {
      const call = decodeFunctionData({
        abi: kernelFactoryAbi,
        data: kernelDeployment.factoryData
      })
      if (call.functionName !== "deploy") return false
      const [packages, nonce] = call.args
      const root = packages[0]
      return (
        nonce <= 31n &&
        root !== undefined &&
        root.moduleType === 1n &&
        root.internalData === "0x" &&
        isAddressEqual(root.module, deployment.rootValidator) &&
        isAddressEqual(
          predictKernelAddress({
            factory: deployment.factory,
            implementation: deployment.implementation,
            nonce,
            packages
          }),
          sender
        )
      )
    } catch {
      return false
    }
  })
}

const getExecTransactionAccount = (
  transaction: JsonRpcValue | undefined
): Address | null => {
  if (
    !isBoundedTransaction(transaction) ||
    !isAddressEqual(transaction.from, sliceWalletSimulationCaller) ||
    !isAddressEqual(transaction.to, sliceWalletEntryPoint.address)
  ) {
    return null
  }
  try {
    const decoded = decodeFunctionData({
      abi: sliceWalletEntryPoint.abi,
      data: transaction.data
    })
    if (
      decoded.functionName !== "handleOps" ||
      decoded.args[0].length !== 1 ||
      !isAddressEqual(decoded.args[1], sliceWalletSimulationCaller)
    ) {
      return null
    }
    const userOperation = decoded.args[0][0]
    if (
      userOperation === undefined ||
      !isSliceWalletSimulationSignature(
        userOperation.nonce,
        userOperation.signature
      )
    ) {
      return null
    }
    // Exactly the gas the operation's own limits give it, for limits a Slice
    // wallet signs.
    const limits = getPackedOperationGasLimits(userOperation)
    if (
      limits === null ||
      !isSliceWalletSimulationOperationGasSupported(limits) ||
      BigInt(transaction.gas) !==
        getSliceWalletSimulationOperationGas(limits, transaction.data)
    ) {
      return null
    }
    return isCanonicalSliceWalletInitCode(
      userOperation.initCode,
      userOperation.sender
    )
      ? userOperation.sender
      : null
  } catch {
    return null
  }
}

// The wallet package's snapshot plan reads at most 2 fixed values plus three
// reads per tracked token (balance, decimals, symbol) plus one per allowance,
// bounded by 64 tokens and 32 allowances.
const maximumSnapshotSubCalls = 240

// Snapshot reads are wrapped for the injected static-call forwarder:
// calldata = <32-byte left-padded inner target> ++ <original call data>.
const isWrappedStaticRead = (call: MulticallCall3, account: Address) => {
  if (
    Object.keys(call).sort().join(",") !== "allowFailure,callData,target" ||
    !isHex(call.callData, { strict: true }) ||
    call.callData.length < 70 ||
    !isAddressEqual(call.target, sliceWalletSimulationStaticCallProxy)
  ) {
    return false
  }
  const innerTarget = `0x${call.callData.slice(26, 66)}`
  if (!isAddress(innerTarget)) return false
  const read: { callData: `0x${string}` } = {
    callData: `0x${call.callData.slice(66)}`
  }
  try {
    const decoded = decodeFunctionData({
      abi: erc20Abi,
      data: read.callData
    })
    if (
      decoded.functionName === "balanceOf" &&
      isAddressEqual(decoded.args[0], account)
    ) {
      return true
    }
    if (
      decoded.functionName === "allowance" &&
      isAddressEqual(decoded.args[0], account)
    ) {
      return true
    }
    if (decoded.functionName === "decimals") return true
    if (decoded.functionName === "symbol") return true
    return false
  } catch {
    // Non-ERC-20 reads are only the two fixed required reads.
  }
  try {
    const multicallRead = decodeFunctionData({
      abi: multicall3Abi,
      data: read.callData
    })
    return (
      multicallRead.functionName === "getEthBalance" &&
      isAddressEqual(multicallRead.args[0], account) &&
      isAddressEqual(innerTarget, sliceWalletSimulationMulticall)
    )
  } catch {}
  try {
    const entryPointRead = decodeFunctionData({
      abi: sliceWalletEntryPoint.abi,
      data: read.callData
    })
    return (
      entryPointRead.functionName === "balanceOf" &&
      isAddressEqual(entryPointRead.args[0], account) &&
      isAddressEqual(innerTarget, sliceWalletEntryPoint.address)
    )
  } catch {
    return false
  }
}

const isSnapshotMulticallTransaction = (
  transaction: JsonRpcValue | undefined,
  account: Address
) => {
  if (
    !isBoundedTransaction(transaction) ||
    !isAddressEqual(transaction.from, sliceWalletSimulationCaller) ||
    !isAddressEqual(transaction.to, sliceWalletSimulationMulticall)
  ) {
    return false
  }
  try {
    const decoded = decodeFunctionData({
      abi: multicall3Abi,
      data: transaction.data
    })
    if (
      decoded.functionName !== "aggregate3" ||
      decoded.args[0].length < 2 ||
      decoded.args[0].length > maximumSnapshotSubCalls ||
      // Exactly the gas its reads are given.
      BigInt(transaction.gas) !==
        getSliceWalletSimulationSnapshotGas(
          transaction.data,
          decoded.args[0].length
        )
    ) {
      return false
    }
    const calls = decoded.args[0]
    return calls.every((call, index) => {
      if (index === 0) {
        if (call.allowFailure) return false
        if (!isAddressEqual(call.target, sliceWalletSimulationMulticall)) {
          return false
        }
        const read = decodeFunctionData({
          abi: multicall3Abi,
          data: call.callData
        })
        return (
          read.functionName === "getEthBalance" &&
          isAddressEqual(read.args[0], account)
        )
      }
      if (index === 1) {
        if (call.allowFailure) return false
        if (!isAddressEqual(call.target, sliceWalletEntryPoint.address)) {
          return false
        }
        const read = decodeFunctionData({
          abi: sliceWalletEntryPoint.abi,
          data: call.callData
        })
        return (
          read.functionName === "balanceOf" &&
          isAddressEqual(read.args[0], account)
        )
      }
      if (!call.allowFailure) return false
      return isWrappedStaticRead(call, account)
    })
  } catch {
    return false
  }
}

const hasExactKeys = (value: JsonRpcRecord, keys: string) =>
  Object.keys(value).sort().join(",") === keys

/**
 * Validates the single simulated block layouts the ceremony may request:
 * either one execution call, or baseline reads, execution, and after-reads as
 * sequential calls inside that one block so they share its number, timestamp,
 * and base fee.
 */
export const getWalletSimulationLayout = (
  block: JsonRpcRecord
): Address | null => {
  const keys = Object.keys(block).sort().join(",")
  if (
    keys !== "calls" &&
    keys !== "blockOverrides,calls" &&
    keys !== "calls,stateOverrides" &&
    keys !== "blockOverrides,calls,stateOverrides"
  ) {
    return null
  }
  if (!Array.isArray(block.calls)) return null
  const overrides = block.stateOverrides
  if (!isJsonRpcRecord(overrides)) return null
  const execution = block.calls.length === 1 ? block.calls[0] : block.calls[1]
  if (!isBoundedTransaction(execution)) return null
  let validationNonce: bigint
  try {
    const decodedExecution = decodeFunctionData({
      abi: sliceWalletEntryPoint.abi,
      data: execution.data
    })
    if (decodedExecution.functionName !== "handleOps") return null
    const userOperation = decodedExecution.args[0][0]
    if (userOperation === undefined) return null
    validationNonce = userOperation.nonce
  } catch {
    return null
  }
  let validatorAddresses: readonly Address[]
  try {
    validatorAddresses =
      getSliceWalletSimulationValidatorAddresses(validationNonce)
  } catch {
    return null
  }
  // Exactly the nonce-selected validation stubs and the static-call
  // forwarder may be injected, each pinned to its exact runtime code.
  const entries = Object.entries(overrides)
  if (entries.length !== validatorAddresses.length + 1) return null
  const matchesOverride = (
    address: string,
    override: JsonRpcValue | undefined,
    expectedAddress: Address,
    expectedCode: string
  ) =>
    isAddress(address) &&
    isAddressEqual(address, expectedAddress) &&
    isJsonRpcRecord(override) &&
    Object.keys(override).join(",") === "code" &&
    override.code === expectedCode
  const overridesMatch = entries.every(([address, override]) => {
    if (
      matchesOverride(
        address,
        override,
        sliceWalletSimulationStaticCallProxy,
        sliceWalletSimulationStaticCallCode
      )
    ) {
      return true
    }
    return validatorAddresses.some((expectedAddress) =>
      matchesOverride(
        address,
        override,
        expectedAddress,
        sliceWalletSimulationValidatorCode
      )
    )
  })
  if (
    !overridesMatch ||
    validatorAddresses.some(
      (expectedAddress) =>
        !entries.some(
          ([address]) =>
            isAddress(address) && isAddressEqual(address, expectedAddress)
        )
    ) ||
    !entries.some(
      ([address]) =>
        isAddress(address) &&
        isAddressEqual(address, sliceWalletSimulationStaticCallProxy)
    )
  ) {
    return null
  }
  const account = getSimulationLayoutAccount(block.calls)
  if (account === null) return null
  if ("blockOverrides" in block) {
    const blockOverrides = block.blockOverrides
    if (!isJsonRpcRecord(blockOverrides)) return null
    if (
      !(
        hasExactKeys(blockOverrides, "baseFeePerGas") ||
        hasExactKeys(blockOverrides, "baseFeePerGas,gasLimit")
      ) ||
      !isCanonicalQuantity(blockOverrides.baseFeePerGas)
    ) {
      return null
    }
    // A gas limit is exactly the room the block's calls ask for.
    const gasLimit = blockOverrides.gasLimit
    if (
      gasLimit !== undefined &&
      (!isCanonicalQuantity(gasLimit) ||
        BigInt(gasLimit) !==
          getSliceWalletSimulationBlockGasLimit(
            block.calls as readonly BoundedTransaction[]
          ))
    ) {
      return null
    }
  }
  return account
}

/** The account a block's calls simulate, once each call is the expected one. */
const getSimulationLayoutAccount = (
  calls: readonly JsonRpcValue[]
): Address | null => {
  if (calls.length === 1) return getExecTransactionAccount(calls[0])
  if (calls.length !== 3) return null
  const account = getExecTransactionAccount(calls[1])
  if (
    account === null ||
    !isSnapshotMulticallTransaction(calls[0], account) ||
    !isSnapshotMulticallTransaction(calls[2], account)
  ) {
    return null
  }
  return account
}
