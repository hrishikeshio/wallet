import {
  type Address,
  BaseError,
  decodeAbiParameters,
  decodeFunctionData,
  encodeAbiParameters,
  type Hex,
  hexToBigInt,
  isAddress,
  keccak256,
  sliceHex,
  toFunctionSelector
} from "viem"
import { unwrapKernelExecuteUserOp } from "./kernel/permission"
import { SliceWalletOperationValidationError } from "./operationValidationError"
import type { WalletCall } from "./types/policy"

const erc7579ExecutionAbi = [
  {
    inputs: [
      { name: "execMode", type: "bytes32" },
      { name: "executionCalldata", type: "bytes" }
    ],
    name: "execute",
    outputs: [],
    stateMutability: "payable",
    type: "function"
  }
] as const
const erc7579ExecuteSelector = toFunctionSelector(erc7579ExecutionAbi[0])

const erc7579BatchParameters = [
  {
    components: [
      { name: "target", type: "address" },
      { name: "value", type: "uint256" },
      { name: "callData", type: "bytes" }
    ],
    name: "executions",
    type: "tuple[]"
  }
] as const

const walletCallsHashParameters = [
  {
    components: [
      { name: "target", type: "address" },
      { name: "value", type: "uint256" },
      { name: "callData", type: "bytes" }
    ],
    name: "calls",
    type: "tuple[]"
  }
] as const

export const getSliceWalletCallsHash = (calls: readonly WalletCall[]) =>
  keccak256(
    encodeAbiParameters(walletCallsHashParameters, [
      calls.map((call) => ({
        callData: call.data ?? "0x",
        target: call.to,
        value: call.value ?? 0n
      }))
    ])
  )

const singleCallMode =
  "0x0000000000000000000000000000000000000000000000000000000000000000"
const batchCallMode =
  "0x0100000000000000000000000000000000000000000000000000000000000000"

/**
 * The calls an ERC-7579 `execute` runs, behind Kernel's `executeUserOp` too:
 * a store-management key, whose permission carries a scoped hook, sends its
 * execution behind it, and Kernel runs exactly that execution.
 */
export const decodeErc7579WalletCalls = (
  callData: Hex
): readonly WalletCall[] => {
  const [mode, executionCalldata] = decodeFunctionData({
    abi: erc7579ExecutionAbi,
    data: unwrapKernelExecuteUserOp(callData)
  }).args

  if (mode.toLowerCase() === singleCallMode) {
    if (executionCalldata.length < 106) {
      throw new SliceWalletOperationValidationError(
        "Malformed ERC-7579 single execution."
      )
    }
    const target = sliceHex(executionCalldata, 0, 20)
    if (!isAddress(target))
      throw new SliceWalletOperationValidationError(
        "Malformed ERC-7579 target."
      )
    return [
      {
        // A native transfer or recovery no-op has exactly the 52-byte header.
        data:
          executionCalldata.length === 106
            ? "0x"
            : sliceHex(executionCalldata, 52),
        to: target,
        value: hexToBigInt(sliceHex(executionCalldata, 20, 52))
      }
    ]
  }
  if (mode.toLowerCase() === batchCallMode) {
    const [executions] = decodeAbiParameters(
      erc7579BatchParameters,
      executionCalldata
    )
    if (executions.length === 0)
      throw new SliceWalletOperationValidationError("ERC-7579 batch is empty.")
    return executions.map((execution) => ({
      data: execution.callData,
      to: execution.target,
      value: execution.value
    }))
  }

  throw new SliceWalletOperationValidationError(
    "Delegated execution mode must be CALL."
  )
}

export const decodeSliceWalletRootUserOperationCalls = ({
  account,
  callData
}: {
  account: Address
  callData: Hex
}): readonly WalletCall[] => {
  try {
    return decodeErc7579WalletCalls(callData)
  } catch (error) {
    if (
      !(error instanceof BaseError) &&
      !(error instanceof SliceWalletOperationValidationError)
    )
      throw error
    if (
      unwrapKernelExecuteUserOp(callData)
        .toLowerCase()
        .startsWith(erc7579ExecuteSelector)
    ) {
      throw new SliceWalletOperationValidationError(
        "Malformed ERC-7579 execution wrapper."
      )
    }
    // Kernel root validation executes account-administration calldata as a
    // direct self-call instead of wrapping it in ERC-7579 execute; behind
    // `executeUserOp`, Kernel runs what follows its selector.
    return [
      { data: unwrapKernelExecuteUserOp(callData), to: account, value: 0n }
    ]
  }
}
