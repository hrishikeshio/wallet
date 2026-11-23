import { describe, expect, test } from "bun:test"
import {
  type Address,
  concat,
  encodeAbiParameters,
  encodeFunctionData
} from "viem"
import { kernelAccountAbi } from "../../kernel/abi"
import { kernelBatchExecutionMode } from "../../kernel/constants"
import { kernelExecuteUserOpSelector } from "../../kernel/permission"
import {
  getSliceSmartAccountCalls,
  isSliceSmartAccountExecutionCallData
} from "./sliceSmartAccountCalls"

const store = "0x1111111111111111111111111111111111111111" as Address
const other = "0x2222222222222222222222222222222222222222" as Address
const execution = encodeFunctionData({
  abi: kernelAccountAbi,
  args: [
    kernelBatchExecutionMode,
    encodeAbiParameters(
      [
        {
          components: [
            { name: "to", type: "address" },
            { name: "value", type: "uint256" },
            { name: "data", type: "bytes" }
          ],
          type: "tuple[]"
        }
      ],
      [
        [
          { data: "0x12345678", to: store, value: 0n },
          { data: "0x", to: other, value: 0n }
        ]
      ]
    )
  ],
  functionName: "execute"
})
const hooked = concat([kernelExecuteUserOpSelector, execution])

describe("an operation's calls", () => {
  test("are the same behind executeUserOp, as a store-management key sends them", () => {
    const plain = getSliceSmartAccountCalls(execution)
    expect(plain).toHaveLength(2)
    expect(getSliceSmartAccountCalls(hooked)).toEqual(plain)
    expect(isSliceSmartAccountExecutionCallData(hooked)).toBe(true)
  })

  test("behind executeUserOp but not an execution, are none: it isn't taken for a call to the account", () => {
    const wrapped = concat(["0x8dd7712f", "0xdeadbeef"])
    expect(getSliceSmartAccountCalls(wrapped)).toBeNull()
    expect(isSliceSmartAccountExecutionCallData(wrapped)).toBe(true)
    // The selector with nothing behind it reads as no calls, not a failure.
    expect(getSliceSmartAccountCalls(kernelExecuteUserOpSelector)).toBeNull()
    expect(
      isSliceSmartAccountExecutionCallData(kernelExecuteUserOpSelector)
    ).toBe(true)
  })
})
