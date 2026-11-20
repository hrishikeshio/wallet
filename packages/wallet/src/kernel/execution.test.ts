import { describe, expect, test } from "bun:test"
import type { Address } from "viem"
import { unwrapKernelExecuteUserOp } from "../protocol/kernel"
import {
  decodeKernelCalls,
  encodeKernelCalls,
  encodeKernelHookedCalls
} from "./execution"

const calls = [
  {
    data: "0x1234" as const,
    to: "0x1111111111111111111111111111111111111111" as Address,
    value: 0n
  },
  {
    data: "0x" as const,
    to: "0x2222222222222222222222222222222222222222" as Address,
    value: 1n
  }
]

describe("a hooked permission's calls", () => {
  test("are the same execution behind executeUserOp, and decode the same", () => {
    const hooked = encodeKernelHookedCalls(calls)
    expect(unwrapKernelExecuteUserOp(hooked)).toBe(encodeKernelCalls(calls))
    expect(decodeKernelCalls(hooked)).toEqual(
      decodeKernelCalls(encodeKernelCalls(calls))
    )
  })
})
