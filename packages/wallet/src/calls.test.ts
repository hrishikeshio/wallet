import { expect, spyOn, test } from "bun:test"
import * as viem from "viem"
import { zeroAddress } from "viem"
import { encodeKernelCalls, encodeKernelHookedCalls } from "./kernel/execution"
import { SliceWalletOperationValidationError } from "./protocol"
import {
  decodeErc7579WalletCalls,
  decodeSliceWalletRootUserOperationCalls
} from "./protocol/calls"
import { buildRecoveryNoOpCallData } from "./recovery"

const account = "0x1111111111111111111111111111111111111111"
test("the real recovery no-op survives root ceremony decoding", () => {
  const callData = buildRecoveryNoOpCallData()
  expect(
    decodeSliceWalletRootUserOperationCalls({ account, callData })
  ).toEqual([{ to: zeroAddress, value: 0n, data: "0x" }])
})
test("single execution preserves native value with empty and nonempty calldata", () => {
  for (const data of ["0x", "0xab", "0x12345678"] as const) {
    expect(
      decodeErc7579WalletCalls(
        encodeKernelCalls([{ to: account, value: 42n, data }])
      )
    ).toEqual([{ to: account, value: 42n, data }])
  }
})
test("a store-management key's calls behind executeUserOp decode as the execution Kernel runs", () => {
  const calls = [
    { to: account, value: 0n, data: "0x12345678" },
    { to: zeroAddress, value: 1n, data: "0x" }
  ] as const
  expect(decodeErc7579WalletCalls(encodeKernelHookedCalls(calls))).toEqual(
    decodeErc7579WalletCalls(encodeKernelCalls(calls))
  )
  expect(
    decodeSliceWalletRootUserOperationCalls({
      account,
      callData: encodeKernelHookedCalls(calls)
    })
  ).toEqual(decodeErc7579WalletCalls(encodeKernelCalls(calls)))
})

test("a truncated execution behind executeUserOp cannot fall back to account administration either", () => {
  expect(() =>
    decodeSliceWalletRootUserOperationCalls({
      account,
      callData: "0x8dd7712fe9ae5c5300"
    })
  ).toThrow("Malformed ERC-7579 execution wrapper")
})

test("a truncated execution cannot fall back to account administration", () => {
  const decode = () =>
    decodeSliceWalletRootUserOperationCalls({
      account,
      callData: "0xe9ae5c5300"
    })
  expect(decode).toThrow(SliceWalletOperationValidationError)
  expect(decode).toThrow("Malformed ERC-7579 execution wrapper")
})

test("unexpected decoder faults are rethrown instead of becoming account administration", () => {
  const failure = new Error("unexpected decoder failure")
  const decode = spyOn(viem, "decodeFunctionData").mockImplementationOnce(
    () => {
      throw failure
    }
  )
  try {
    expect(() =>
      decodeSliceWalletRootUserOperationCalls({
        account,
        callData: "0x12345678"
      })
    ).toThrow(failure)
    expect(decode).toHaveBeenCalledTimes(1)
  } finally {
    decode.mockRestore()
  }
})

test("non-execute account administration still uses the direct root call", () => {
  expect(
    decodeSliceWalletRootUserOperationCalls({ account, callData: "0x12345678" })
  ).toEqual([{ to: account, data: "0x12345678", value: 0n }])
})
