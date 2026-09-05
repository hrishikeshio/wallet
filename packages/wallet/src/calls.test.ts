import { expect, test } from "bun:test"
import { zeroAddress } from "viem"
import { encodeKernelCalls } from "./kernel/execution"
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
test("a truncated execution cannot fall back to account administration", () => {
  expect(() =>
    decodeSliceWalletRootUserOperationCalls({
      account,
      callData: "0xe9ae5c5300"
    })
  ).toThrow("Malformed ERC-7579 execution wrapper")
})
