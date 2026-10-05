import { describe, expect, it } from "bun:test"
import { HttpRequestError, RpcRequestError } from "viem"
import {
  sliceBundlerRetryDataCode,
  sliceBundlerRetryRpcCode
} from "../../protocol/execution"
import {
  getSliceBundlerRetryReason,
  isSliceBundlerAdmissionRejection
} from "./bundlerRejection"

const rpcError = (code: number, data?: unknown) =>
  new RpcRequestError({
    body: {},
    error: { code, data, message: "rejected" },
    url: "https://bundler.example"
  })
const feeFloor = {
  code: sliceBundlerRetryDataCode,
  provider: "alto-v2",
  reason: "fee_floor",
  version: "1"
}

describe("Slice bundler rejection classification", () => {
  it("treats ERC-7769 admission errors as provable refusals", () => {
    expect(isSliceBundlerAdmissionRejection(rpcError(-32602))).toBe(true)
    expect(isSliceBundlerAdmissionRejection(rpcError(-32507))).toBe(true)
  })

  it("keeps server and transport failures unknown", () => {
    expect(isSliceBundlerAdmissionRejection(rpcError(-32603))).toBe(false)
    expect(isSliceBundlerAdmissionRejection(rpcError(-32506))).toBe(false)
    expect(
      isSliceBundlerAdmissionRejection(
        new HttpRequestError({ url: "https://bundler.example" })
      )
    ).toBe(false)
    expect(isSliceBundlerAdmissionRejection(new Error("offline"))).toBe(false)
  })

  it("accepts only the pinned Slice fee-admission marker", () => {
    const marked = rpcError(sliceBundlerRetryRpcCode, feeFloor)
    expect(getSliceBundlerRetryReason(marked)).toBe("fee_floor")
    expect(isSliceBundlerAdmissionRejection(marked)).toBe(true)
    const unpinned = rpcError(sliceBundlerRetryRpcCode, {
      ...feeFloor,
      version: "2"
    })
    expect(getSliceBundlerRetryReason(unpinned)).toBeNull()
    expect(isSliceBundlerAdmissionRejection(unpinned)).toBe(false)
  })
})
