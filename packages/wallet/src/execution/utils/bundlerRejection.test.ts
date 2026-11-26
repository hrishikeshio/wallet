import { describe, expect, it } from "bun:test"
import { HttpRequestError, RpcRequestError } from "viem"
import {
  sliceBundlerRetryDataCode,
  sliceBundlerRetryRpcCode
} from "../../protocol/execution"
import {
  getSliceBundlerAdmissionRejectionReason,
  getSliceBundlerRetryReason,
  isSliceBundlerAdmissionRejection,
  isSliceBundlerNonceUsedRejection
} from "./bundlerRejection"

const rpcError = (code: number, data?: unknown, message = "rejected") =>
  new RpcRequestError({
    body: {},
    error: { code, data, message },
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

  it("keeps an inner revert quoted by AA23 separate from a sender prefund failure", () => {
    expect(
      getSliceBundlerAdmissionRejectionReason(
        rpcError(-32500, undefined, "AA23 reverted: AA21 didn't pay prefund")
      )
    ).toBe("bundler-rejected")
    expect(
      getSliceBundlerAdmissionRejectionReason(
        rpcError(
          -32500,
          undefined,
          "UserOperation reverted during simulation with reason: AA21 didn't pay prefund"
        )
      )
    ).toBe("unfunded")
  })

  it("recognizes the bundler's own prefund precheck on a send", () => {
    const message =
      "precheck failed: sender balance and deposit together is 0 but must be at least 120 to pay for this operation"
    expect(
      isSliceBundlerAdmissionRejection(rpcError(-32000, undefined, message))
    ).toBe(true)
    expect(
      isSliceBundlerAdmissionRejection(
        rpcError(-32000, undefined, `execution reverted: ${message}`)
      )
    ).toBe(false)
    expect(
      isSliceBundlerAdmissionRejection(
        new RpcRequestError({
          body: {},
          error: { code: -32000, message },
          status: 502,
          url: "https://bundler.example"
        })
      )
    ).toBe(false)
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

  it("finds a nonce another operation used, not one still in the mempool", () => {
    const nonceUsed = "AA25 invalid account nonce"
    expect(
      isSliceBundlerNonceUsedRejection(rpcError(-32500, undefined, nonceUsed))
    ).toBe(true)
    expect(
      isSliceBundlerNonceUsedRejection(rpcError(-32602, undefined, nonceUsed))
    ).toBe(true)
    // Alto holds another operation at the nonce, unmined: it isn't used.
    expect(
      isSliceBundlerNonceUsedRejection(
        rpcError(
          -32602,
          undefined,
          `${nonceUsed}: User operation already present in mempool, bump the gas price by minimum 10%`
        )
      )
    ).toBe(false)
    expect(
      isSliceBundlerNonceUsedRejection(
        rpcError(-32500, undefined, "AA23 reverted")
      )
    ).toBe(false)
    expect(
      isSliceBundlerNonceUsedRejection(rpcError(-32603, undefined, nonceUsed))
    ).toBe(false)
    expect(isSliceBundlerNonceUsedRejection(new Error(nonceUsed))).toBe(false)
  })
})
