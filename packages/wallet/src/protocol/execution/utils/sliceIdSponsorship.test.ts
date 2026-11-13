import { describe, expect, it, mock } from "bun:test"
import { RpcRequestError } from "viem"
import {
  isSliceIdSponsorshipPaused,
  withSliceIdSponsorship
} from "./sliceIdSponsorship"

const refusal = (url: string, data?: { retryAfter: number }) =>
  new Error("Preparation failed.", {
    cause: new RpcRequestError({
      body: { method: "pm_getPaymasterStubData" },
      error: {
        code: -32000,
        ...(data === undefined ? {} : { data }),
        message: "No Slice ID paymaster sponsors this operation"
      },
      url
    })
  })

describe("withSliceIdSponsorship", () => {
  it("runs again unsponsored when Slice ID's paymaster refuses, and only then", async () => {
    const url = "https://id.slice.so/v1/paymaster?refused"
    const run = mock(async (paymasterUrl: string | undefined) => {
      if (paymasterUrl !== undefined) throw refusal(url)
      return "sent"
    })

    expect(await withSliceIdSponsorship(url, run)).toBe("sent")
    expect(run.mock.calls).toEqual([[url], [undefined]])
    // A refusal of one operation names no pause.
    expect(isSliceIdSponsorshipPaused(url)).toBe(false)
  })

  it("never drops the paymaster over another failure", async () => {
    const url = "https://id.slice.so/v1/paymaster?other"
    const run = mock(async () => {
      throw refusal("https://id.slice.so/v1/bundler/8453")
    })

    await expect(withSliceIdSponsorship(url, run)).rejects.toThrow()
    expect(run).toHaveBeenCalledTimes(1)
  })

  it("keeps a pause the paymaster names and skips it until then", async () => {
    const url = "https://id.slice.so/v1/paymaster?paused"
    const run = mock(async (paymasterUrl: string | undefined) => {
      if (paymasterUrl !== undefined) throw refusal(url, { retryAfter: 600 })
      return "sent"
    })

    await withSliceIdSponsorship(url, run)
    await withSliceIdSponsorship(url, run)
    expect(run.mock.calls).toEqual([[url], [undefined], [undefined]])
    expect(isSliceIdSponsorshipPaused(url)).toBe(true)
  })

  it("runs unsponsored without a paymaster", async () => {
    const run = mock(async (_paymasterUrl: string | undefined) => "sent")
    expect(await withSliceIdSponsorship(undefined, run)).toBe("sent")
    expect(run.mock.calls).toEqual([[undefined]])
  })
})
