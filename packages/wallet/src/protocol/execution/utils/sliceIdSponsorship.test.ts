import { describe, expect, it, mock } from "bun:test"
import { RpcRequestError } from "viem"
import {
  isSliceIdSponsorshipPaused,
  SliceIdSponsorshipRefusedError,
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

  it("stops before running unsponsored when the page showed the operation as sponsored", async () => {
    const url = "https://id.slice.so/v1/paymaster?review"
    const run = mock(async (paymasterUrl: string | undefined) => {
      if (paymasterUrl !== undefined) throw refusal(url)
      return "sent"
    })

    const refused = withSliceIdSponsorship(url, run, { unsponsored: "review" })
    await expect(refused).rejects.toBeInstanceOf(SliceIdSponsorshipRefusedError)
    // Asked once: nothing ran unsponsored, and nothing pauses.
    expect(run.mock.calls).toEqual([[url]])
    expect(isSliceIdSponsorshipPaused(url)).toBe(false)
    // Another failure is never taken for a refusal.
    const failing = mock(async () => {
      throw refusal("https://id.slice.so/v1/bundler/8453")
    })
    await expect(
      withSliceIdSponsorship(url, failing, { unsponsored: "review" })
    ).rejects.not.toBeInstanceOf(SliceIdSponsorshipRefusedError)
  })

  it("stops before running unsponsored while a pause lasts and the page showed the operation as sponsored", async () => {
    const url = "https://id.slice.so/v1/paymaster?paused-review"
    const pausing = mock(async (paymasterUrl: string | undefined) => {
      if (paymasterUrl !== undefined) throw refusal(url, { retryAfter: 600 })
      return "sent"
    })
    await withSliceIdSponsorship(url, pausing)
    expect(isSliceIdSponsorshipPaused(url)).toBe(true)

    const run = mock(async (_paymasterUrl: string | undefined) => "sent")
    await expect(
      withSliceIdSponsorship(url, run, { unsponsored: "review" })
    ).rejects.toBeInstanceOf(SliceIdSponsorshipRefusedError)
    // Nothing was prepared, signed or sent.
    expect(run).not.toHaveBeenCalled()
    // Without review, the pause sends unsponsored at once.
    expect(await withSliceIdSponsorship(url, run)).toBe("sent")
    expect(run.mock.calls).toEqual([[undefined]])
  })

  it("runs unsponsored without a paymaster", async () => {
    const run = mock(async (_paymasterUrl: string | undefined) => "sent")
    expect(await withSliceIdSponsorship(undefined, run)).toBe("sent")
    expect(run.mock.calls).toEqual([[undefined]])
  })
})
