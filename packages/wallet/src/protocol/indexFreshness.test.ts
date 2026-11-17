import { describe, expect, it } from "bun:test"
import {
  decodeSliceIndexCheckpoint,
  getSliceIndexMaxAgeSeconds,
  waitForSliceIndex
} from "./indexFreshness"

describe("getSliceIndexMaxAgeSeconds", () => {
  it("allows each chain its indexer heartbeat plus 30 minutes", () => {
    expect(getSliceIndexMaxAgeSeconds(10)).toBe(3 * 60 * 60)
    expect(getSliceIndexMaxAgeSeconds(42161)).toBe(50 * 60)
    for (const chainId of [1, 8453, 31337])
      expect(getSliceIndexMaxAgeSeconds(chainId)).toBe(30 * 60)
  })
})

const checkpoint = (block: number, rest = "9".repeat(33)) =>
  `1763400000${"8453".padStart(16, "0")}${String(block).padStart(16, "0")}${rest}`

describe("decodeSliceIndexCheckpoint", () => {
  it("reads a completed block and its timestamp", () => {
    expect(decodeSliceIndexCheckpoint(checkpoint(38_000_123))).toEqual({
      blockNumber: 38_000_123n,
      timestamp: 1_763_400_000
    })
  })

  it("counts a block still being written as the one before it", () => {
    expect(
      decodeSliceIndexCheckpoint(checkpoint(38_000_123, "0".repeat(33)))
        ?.blockNumber
    ).toBe(38_000_122n)
  })

  it("refuses anything that isn't a checkpoint", () => {
    expect(decodeSliceIndexCheckpoint("")).toBeNull()
    expect(decodeSliceIndexCheckpoint(`${checkpoint(1)}0`)).toBeNull()
    expect(
      decodeSliceIndexCheckpoint(checkpoint(1).replace("1", "x"))
    ).toBeNull()
  })
})

describe("waitForSliceIndex", () => {
  const clock = () => {
    let time = 0
    return {
      now: () => time,
      wait: async (ms: number) => {
        time += ms
      }
    }
  }

  it("answers from the first attempt without waiting", async () => {
    const { now, wait } = clock()
    let attempts = 0
    await expect(
      waitForSliceIndex(
        async () => {
          attempts += 1
          return "held"
        },
        { now, wait }
      )
    ).resolves.toBe("held")
    expect(attempts).toBe(1)
    expect(now()).toBe(0)
  })

  it("asks again every interval until the index answers", async () => {
    const { now, wait } = clock()
    let attempts = 0
    await expect(
      waitForSliceIndex(
        async () => {
          attempts += 1
          return attempts === 3 ? 42 : undefined
        },
        { intervalMs: 150, now, wait }
      )
    ).resolves.toBe(42)
    expect(now()).toBe(300)
  })

  it("gives up at the timeout so the caller reads the chain", async () => {
    const { now, wait } = clock()
    let attempts = 0
    await expect(
      waitForSliceIndex(
        async () => {
          attempts += 1
          return undefined
        },
        { intervalMs: 150, now, timeoutMs: 400, wait }
      )
    ).resolves.toBeUndefined()
    expect(now()).toBe(400)
    expect(attempts).toBe(4)
  })
})
