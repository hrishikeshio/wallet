import { describe, expect, it } from "bun:test"
import { zeroAddress } from "viem"
import { isSliceWalletUserOperationSponsored } from "./sponsorship"

describe("UserOperation sponsorship", () => {
  it("counts only a paymaster address as sponsorship", () => {
    expect(isSliceWalletUserOperationSponsored({})).toBe(false)
    expect(isSliceWalletUserOperationSponsored({ paymaster: undefined })).toBe(
      false
    )
    expect(isSliceWalletUserOperationSponsored({ paymaster: null })).toBe(false)
    expect(
      isSliceWalletUserOperationSponsored({ paymaster: zeroAddress })
    ).toBe(false)
    expect(isSliceWalletUserOperationSponsored({ paymaster: "0x" })).toBe(false)
    expect(
      isSliceWalletUserOperationSponsored({
        paymaster: "0x8000000000000000000000000000000000000008"
      })
    ).toBe(true)
    expect(
      isSliceWalletUserOperationSponsored({
        paymaster: "0x000000000000000000000000000000000000000A"
      })
    ).toBe(true)
  })
})
