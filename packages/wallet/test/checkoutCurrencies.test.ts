import { describe, expect, it } from "bun:test"
import { fiatCurrencies } from "@slicekit/commerce"
import { sliceWalletCheckoutCurrencies } from "../src/protocol/execution/checkoutLimits"

// The wallet protocol can't import commerce, which owns the list: it keeps
// a copy, held equal here.
describe("Faster checkout currencies", () => {
  it("are the fiat currencies commerce supports", () => {
    expect([...sliceWalletCheckoutCurrencies]).toEqual([...fiatCurrencies])
  })
})
