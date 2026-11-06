import { describe, expect, it } from "bun:test"
import { hasInjectedWallet, isWalletAppBrowser } from "./walletBrowser"

const fingerQuery = "(pointer: coarse) and (hover: none)"

const page = ({
  announces = false,
  ethereum = false,
  phone = false
}: {
  announces?: boolean
  ethereum?: boolean
  phone?: boolean
}) => {
  const window = Object.assign(new EventTarget() as Window, {
    matchMedia: (query: string) => ({
      matches: phone && query === fingerQuery
    }),
    ...(ethereum ? { ethereum: {} } : {})
  })
  // An EIP-6963 wallet answers the request as it is dispatched.
  if (announces)
    window.addEventListener("eip6963:requestProvider", () =>
      window.dispatchEvent(new Event("eip6963:announceProvider"))
    )
  return window
}

describe("hasInjectedWallet", () => {
  it("finds window.ethereum or an EIP-6963 announcement", () => {
    expect(hasInjectedWallet(page({ ethereum: true }))).toBe(true)
    expect(hasInjectedWallet(page({ announces: true }))).toBe(true)
    expect(hasInjectedWallet(page({}))).toBe(false)
  })
})

describe("isWalletAppBrowser", () => {
  it("is a wallet on a touch-first page", () => {
    expect(isWalletAppBrowser(page({ ethereum: true, phone: true }))).toBe(true)
    expect(isWalletAppBrowser(page({ announces: true, phone: true }))).toBe(
      true
    )
  })

  it("leaves desktop browsers with a wallet extension, and phones without one", () => {
    expect(isWalletAppBrowser(page({ ethereum: true }))).toBe(false)
    expect(isWalletAppBrowser(page({ phone: true }))).toBe(false)
    expect(
      isWalletAppBrowser(
        Object.assign(new EventTarget() as Window, { ethereum: {} })
      )
    ).toBe(false)
  })
})
