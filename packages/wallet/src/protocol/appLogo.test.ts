import { expect, test } from "bun:test"
import { resolveSliceWalletAppLogo } from "./appLogo"

test("resolves app and CDN image URLs against the connected origin", () => {
  expect(resolveSliceWalletAppLogo("/logo.svg", "https://app.example")).toBe(
    "https://app.example/logo.svg"
  )
  expect(
    resolveSliceWalletAppLogo(
      "https://cdn.example/logo.svg",
      "https://app.example"
    )
  ).toBe("https://cdn.example/logo.svg")
  expect(resolveSliceWalletAppLogo("/logo.svg", "http://localhost:3001")).toBe(
    "http://localhost:3001/logo.svg"
  )
})

test("ignores unsafe or unsupported branding instead of blocking sign-in", () => {
  for (const value of [
    undefined,
    "",
    "javascript:alert(1)",
    "data:image/svg+xml,svg",
    "https://user:secret@app.example/logo.svg",
    "https://app.example/logo.svg#fragment",
    "http://app.example/logo.svg",
    "http://localhost:3000/logo.svg",
    `https://app.example/${"x".repeat(2048)}`
  ]) {
    expect(
      resolveSliceWalletAppLogo(value, "https://app.example")
    ).toBeUndefined()
  }
})
