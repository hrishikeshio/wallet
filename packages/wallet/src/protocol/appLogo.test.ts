import { expect, test } from "bun:test"
import {
  discoverSliceWalletAppLogo,
  resolveSliceWalletAppLogo
} from "./appLogo"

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

test("reads local DOM icon metadata: SVG, 512px, smallest larger, then largest smaller", () => {
  const page = (sizes: string[]) => ({
    baseURI: "https://app.example/brand/",
    querySelectorAll: () =>
      sizes.map((size) => ({
        rel: "icon",
        type: size === "svg" ? "image/svg+xml" : "image/png",
        getAttribute: (name: string) =>
          name === "href" ? `${size}.png` : name === "sizes" ? size : null
      }))
  })
  expect(discoverSliceWalletAppLogo(page(["32x32", "512x512", "svg"]))).toBe(
    "https://app.example/brand/svg.png"
  )
  expect(
    discoverSliceWalletAppLogo(page(["32x32", "1024x1024", "512x512"]))
  ).toBe("https://app.example/brand/512x512.png")
  expect(
    discoverSliceWalletAppLogo(page(["256x256", "1024x1024", "768x768"]))
  ).toBe("https://app.example/brand/768x768.png")
  expect(
    discoverSliceWalletAppLogo(page(["32x32", "180x180", "256x256"]))
  ).toBe("https://app.example/brand/256x256.png")
  expect(discoverSliceWalletAppLogo(page([]))).toBeUndefined()
})

test("reads icons a page streams into its body after the head", () => {
  // Next.js appends a dynamic page's metadata to <body>: the document's links
  // are the head's, then the body's, in that order.
  const link = (href: string, sizes: string, where: "body" | "head") => ({
    rel: "icon",
    type: "image/png",
    where,
    getAttribute: (name: string) =>
      name === "href" ? href : name === "sizes" ? sizes : null
  })
  const queried: string[] = []
  const page = (links: ReturnType<typeof link>[]) => ({
    baseURI: "https://app.example/",
    querySelectorAll: (selector: string) => {
      queried.push(selector)
      return links
    }
  })
  expect(
    discoverSliceWalletAppLogo(
      page([link("/streamed-512.png", "512x512", "body")])
    )
  ).toBe("https://app.example/streamed-512.png")
  // Equal candidates keep document order: the head's wins.
  expect(
    discoverSliceWalletAppLogo(
      page([
        link("/head-512.png", "512x512", "head"),
        link("/body-512.png", "512x512", "body")
      ])
    )
  ).toBe("https://app.example/head-512.png")
  expect(queried).toEqual(["link[rel][href]", "link[rel][href]"])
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
