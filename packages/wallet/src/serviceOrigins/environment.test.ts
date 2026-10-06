import { afterEach, beforeEach, describe, expect, it } from "bun:test"
import type { SliceService, SliceServiceOrigins } from "../types/serviceOrigins"
import { getSliceServiceOrigin } from "./environment"
import { getSliceServiceOrigin as getProductionOrigin } from "./production"

const harnessOriginsKey = Symbol.for("slice.serviceOrigins")
const selectors = ["NEXT_PUBLIC_SLICE_APP_ENV", "API_RUNTIME_ENVIRONMENT"]
const services: readonly SliceService[] = ["api", "id", "registry"]

const productionOrigins: SliceServiceOrigins = {
  api: "https://api.slice.so",
  id: "https://id.slice.so",
  registry: "https://id-registry.slice.so"
}
const localOrigins: SliceServiceOrigins = {
  api: "http://localhost:8787",
  id: "https://localhost:3003",
  registry: "http://localhost:3004"
}

const readOrigins = () =>
  Object.fromEntries(
    services.map((service) => [service, getSliceServiceOrigin(service)])
  )

describe("Slice service origins in a source build", () => {
  let savedSelectors: Record<string, string | undefined>

  beforeEach(() => {
    savedSelectors = Object.fromEntries(
      selectors.map((name) => [name, process.env[name]])
    )
    for (const name of selectors) delete process.env[name]
  })
  afterEach(() => {
    for (const name of selectors) {
      const value = savedSelectors[name]
      if (value === undefined) delete process.env[name]
      else process.env[name] = value
    }
    Reflect.deleteProperty(globalThis, harnessOriginsKey)
  })

  it("reaches production without an environment selector", () => {
    expect(readOrigins()).toEqual(productionOrigins)
    for (const service of services) {
      expect(getProductionOrigin(service)).toBe(productionOrigins[service])
    }
  })

  it.each([
    ["NEXT_PUBLIC_SLICE_APP_ENV", "development"],
    ["NEXT_PUBLIC_SLICE_APP_ENV", "staging"],
    ["API_RUNTIME_ENVIRONMENT", "development"],
    ["API_RUNTIME_ENVIRONMENT", "staging"]
  ])("reaches the local stack for %s=%s", (name, value) => {
    process.env[name] = value
    expect(readOrigins()).toEqual(localOrigins)
  })

  it.each([
    ["NEXT_PUBLIC_SLICE_APP_ENV", "production"],
    ["NEXT_PUBLIC_SLICE_APP_ENV", "test"],
    ["API_RUNTIME_ENVIRONMENT", "production"],
    ["API_RUNTIME_ENVIRONMENT", "test"]
  ])("reaches production for %s=%s", (name, value) => {
    process.env[name] = value
    expect(readOrigins()).toEqual(productionOrigins)
  })

  it("reads the app selector before the API's", () => {
    process.env.NEXT_PUBLIC_SLICE_APP_ENV = "production"
    process.env.API_RUNTIME_ENVIRONMENT = "development"
    expect(readOrigins()).toEqual(productionOrigins)
  })

  it("lets the harness hook override each service it names", () => {
    Reflect.set(globalThis, harnessOriginsKey, {
      id: "https://localhost:3443"
    })
    expect(readOrigins()).toEqual({
      ...productionOrigins,
      id: "https://localhost:3443"
    })

    process.env.NEXT_PUBLIC_SLICE_APP_ENV = "development"
    Reflect.set(globalThis, harnessOriginsKey, {
      api: "http://127.0.0.1:18787",
      registry: "http://127.0.0.1:13004"
    })
    expect(readOrigins()).toEqual({
      api: "http://127.0.0.1:18787",
      id: localOrigins.id,
      registry: "http://127.0.0.1:13004"
    })
  })

  it.each([
    "https://localhost:3443/",
    "https://localhost:3443/dialog",
    "localhost:3443",
    42
  ])("rejects the invalid harness origin %p", (origin) => {
    Reflect.set(globalThis, harnessOriginsKey, { id: origin })
    expect(() => getSliceServiceOrigin("id")).toThrow(
      "The harness assigned an invalid Slice id origin."
    )
    expect(getSliceServiceOrigin("api")).toBe(productionOrigins.api)
  })
})
