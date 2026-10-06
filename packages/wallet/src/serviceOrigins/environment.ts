/**
 * The source-only Slice service origins: the `development` export condition
 * of `@slicekit/wallet/service-origins`, which publishing strips. Only Slice's
 * own apps build the SDKs from source, and they select Slice's local stack or
 * its hosted services with the environment selector each app already sets
 * once in its scripts. `development` and `staging` select the local stack;
 * any other value, or none, selects production.
 */
import type { SliceService, SliceServiceOrigins } from "../types/serviceOrigins"
import { getSliceServiceOrigin as getProductionOrigin } from "./production"

/**
 * The local column of `@slice/runtime`'s app URL table, which this package
 * cannot import (it ships in the public repositories):
 * `scripts/service-origins.test.ts` keeps the two equal.
 */
const localOrigins: SliceServiceOrigins = {
  api: "http://localhost:8787",
  id: "https://localhost:3003",
  registry: "http://localhost:3004"
}

/**
 * The test harness hook. A harness that serves Slice's services on its own
 * ports (the Slice ID Playwright slots) assigns
 * `globalThis[Symbol.for("slice.serviceOrigins")]` in every runtime it starts:
 * an init script in each page, the Worker's entry module, the test process.
 * The MCP checkout UI, one build the API serves to every environment, uses
 * it too, to pair with the Slice ID that API names. The services it names
 * take precedence over the environment.
 */
const harnessOriginsKey = Symbol.for("slice.serviceOrigins")

const readHarnessOrigin = (service: SliceService) => {
  const origins = (globalThis as Record<symbol, unknown>)[harnessOriginsKey]
  if (origins === undefined || origins === null) return undefined
  const origin = (origins as Partial<Record<SliceService, unknown>>)[service]
  if (origin === undefined) return undefined
  if (typeof origin !== "string" || new URL(origin).origin !== origin)
    throw new Error(`The harness assigned an invalid Slice ${service} origin.`)
  return origin
}

/**
 * Each Slice app's selector, read as written: Next.js inlines
 * `NEXT_PUBLIC_*` into browser and server bundles, and the other bundlers
 * (Bun, esbuild, Vite) inline the same expression through `define`. Workers
 * with `nodejs_compat` and a compatibility date from 2025-04-01 expose their
 * string vars on `process.env`, and Bun and Node read their environment. A
 * browser bundle without either has no `process`: no selector, production.
 */
const readEnvironment = (): string | undefined => {
  try {
    return (
      process.env.NEXT_PUBLIC_SLICE_APP_ENV ??
      process.env.API_RUNTIME_ENVIRONMENT
    )
  } catch {
    return undefined
  }
}

export const getSliceServiceOrigin = (service: SliceService): string => {
  const harnessOrigin = readHarnessOrigin(service)
  if (harnessOrigin !== undefined) return harnessOrigin
  const environment = readEnvironment()
  return environment === "development" || environment === "staging"
    ? localOrigins[service]
    : getProductionOrigin(service)
}
