import { describe, expect, test } from "bun:test"
import {
  sliceWalletChainManifests,
  sliceWalletDevelopmentChainIds
} from "../protocol/chains"
import { getSliceServiceOrigin } from "./production"

describe("production wallet service origins", () => {
  test("default public transports use the production registry in every build environment", () => {
    for (const manifest of Object.values(sliceWalletChainManifests)) {
      if (sliceWalletDevelopmentChainIds.includes(manifest.chain.id)) continue
      for (const url of [
        manifest.defaultTransports.bundlerUrl,
        manifest.defaultTransports.paymasterUrl
      ])
        expect(new URL(url).origin).toBe(getSliceServiceOrigin("registry"))
    }
  })
})
