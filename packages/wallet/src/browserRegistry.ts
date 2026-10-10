import { getSliceServiceOrigin } from "@slicekit/wallet/service-origins"
import { z } from "zod/mini"
import { createSliceWalletRegistryClient as createRegistryClient } from "./registry"
import { readSliceWalletCredentialThroughFrame } from "./registryCredentialFrame"

const lookupSchema = z.object({
  accountAddress: z.string(),
  credentialIdHash: z.string()
})

/** Browser defaults sponsor public metadata through the isolated Slice ID frame. */
export const createSliceWalletRegistryClient = (
  options: Parameters<typeof createRegistryClient>[0] = {}
) => {
  if (options.fetch !== undefined || typeof window === "undefined")
    return createRegistryClient(options)
  const browserFetch: typeof fetch = Object.assign(
    async (input: RequestInfo | URL, init?: RequestInit) => {
      const request = new Request(input, init)
      const url = new URL(request.url)
      if (
        request.method === "POST" &&
        url.origin === getSliceServiceOrigin("id") &&
        url.pathname === "/v1/registry/credentials/lookup" &&
        url.search === ""
      ) {
        const fields = lookupSchema.parse(await request.json())
        return readSliceWalletCredentialThroughFrame(
          fields.accountAddress,
          fields.credentialIdHash
        )
      }
      return globalThis.fetch(request)
    },
    { preconnect: () => {} }
  )
  return createRegistryClient({ fetch: browserFetch })
}
