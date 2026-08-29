import type {
  SliceWalletParameters,
  SliceWalletProviderIntegrations
} from "../types"
import { resolveCanonicalSliceWalletConfig } from "./canonicalConfig"
import { createSliceWalletProviderInternal } from "./provider"

export const createSliceWalletProvider = (
  parameters?: SliceWalletParameters,
  integrations: SliceWalletProviderIntegrations = {}
) =>
  createSliceWalletProviderInternal({
    ...resolveCanonicalSliceWalletConfig(parameters),
    ...(integrations.prepareRootRequest === undefined
      ? {}
      : { prepareRootRequest: integrations.prepareRootRequest })
  })
