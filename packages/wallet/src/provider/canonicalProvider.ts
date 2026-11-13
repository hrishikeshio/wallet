import type {
  SliceWalletParameters,
  SliceWalletProviderIntegrations
} from "../types"
import { resolveCanonicalSliceWalletConfig } from "./canonicalConfig"
import { createSliceWalletProviderInternal } from "./provider"

export const createSliceWalletProvider = (
  parameters?: SliceWalletParameters,
  integrations: SliceWalletProviderIntegrations = {}
) => {
  const config = resolveCanonicalSliceWalletConfig(parameters)
  return createSliceWalletProviderInternal({
    ...config,
    chains: config.chains.map((chainConfig) => {
      const rpcTransport = integrations.chainTransports?.[chainConfig.chain.id]
      return rpcTransport === undefined
        ? chainConfig
        : { ...chainConfig, rpcTransport }
    }),
    ...(integrations.fetch === undefined ? {} : { fetch: integrations.fetch }),
    ...(integrations.prepareRootRequest === undefined
      ? {}
      : { prepareRootRequest: integrations.prepareRootRequest })
  })
}
