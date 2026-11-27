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
    // The app's own transport for a chain, unless it named that chain's RPC.
    chains: config.chains.map((chainConfig) => {
      const chainId = chainConfig.chain.id
      const rpcTransport = integrations.chainTransports?.[chainId]
      return rpcTransport === undefined ||
        parameters?.transports?.[chainId]?.rpcUrl !== undefined
        ? chainConfig
        : { ...chainConfig, rpcTransport }
    }),
    ...(integrations.fetch === undefined ? {} : { fetch: integrations.fetch }),
    ...(integrations.fetchSponsorshipRequest === undefined
      ? {}
      : { fetchSponsorshipRequest: integrations.fetchSponsorshipRequest }),
    ...(integrations.prepareRootRequest === undefined
      ? {}
      : { prepareRootRequest: integrations.prepareRootRequest })
  })
}
