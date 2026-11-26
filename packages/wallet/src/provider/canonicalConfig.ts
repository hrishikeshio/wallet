import { getSliceServiceOrigin } from "@slicekit/wallet/service-origins"
import { anvil } from "viem/chains"
import {
  getSliceWalletChainManifest,
  getSliceWalletPaymasterUrl,
  sliceWalletDevelopmentChainIds,
  sliceWalletSupportedChainIds
} from "../protocol/index"
import type { SliceWalletParameters } from "../types"
import type { SliceWalletProviderConfig } from "../types/providerInternal"
import { invalidProviderRequest } from "./errors"

const defaultSliceWalletChainId = 8453

const isLoopbackOrigin = (value: string) => {
  try {
    const url = new URL(value)
    return (
      url.origin === value &&
      (url.protocol === "http:" || url.protocol === "https:") &&
      (url.hostname === "localhost" || url.hostname === "127.0.0.1")
    )
  } catch {
    return false
  }
}

const normalizeTransportUrl = (value: string, label: string) => {
  if (value.length > 2_048) {
    throw invalidProviderRequest(`${label} is too long.`)
  }
  let url: URL
  try {
    url = new URL(value)
  } catch {
    throw invalidProviderRequest(`${label} is invalid.`)
  }
  const localHttp =
    url.protocol === "http:" &&
    (url.hostname === "localhost" || url.hostname === "127.0.0.1")
  if (
    (url.protocol !== "https:" && !localHttp) ||
    url.username !== "" ||
    url.password !== "" ||
    url.hash !== ""
  ) {
    throw invalidProviderRequest(`${label} is not permitted.`)
  }
  return url.href
}

/** The wallet's bundler for a chain, including the registry in a local Slice build. */
export const getSliceWalletBundlerUrl = (
  chainId: number,
  override?: string
) => {
  const manifest = getSliceWalletChainManifest(chainId)
  if (chainId !== anvil.id)
    return override === undefined
      ? manifest.defaultTransports.bundlerUrl
      : normalizeTransportUrl(override, "Bundler URL")

  // Only a source build against Slice's local services may send on Anvil.
  if (!isLoopbackOrigin(getSliceServiceOrigin("id")))
    throw invalidProviderRequest(
      "The Anvil Slice Wallet chain runs only against Slice's local services."
    )
  const url = normalizeTransportUrl(
    override ??
      `${getSliceServiceOrigin("registry")}/v1/wallet-rpc/${anvil.id}/bundler`,
    "Bundler URL"
  )
  if (!isLoopbackOrigin(new URL(url).origin))
    throw invalidProviderRequest(
      "The Anvil Slice Wallet chain requires loopback transports."
    )
  return url
}

export const resolveCanonicalSliceWalletConfig = (
  parameters: SliceWalletParameters = {}
): SliceWalletProviderConfig => {
  const allowedParameterKeys = new Set([
    "appLogo",
    "ceremonyMode",
    "chainIds",
    "defaultChainId",
    "grantPermissions",
    "transports"
  ])
  if (Object.keys(parameters).some((key) => !allowedParameterKeys.has(key))) {
    throw invalidProviderRequest(
      "Slice Wallet config contains an unknown field."
    )
  }
  if (
    parameters.appLogo !== undefined &&
    typeof parameters.appLogo !== "string"
  ) {
    throw invalidProviderRequest("Slice Wallet appLogo must be a URL string.")
  }
  if (
    parameters.ceremonyMode !== undefined &&
    !["auto", "iframe", "popup"].includes(parameters.ceremonyMode)
  ) {
    throw invalidProviderRequest("Slice Wallet ceremonyMode is invalid.")
  }

  const chainIds = parameters.chainIds ?? [
    defaultSliceWalletChainId,
    ...sliceWalletSupportedChainIds.filter(
      (chainId) => chainId !== defaultSliceWalletChainId
    )
  ]
  if (!Array.isArray(chainIds) || chainIds.length === 0) {
    throw invalidProviderRequest(
      "Slice Wallet requires at least one supported chain."
    )
  }
  if (
    new Set(chainIds).size !== chainIds.length ||
    chainIds.some((chainId) => !Number.isSafeInteger(chainId) || chainId <= 0)
  ) {
    throw invalidProviderRequest(
      "Slice Wallet requires unique supported chains."
    )
  }
  const configuredDevelopmentChainIds = chainIds.filter((chainId) =>
    sliceWalletDevelopmentChainIds.includes(chainId)
  )
  if (
    configuredDevelopmentChainIds.length > 0 &&
    (chainIds.length !== 1 || configuredDevelopmentChainIds[0] !== anvil.id)
  ) {
    throw invalidProviderRequest(
      "The Anvil Slice Wallet chain cannot be mixed with production chains."
    )
  }
  const defaultChainId =
    parameters.defaultChainId ??
    (chainIds.includes(defaultSliceWalletChainId)
      ? defaultSliceWalletChainId
      : chainIds[0])
  if (defaultChainId === undefined || !chainIds.includes(defaultChainId)) {
    throw invalidProviderRequest(
      "The default Slice Wallet chain must be configured."
    )
  }

  const transports = parameters.transports ?? {}
  if (
    typeof transports !== "object" ||
    transports === null ||
    Array.isArray(transports) ||
    Object.keys(transports).some(
      (chainId) => !chainIds.includes(Number(chainId))
    )
  ) {
    throw invalidProviderRequest(
      "Transport overrides must target a configured Slice Wallet chain."
    )
  }
  const chains = chainIds.map((chainId) => {
    const overrides = transports[chainId] ?? {}
    if (
      typeof overrides !== "object" ||
      overrides === null ||
      Array.isArray(overrides) ||
      Object.keys(overrides).some(
        (key) => key !== "bundlerUrl" && key !== "rpcUrl"
      )
    ) {
      throw invalidProviderRequest(
        "Transport overrides may contain only rpcUrl and bundlerUrl."
      )
    }
    const bundlerUrl = getSliceWalletBundlerUrl(chainId, overrides.bundlerUrl)
    if (chainId === anvil.id) {
      if (overrides.rpcUrl === undefined) {
        throw invalidProviderRequest(
          "The Anvil Slice Wallet chain requires an explicit loopback RPC."
        )
      }
      const rpcUrl = normalizeTransportUrl(overrides.rpcUrl, "RPC URL")
      if (!isLoopbackOrigin(new URL(rpcUrl).origin)) {
        throw invalidProviderRequest(
          "The Anvil Slice Wallet chain requires loopback transports."
        )
      }
      return {
        bundlerUrl,
        chain: getSliceWalletChainManifest(chainId).chain,
        rpcUrl
      }
    }
    const manifest = getSliceWalletChainManifest(chainId)
    // Slice ID's own paymaster, where it sponsors: an app asks for
    // sponsorship without naming a paymaster.
    const paymasterUrl = getSliceWalletPaymasterUrl(chainId)
    return {
      bundlerUrl,
      chain: manifest.chain,
      ...(paymasterUrl === undefined ? {} : { paymasterUrl }),
      rpcUrl:
        overrides.rpcUrl === undefined
          ? manifest.defaultTransports.rpcUrl
          : normalizeTransportUrl(overrides.rpcUrl, "RPC URL")
    }
  })
  const grantPermissions = parameters.grantPermissions
  if (
    grantPermissions !== undefined &&
    (typeof grantPermissions !== "object" ||
      grantPermissions === null ||
      Array.isArray(grantPermissions) ||
      Object.keys(grantPermissions).some(
        (key) => key !== "expiry" && key !== "optional" && key !== "permissions"
      ) ||
      !Number.isSafeInteger(grantPermissions.expiry) ||
      !Array.isArray(grantPermissions.permissions) ||
      (grantPermissions.optional !== undefined &&
        typeof grantPermissions.optional !== "boolean"))
  ) {
    throw invalidProviderRequest(
      "Slice Wallet grantPermissions config is invalid."
    )
  }
  return {
    ...(parameters.appLogo === undefined
      ? {}
      : { appLogo: parameters.appLogo }),
    ceremonyMode: parameters.ceremonyMode ?? "auto",
    chains,
    defaultChainId,
    requireAdmittedChain: !chainIds.includes(anvil.id),
    ...(grantPermissions === undefined ? {} : { grantPermissions })
  }
}
