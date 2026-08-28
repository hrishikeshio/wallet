import { anvil } from "viem/chains"
import {
  getSliceWalletChainManifest,
  sliceWalletDevelopmentChainIds,
  sliceWalletSupportedChainIds
} from "../protocol/index"
import type { SliceWalletParameters } from "../types"
import type { SliceWalletProviderConfig } from "../types/providerInternal"
import { invalidProviderRequest } from "./errors"

const sliceIdOrigin = "https://id.slice.so"
const sliceIdStagingOrigin = "https://staging.id.slice.so"
const defaultSliceWalletChainId = 8453

const isLoopbackOrigin = (value: string) => {
  try {
    const url = new URL(value)
    return (
      url.origin === value &&
      url.protocol === "http:" &&
      (url.hostname === "localhost" || url.hostname === "127.0.0.1")
    )
  } catch {
    return false
  }
}

const _isOrigin = (value: string) => {
  try {
    return new URL(value).origin === value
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

export const resolveCanonicalSliceWalletConfig = (
  parameters: SliceWalletParameters = {}
): SliceWalletProviderConfig => {
  const allowedParameterKeys = new Set([
    "ceremonyMode",
    "chainIds",
    "defaultChainId",
    "grantPermissions",
    "idOrigin",
    "transports"
  ])
  if (Object.keys(parameters).some((key) => !allowedParameterKeys.has(key))) {
    throw invalidProviderRequest(
      "Slice Wallet config contains an unknown field."
    )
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
  if (
    !Array.isArray(chainIds) ||
    chainIds.length === 0 ||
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
  const idOrigin = parameters.idOrigin ?? sliceIdOrigin
  if (
    idOrigin !== sliceIdOrigin &&
    idOrigin !== sliceIdStagingOrigin &&
    !isLoopbackOrigin(idOrigin)
  ) {
    throw invalidProviderRequest(
      "Slice Wallet idOrigin must use an official Slice ID or loopback development origin."
    )
  }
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
    if (chainId === anvil.id) {
      if (idOrigin === sliceIdOrigin) {
        throw invalidProviderRequest(
          "The Anvil Slice Wallet chain requires a loopback idOrigin."
        )
      }
      if (
        overrides.bundlerUrl === undefined ||
        overrides.rpcUrl === undefined
      ) {
        throw invalidProviderRequest(
          "The Anvil Slice Wallet chain requires explicit loopback transports."
        )
      }
      const bundlerUrl = normalizeTransportUrl(
        overrides.bundlerUrl,
        "Bundler URL"
      )
      const rpcUrl = normalizeTransportUrl(overrides.rpcUrl, "RPC URL")
      if (
        !isLoopbackOrigin(new URL(bundlerUrl).origin) ||
        !isLoopbackOrigin(new URL(rpcUrl).origin)
      ) {
        throw invalidProviderRequest(
          "The Anvil Slice Wallet chain requires loopback transports."
        )
      }
      return { bundlerUrl, chain: anvil, rpcUrl }
    }
    const manifest = getSliceWalletChainManifest(chainId)
    return {
      bundlerUrl:
        overrides.bundlerUrl === undefined
          ? manifest.defaultTransports.bundlerUrl
          : normalizeTransportUrl(overrides.bundlerUrl, "Bundler URL"),
      chain: manifest.chain,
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
    ceremonyMode: parameters.ceremonyMode ?? "auto",
    chains,
    defaultChainId,
    idOrigin,
    requireAdmittedChain: !chainIds.includes(anvil.id),
    ...(grantPermissions === undefined ? {} : { grantPermissions })
  }
}
