import type {
  SliceWalletParameters,
  SliceWalletProviderEnvironment
} from "../types"
import { resolveCanonicalSliceWalletConfig } from "./canonicalConfig"
import { invalidProviderRequest } from "./errors"
import { createSliceWalletProviderInternal } from "./provider"

const normalizeApplicationOrigin = (value: string) => {
  let url: URL
  try {
    url = new URL(value)
  } catch {
    throw invalidProviderRequest("Wallet environment origin is invalid.")
  }
  const loopback =
    url.protocol === "http:" &&
    (url.hostname === "localhost" || url.hostname === "127.0.0.1")
  if (
    url.origin !== value ||
    (url.protocol !== "https:" && !loopback) ||
    url.username !== "" ||
    url.password !== ""
  ) {
    throw invalidProviderRequest("Wallet environment origin is invalid.")
  }
  return value
}

const normalizeSignerFrameUrl = (value: string, window: Window) => {
  let frame: URL
  try {
    frame = new URL(value)
  } catch {
    throw invalidProviderRequest("Wallet signer frame URL is invalid.")
  }
  if (
    frame.protocol !== window.location.protocol ||
    frame.host !== window.location.host ||
    frame.username !== "" ||
    frame.password !== "" ||
    frame.hash !== ""
  ) {
    throw invalidProviderRequest(
      "Wallet signer frame must use the environment origin."
    )
  }
  return frame.href
}

/** Creates the canonical Wallet runtime inside a trusted browser-owned shell. */
export const createSliceWalletProviderForEnvironment = (
  parameters: SliceWalletParameters,
  environment: SliceWalletProviderEnvironment
) =>
  createSliceWalletProviderInternal({
    ...resolveCanonicalSliceWalletConfig(parameters),
    document: environment.document,
    origin: normalizeApplicationOrigin(environment.origin),
    ...(environment.prepareRootRequest === undefined
      ? {}
      : { prepareRootRequest: environment.prepareRootRequest }),
    signerFrameUrl: normalizeSignerFrameUrl(
      environment.signerFrameUrl,
      environment.window
    ),
    storage: environment.storage,
    window: environment.window
  })
