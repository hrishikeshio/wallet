import type { SliceWalletParameters } from "../types"
import { resolveCanonicalSliceWalletConfig } from "./canonicalConfig"
import { createSliceWalletProviderInternal } from "./provider"

export const createSliceWalletProvider = (parameters?: SliceWalletParameters) =>
  createSliceWalletProviderInternal(
    resolveCanonicalSliceWalletConfig(parameters)
  )
