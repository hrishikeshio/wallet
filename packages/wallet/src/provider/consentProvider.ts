import { numberToHex } from "viem"
import {
  connectSliceWalletAccount,
  prewarmSliceWalletAccount
} from "../ceremony/accountClient"
import { createAccountSurfaceCache } from "../ceremony/accountSurface"
import { createSliceWalletCeremonyBroker } from "../ceremony/broker"
import type {
  SliceWalletCeremonyExtensionInput,
  SliceWalletEip1193Provider,
  SliceWalletParameters,
  SliceWalletProviderEventMap
} from "../types"
import { toSliceWalletCeremonyError } from "../userRejectedRequest"
import {
  invalidProviderRequest,
  SliceWalletProviderRpcError,
  unsupportedProviderMethod
} from "./errors"

type ConsentProviderEvent = keyof SliceWalletProviderEventMap
type ConsentProviderListener = (
  payload: SliceWalletProviderEventMap[ConsentProviderEvent]
) => void

/** Slice ID accounts can't serve this app: no account, no signature. */
const accountsUnavailable = () =>
  new SliceWalletProviderRpcError(
    4200,
    "Slice ID accounts are unavailable on this app's chain."
  )

/**
 * Slice ID's sign-in sheet alone, for an app whose chains hold no Slice
 * wallet: it shows the app's access, then hands the person to the app's own
 * wallet picker (`wallet_selection_requested`) or back to the external
 * wallet already connected (`connected_wallet_requested`). It holds no
 * account, loads no signer and signs nothing, so every wallet method is
 * refused; it exists so the host's sheet plumbing (prewarming, the popup
 * fallback and its pending ceremony, `connectReady`) works unchanged.
 */
export const createSliceWalletConsentProvider = ({
  appLogo,
  ceremonyMode,
  chainIds,
  defaultChainId
}: Pick<
  SliceWalletParameters,
  "appLogo" | "ceremonyMode" | "chainIds" | "defaultChainId"
> = {}): SliceWalletEip1193Provider => {
  // The app's wallet chain names the request; Slice ID decides from it too.
  const chainId = defaultChainId ?? chainIds?.[0]
  if (chainId === undefined)
    throw invalidProviderRequest("Slice ID needs the app's wallet chain.")
  const ceremonyBroker = createSliceWalletCeremonyBroker()
  const surfaceCache = createAccountSurfaceCache()
  let connectAbort = new AbortController()
  const listeners = new Map<
    ConsentProviderEvent,
    Set<ConsentProviderListener>
  >()
  const emit = <Event extends ConsentProviderEvent>(
    event: Event,
    payload: SliceWalletProviderEventMap[Event]
  ) => {
    for (const listener of listeners.get(event) ?? []) {
      try {
        listener(payload)
      } catch (error) {
        if (typeof globalThis.reportError === "function") {
          try {
            globalThis.reportError(error)
          } catch {}
        }
      }
    }
  }
  const ceremony = () => ({
    appLogo,
    ceremonyBroker,
    ceremonyMode,
    chainId,
    document: globalThis.document,
    externalOnly: true,
    surfaceCache,
    window: globalThis.window
  })
  const consent = async (extension: SliceWalletCeremonyExtensionInput) => {
    await connectSliceWalletAccount({
      ...ceremony(),
      ...(extension.allowWalletSelection === true
        ? { allowWalletSelection: true }
        : {}),
      extension,
      onReady: () => emit("connectReady", null),
      signal: connectAbort.signal
    })
    // The sheet ends in the app's wallet picker, with the connected wallet,
    // or closed: never with a Slice ID account.
    throw new Error("Slice ID returned an account it does not offer here.")
  }
  return {
    accountName: null,
    activePopup: null,
    cancelPendingCeremony: () => {
      connectAbort.abort()
      connectAbort = new AbortController()
      ceremonyBroker.cancel()
      surfaceCache.destroy()
    },
    cancelPrewarm: () => surfaceCache.destroy(),
    connectWithExtension: consent,
    continueInPopup: () => ceremonyBroker.continueInPopup(),
    destroy: () => {
      ceremonyBroker.cancel()
      surfaceCache.destroy()
      listeners.clear()
    },
    on: (event, listener) => {
      const callbacks =
        listeners.get(event) ?? new Set<ConsentProviderListener>()
      callbacks.add(listener as ConsentProviderListener)
      listeners.set(event, callbacks)
    },
    get pendingCeremony() {
      return ceremonyBroker.getPending()
    },
    prewarmConnect: async (options) => {
      await prewarmSliceWalletAccount({
        ...ceremony(),
        ...(options?.allowWalletSelection === true
          ? { allowWalletSelection: true }
          : {}),
        ...(options?.extension === undefined
          ? {}
          : { extension: options.extension })
      })
    },
    removeListener: (event, listener) => {
      listeners.get(event)?.delete(listener as ConsentProviderListener)
    },
    request: async ({ method }) => {
      switch (method) {
        case "eth_accounts":
          return []
        case "eth_chainId":
          return numberToHex(chainId)
        // No sheet to show without the app's session: straight to its picker.
        case "eth_requestAccounts":
          throw toSliceWalletCeremonyError({
            code: "wallet_selection_requested",
            message: "User requested wallet selection."
          })
        case "wallet_disconnect":
          return null
        default:
          throw unsupportedProviderMethod(method)
      }
    },
    requestExtension: async () => {
      throw accountsUnavailable()
    },
    showCeremonyWindow: () => ceremonyBroker.focusActivePopup?.() ?? false,
    subscribeActivePopup: (listener) =>
      ceremonyBroker.subscribeActivePopup?.(listener) ?? (() => undefined),
    subscribePendingCeremony: (listener) => ceremonyBroker.subscribe(listener),
    switchAccount: async () => {
      throw accountsUnavailable()
    }
  }
}
