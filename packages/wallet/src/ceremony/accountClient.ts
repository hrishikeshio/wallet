import { createSliceWalletRegistryClient } from "../browserRegistry"
import {
  discoverSliceWalletAppLogo,
  resolveSliceWalletAppLogo,
  type SliceWalletProtocolValue
} from "../protocol/index"
import type {
  ConnectSliceWalletAccountParameters,
  RequestSliceWalletCeremonyExtensionParameters,
  SliceWalletCeremonyAccountMessage,
  SliceWalletCeremonyExtensionRequestMessage,
  SliceWalletConnectedAccount
} from "../types"
import { toSliceWalletCeremonyError } from "../userRejectedRequest"
import {
  requireSliceWalletPopupGesture,
  SliceWalletUserGestureRequiredError
} from "./broker"
import {
  createSliceWalletCeremonyNonce,
  openSliceWalletCeremonyChannel,
  resolveSliceWalletCeremonyMode,
  runSliceWalletCeremonyAttempt,
  waitForSliceWalletCeremonyMessage
} from "./popup"
import {
  parseSliceWalletCeremonyAccountResponse,
  parseSliceWalletCeremonyLeaveWarningMessage,
  parseSliceWalletCeremonyRevealMessage
} from "./protocol"

const accountCeremonyPath = (
  chainId: number,
  logo?: string,
  allowWalletSelection = false,
  requestedAccount?: `0x${string}`,
  externalOnly = false,
  externalAccount?: `0x${string}`
) =>
  `/ceremony/connect?chainId=${chainId}${requestedAccount === undefined ? "" : `&account=${requestedAccount}&consentOnly=1`}${logo === undefined ? "" : `&appLogo=${encodeURIComponent(logo)}`}${(allowWalletSelection || externalAccount !== undefined) && requestedAccount === undefined ? "&allowWalletSelection=1" : ""}${externalOnly && requestedAccount === undefined ? "&externalOnly=1" : ""}${externalAccount !== undefined && requestedAccount === undefined ? `&externalAccount=${externalAccount}` : ""}`

const runSliceWalletAccountCeremony = async ({
  surfaceCache,
  allowWalletSelection,
  appLogo,
  ceremonyBroker,
  ceremonyMode = "popup",
  chainId,
  document,
  extensionRoute,
  fetch,
  extension,
  onReady,
  signal,
  // Interactive approval has no deadline unless the caller explicitly sets one.
  timeoutMs,
  window,
  requestedAccount,
  signerReady,
  externalOnly = false
}: ConnectSliceWalletAccountParameters & {
  requestedAccount?: `0x${string}`
}): Promise<SliceWalletConnectedAccount> => {
  const ceremonySignal =
    signal && extension?.signal
      ? AbortSignal.any([signal, extension.signal])
      : (signal ?? extension?.signal)
  ceremonySignal?.throwIfAborted()
  let nonce = createSliceWalletCeremonyNonce(window)
  const logo =
    resolveSliceWalletAppLogo(
      appLogo,
      extensionRoute?.origin ?? window.location.origin
    ) ??
    (extensionRoute === undefined && (document ?? window.document)
      ? discoverSliceWalletAppLogo(document ?? window.document)
      : undefined)
  const resolvedMode = resolveSliceWalletCeremonyMode({
    brokerAvailable: ceremonyBroker !== undefined,
    document,
    mode: ceremonyMode,
    path: "/ceremony/connect",
    window
  })
  const run = async (
    mode: "iframe" | "popup",
    requireActiveGesture: boolean
  ) => {
    if (
      mode === "popup" &&
      requireActiveGesture &&
      window.navigator.userActivation?.isActive === false
    ) {
      throw new SliceWalletUserGestureRequiredError("user_activation_expired")
    }
    const channelInput = {
      brokerAvailable: ceremonyBroker !== undefined,
      // Reports the sign-in window for "Show window".
      ceremonyBroker,
      ceremonyKind: "connect" as const,
      document,
      ...(extensionRoute === undefined ? {} : { extensionRoute }),
      mode,
      nonce,
      path: accountCeremonyPath(
        chainId,
        logo,
        allowWalletSelection,
        requestedAccount,
        externalOnly,
        extension?.externalAccount
      ),
      popupName: "slice-wallet-connect",
      window,
      signal: ceremonySignal,
      revealOnReady: false
    }
    // A hidden non-modal frame cannot be reused above a newly opened host modal.
    if (mode === "iframe" && document?.querySelector("dialog:modal"))
      surfaceCache?.destroy()
    // A prewarmed document that is still loading is adopted, not reloaded.
    const warm =
      mode === "iframe"
        ? await surfaceCache?.claim(channelInput, extension)
        : undefined
    const { port, surface } =
      warm ?? (await openSliceWalletCeremonyChannel(channelInput))
    if (warm) nonce = warm.nonce
    if (warm?.ready) onReady?.()
    // While the ceremony says leaving would lose its progress, this page asks
    // before it unloads, until the ceremony says otherwise or ends.
    let leaveWarning: ((event: BeforeUnloadEvent) => void) | null = null
    const warnOnLeave = (active: boolean) => {
      if (active === (leaveWarning !== null)) return
      if (leaveWarning !== null) {
        window.removeEventListener("beforeunload", leaveWarning)
        leaveWarning = null
        return
      }
      leaveWarning = (event) => event.preventDefault()
      window.addEventListener("beforeunload", leaveWarning)
    }
    const handleMessage = (value: SliceWalletProtocolValue) => {
      try {
        if (parseSliceWalletCeremonyRevealMessage(value).nonce !== nonce)
          return false
        surface.reveal()
        onReady?.()
        return true
      } catch {}
      try {
        const warning = parseSliceWalletCeremonyLeaveWarningMessage(value)
        if (warning.nonce !== nonce) return false
        warnOnLeave(warning.active)
        return true
      } catch {
        return false
      }
    }
    const resultPromise = waitForSliceWalletCeremonyMessage({
      handleIntermediateMessage: handleMessage,
      parse: (value: SliceWalletProtocolValue) => {
        const message = parseSliceWalletCeremonyAccountResponse(value)
        if (message.nonce !== nonce) {
          throw new Error("Slice Wallet account response nonce does not match.")
        }
        if (message.type === "slice-wallet:ceremony-error") {
          throw toSliceWalletCeremonyError(message)
        }
        if (message.type === "slice-wallet:popup-required") {
          throw new SliceWalletUserGestureRequiredError(message.reason)
        }
        if (extension !== undefined && message.extension === undefined) {
          throw new Error("Slice Wallet ceremony extension returned no result.")
        }
        return message
      },
      port,
      signal: ceremonySignal,
      surface,
      timeoutMs
    })
    void resultPromise.then(
      () => warnOnLeave(false),
      () => warnOnLeave(false)
    )
    const validateResult = (result: SliceWalletCeremonyAccountMessage) => {
      if (result.extension !== undefined && extension === undefined) {
        throw new Error(
          "Slice Wallet returned an unrequested ceremony extension."
        )
      }
      return result
    }
    // The surface can load immediately. Do not enable passkey controls until
    // its signer is ready, and let closing the surface interrupt that wait.
    if (signerReady) {
      try {
        const first = await Promise.race([
          signerReady.then(() => ({ type: "ready" as const })),
          resultPromise.then((result) => ({ type: "result" as const, result }))
        ])
        if (first.type === "result") return validateResult(first.result)
      } catch (error) {
        port.close()
        surface.close()
        throw error
      }
    }
    if (warm?.prepared) {
      // The exact preparation was already rendered on this warmed surface.
    } else if (extension === undefined) {
      port.postMessage({
        status: "none",
        type: "slice-wallet:ceremony-extension-request"
      } satisfies SliceWalletCeremonyExtensionRequestMessage)
    } else {
      if (
        (extension.prepare === undefined) ===
        (extension.prepared === undefined)
      ) {
        throw new Error(
          "Ceremony extensions require exactly one preparation mode."
        )
      }
      port.postMessage({
        status: "preparing",
        type: "slice-wallet:ceremony-extension-request"
      } satisfies SliceWalletCeremonyExtensionRequestMessage)
      const preparationPromise = (async () => {
        try {
          return extension.prepared ?? (await extension.prepare?.())
        } catch {
          return undefined
        }
      })()
      const terminalResultPromise = resultPromise.then((result) =>
        result.extension !== undefined
          ? { result, type: "result" as const }
          : new Promise<never>(() => undefined)
      )
      const first = await Promise.race([
        preparationPromise.then((preparation) => ({
          preparation,
          type: "preparation" as const
        })),
        terminalResultPromise
      ])
      if (first.type === "result") return validateResult(first.result)
      const preparation = first.preparation
      if (preparation === undefined || extension.signal?.aborted === true) {
        port.postMessage({
          status: "preparation_failed",
          type: "slice-wallet:ceremony-extension-request"
        } satisfies SliceWalletCeremonyExtensionRequestMessage)
      } else {
        port.postMessage({
          request: preparation,
          status: "prepared",
          type: "slice-wallet:ceremony-extension-request"
        } satisfies SliceWalletCeremonyExtensionRequestMessage)
      }
    }
    return validateResult(await resultPromise)
  }
  let account: SliceWalletCeremonyAccountMessage
  try {
    account = await runSliceWalletCeremonyAttempt(() => run(resolvedMode, true))
  } catch (error) {
    if (!(error instanceof SliceWalletUserGestureRequiredError)) throw error
    account = await requireSliceWalletPopupGesture({
      broker: ceremonyBroker,
      kind: "connect",
      reason: error.reason,
      resume: () => runSliceWalletCeremonyAttempt(() => run("popup", false))
    })
  }
  const credential = await createSliceWalletRegistryClient({
    ...(fetch === undefined ? {} : { fetch })
  }).lookupCredential({
    accountAddress: account.account,
    credentialIdHash: account.credentialIdHash
  })
  if (
    credential === null ||
    credential.accountIndex !== account.accountIndex ||
    credential.accountAddress.toLowerCase() !== account.account.toLowerCase() ||
    credential.credentialIdHash.toLowerCase() !==
      account.credentialIdHash.toLowerCase()
  ) {
    throw new Error("Slice Wallet registry record does not match the account.")
  }
  if (
    requestedAccount !== undefined &&
    credential.accountAddress.toLowerCase() !== requestedAccount.toLowerCase()
  ) {
    throw new Error("Slice Wallet ceremony used a different account.")
  }
  return {
    ...credential,
    name: account.name,
    ...(account.extension === undefined ? {} : { extension: account.extension })
  }
}

export const connectSliceWalletAccount = (
  parameters: ConnectSliceWalletAccountParameters
) => runSliceWalletAccountCeremony(parameters)

export const prewarmSliceWalletAccount = (
  parameters: ConnectSliceWalletAccountParameters
) => {
  const {
    surfaceCache,
    appLogo,
    window,
    chainId,
    extension,
    allowWalletSelection,
    externalOnly
  } = parameters
  const logo =
    resolveSliceWalletAppLogo(
      appLogo,
      parameters.extensionRoute?.origin ?? window.location.origin
    ) ??
    (parameters.extensionRoute === undefined &&
    (parameters.document ?? window.document)
      ? discoverSliceWalletAppLogo(parameters.document ?? window.document)
      : undefined)
  return surfaceCache?.warm(
    {
      brokerAvailable: parameters.ceremonyBroker !== undefined,
      document: parameters.document,
      extensionRoute: parameters.extensionRoute,
      mode: parameters.ceremonyMode,
      nonce: createSliceWalletCeremonyNonce(window),
      path: accountCeremonyPath(
        chainId,
        logo,
        allowWalletSelection,
        undefined,
        externalOnly,
        extension?.externalAccount
      ),
      popupName: "slice-wallet-connect",
      window
    },
    extension,
    parameters.signerReady
  )
}

export const requestSliceWalletCeremonyExtension = async ({
  account,
  ...parameters
}: RequestSliceWalletCeremonyExtensionParameters) => {
  const connected = await runSliceWalletAccountCeremony({
    ...parameters,
    requestedAccount: account
  })
  if (connected.extension === undefined) {
    throw new Error("Slice Wallet ceremony extension returned no result.")
  }
  return connected.extension
}
