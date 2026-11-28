import type {
  CreateSliceWalletCheckoutSignerParameters,
  SliceWalletCheckoutPrepared,
  SliceWalletCheckoutUpkeep,
  SliceWalletSignedCheckout
} from "../types"
import { toSliceWalletCeremonyError } from "../userRejectedRequest"
import {
  requireSliceWalletPopupGesture,
  SliceWalletUserGestureRequiredError
} from "./broker"
import {
  assertSliceWalletPreparedCheckout,
  parseSliceWalletCheckoutPrepared,
  parseSliceWalletCheckoutRequest
} from "./checkoutProtocol"
import { createSliceWalletCheckoutPaymasterRelay } from "./checkoutSponsorship"
import {
  createSliceWalletCeremonyNonce,
  openSliceWalletCeremonyChannel,
  runSliceWalletCeremonyAttempt,
  waitForSliceWalletCeremonyMessage
} from "./popup"
import {
  parseSliceWalletCeremonyRevealMessage,
  parseSliceWalletCeremonyRootResponse
} from "./protocol"

/** Prepare at Slice ID, then use its existing root checkout ceremony. */
export const signSliceWalletCheckout = async ({
  account,
  calls,
  ceremonyBroker,
  chainId,
  document,
  expiresAt,
  fasterCheckout,
  fetchSponsorshipRequest,
  inlineMount,
  replaces,
  timeoutMs = 5 * 60_000,
  window
}: CreateSliceWalletCheckoutSignerParameters): Promise<SliceWalletSignedCheckout> => {
  const nonce = createSliceWalletCeremonyNonce(window)
  const run = async (
    mode: "iframe" | "popup",
    /** The Faster checkout offer: the app's, or null for none. */
    offer: typeof fasterCheckout | null = fasterCheckout
  ) => {
    // Only a frame mounted in the app's own page is the embedded checkout
    // frame. Without one, the iframe is Slice ID's hosted dialog, which stays
    // hidden until Slice ID reveals it: a trusted checkout it approves without
    // review then shows nothing behind the passkey prompt.
    const checkoutFrame = mode === "iframe" && inlineMount !== undefined
    const request = parseSliceWalletCheckoutRequest({
      account,
      calls: calls.map((call) => ({
        to: call.to,
        data: call.data ?? "0x",
        value: call.value ?? 0n
      })),
      chainId,
      expiresAt,
      ...(offer == null ? {} : { fasterCheckout: offer }),
      nonce,
      ...(replaces === undefined ? {} : { replaces }),
      ...(fetchSponsorshipRequest === undefined ? {} : { sponsorship: "host" }),
      ...(checkoutFrame ? { surface: "checkout_frame" } : {}),
      type: "slice-wallet:checkout-request",
      version: 1
    })
    if (Date.now() >= expiresAt) throw new Error("This checkout has expired.")
    const { port, surface } = await openSliceWalletCeremonyChannel({
      brokerAvailable: ceremonyBroker !== undefined,
      ceremonyBroker,
      ceremonyKind: "checkout",
      document,
      ...(checkoutFrame ? { inlineMount } : {}),
      mode,
      nonce,
      path: `/ceremony/root?account=${encodeURIComponent(account)}&chainId=${chainId}${checkoutFrame ? "&checkoutFrame=1" : ""}`,
      popupName: "slice-checkout",
      revealOnReady: checkoutFrame,
      window
    })
    // Slice ID may prepare the payment again: the person changed Faster
    // checkout, or it pays with the account's key. Each is checked, and the
    // signature must be the last one's.
    let prepared: SliceWalletSignedCheckout["userOperation"] | null = null
    let checkoutSession: SliceWalletCheckoutPrepared["checkoutSession"]
    let upkeep: SliceWalletCheckoutUpkeep = {}
    let validUntil: SliceWalletCheckoutPrepared["validUntil"]
    // Slice ID asks this page's session route for its paymaster's data.
    const answerPaymasterRequest = createSliceWalletCheckoutPaymasterRelay({
      account,
      chainId,
      ...(fetchSponsorshipRequest === undefined
        ? {}
        : { fetchSponsorshipRequest }),
      nonce,
      port
    })
    port.postMessage(request)
    const response = await waitForSliceWalletCeremonyMessage({
      port,
      surface,
      timeoutMs,
      parse: parseSliceWalletCeremonyRootResponse,
      handleIntermediateMessage: (value) => {
        if (
          typeof value !== "object" ||
          value === null ||
          Array.isArray(value) ||
          !("type" in value)
        )
          return false
        if (value.type === "slice-wallet:checkout-prepared") {
          const message = parseSliceWalletCheckoutPrepared(value)
          if (message.nonce !== nonce)
            throw new Error("Checkout preparation nonce does not match.")
          const signedBy =
            message.accountCalls === undefined
              ? {}
              : { accountCalls: message.accountCalls }
          assertSliceWalletPreparedCheckout(
            request,
            message.userOperation,
            message.checkoutSession,
            signedBy
          )
          prepared = message.userOperation
          checkoutSession = message.checkoutSession
          upkeep = signedBy
          validUntil = message.validUntil
          return true
        }
        if (value.type === "slice-wallet:paymaster-request") {
          answerPaymasterRequest(value)
          return true
        }
        if (value.type === "slice-wallet:ceremony-reveal") {
          if (parseSliceWalletCeremonyRevealMessage(value).nonce !== nonce)
            throw new Error("Checkout reveal nonce does not match.")
          surface.reveal()
          return true
        }
        return false
      }
    })
    if (response.nonce !== nonce)
      throw new Error("Checkout signature nonce does not match.")
    if (response.type === "slice-wallet:ceremony-error")
      throw toSliceWalletCeremonyError(response)
    if (response.type === "slice-wallet:popup-required")
      throw new SliceWalletUserGestureRequiredError(response.reason)
    if (prepared === null)
      throw new Error("Slice ID did not return the prepared checkout.")
    const hash = assertSliceWalletPreparedCheckout(
      request,
      prepared,
      checkoutSession,
      upkeep
    )
    if (response.hash.toLowerCase() !== hash.toLowerCase())
      throw new Error("Slice ID signed a different checkout.")
    return {
      hash,
      signature: response.signature,
      userOperation: prepared,
      ...(validUntil === undefined ? {} : { validUntil })
    }
  }
  try {
    return await runSliceWalletCeremonyAttempt(() => run("iframe"))
  } catch (error) {
    if (!(error instanceof SliceWalletUserGestureRequiredError)) throw error
    const { reason } = error
    return requireSliceWalletPopupGesture({
      broker: ceremonyBroker,
      kind: "root_sign",
      reason,
      resume: () =>
        runSliceWalletCeremonyAttempt(() => run("popup")).catch(
          (popupError: unknown) => {
            // Only a Faster checkout offer the frame couldn't hold a key for
            // (`capability_unsupported`) falls back: where the browser blocks
            // Slice ID's window for it, the frame pays with the passkey and
            // offers no Faster checkout. Any other reason, or no offer, still
            // needs the window.
            if (
              fasterCheckout !== undefined &&
              reason === "capability_unsupported" &&
              popupError instanceof SliceWalletUserGestureRequiredError &&
              popupError.reason === "popup_blocked"
            )
              return runSliceWalletCeremonyAttempt(() => run("iframe", null))
            throw popupError
          }
        )
    })
  }
}
