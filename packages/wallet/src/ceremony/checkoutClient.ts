import type {
  CreateSliceWalletCheckoutSignerParameters,
  SliceWalletCheckoutPrepared,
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
  inlineMount,
  replaces,
  timeoutMs = 5 * 60_000,
  window
}: CreateSliceWalletCheckoutSignerParameters): Promise<SliceWalletSignedCheckout> => {
  const nonce = createSliceWalletCeremonyNonce(window)
  const run = async (mode: "iframe" | "popup") => {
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
      ...(fasterCheckout === undefined ? {} : { fasterCheckout }),
      nonce,
      ...(replaces === undefined ? {} : { replaces }),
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
    let validUntil: SliceWalletCheckoutPrepared["validUntil"]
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
          assertSliceWalletPreparedCheckout(
            request,
            message.userOperation,
            message.checkoutSession
          )
          prepared = message.userOperation
          checkoutSession = message.checkoutSession
          validUntil = message.validUntil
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
      checkoutSession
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
    return requireSliceWalletPopupGesture({
      broker: ceremonyBroker,
      kind: "root_sign",
      reason: error.reason,
      resume: () => runSliceWalletCeremonyAttempt(() => run("popup"))
    })
  }
}
