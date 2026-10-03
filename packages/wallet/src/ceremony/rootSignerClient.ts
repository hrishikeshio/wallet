import { type Hex, isAddressEqual } from "viem"
import type {
  CreateSliceWalletCeremonyRootSignerParameters,
  SliceWalletCeremonyRootSignRequest,
  SliceWalletExtensionRoute,
  SliceWalletRootSigner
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
  parseSliceWalletCeremonyRevealMessage,
  parseSliceWalletCeremonyRootResponse
} from "./protocol"

export const createSliceWalletCeremonyRootSigner =
  ({
    account,
    ceremonyBroker,
    ceremonyMode = "popup",
    chainId,
    document,
    idOrigin,
    inlineMount,
    prepareRequest,
    surfaceCache,
    timeoutMs = 5 * 60_000,
    window
  }: CreateSliceWalletCeremonyRootSignerParameters): SliceWalletRootSigner =>
  async (expectedHash, purpose, request) => {
    if (request === undefined || request.purpose !== purpose) {
      throw new Error(
        "This root signature request requires structured ceremony data."
      )
    }
    if (
      request.purpose === "user_operation" &&
      !isAddressEqual(request.userOperation.sender, account)
    ) {
      throw new Error(
        "Root user operation sender does not match the wallet account."
      )
    }
    let extensionRoute: SliceWalletExtensionRoute | null | undefined
    try {
      extensionRoute = await prepareRequest?.({
        chainId,
        expectedHash,
        purpose,
        request
      })
    } catch {
      extensionRoute = null
    }
    // The first attempt's nonce, which a popup continuation or a restart
    // keeps unless it takes a warm document bound to its own.
    let nonce: Hex | undefined
    const resolvedMode =
      inlineMount === undefined
        ? resolveSliceWalletCeremonyMode({
            brokerAvailable: ceremonyBroker !== undefined,
            document,
            mode: ceremonyMode,
            path: "/ceremony/root",
            window
          })
        : "iframe"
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
      // A warm hosted dialog already holds its nonce and bound channel; taking
      // it activates it for this request only.
      const warm =
        mode === "iframe" &&
        inlineMount === undefined &&
        surfaceCache !== undefined
          ? await surfaceCache.take({
              account,
              brokerAvailable: ceremonyBroker !== undefined,
              chainId,
              document,
              idOrigin,
              mode: ceremonyMode,
              window
            })
          : undefined
      nonce = warm?.nonce ?? nonce ?? createSliceWalletCeremonyNonce(window)
      const message = {
        account,
        chainId,
        ...(extensionRoute == null ? {} : { extensionRoute }),
        nonce,
        request,
        type: "slice-wallet:root-sign-request",
        version: 1
      } as const satisfies SliceWalletCeremonyRootSignRequest
      const { port, surface } =
        warm ??
        (await openSliceWalletCeremonyChannel({
          brokerAvailable: ceremonyBroker !== undefined,
          ceremonyBroker,
          ceremonyKind: "root_sign",
          document,
          idOrigin,
          ...(mode === "iframe" && inlineMount !== undefined
            ? { inlineMount }
            : {}),
          mode,
          nonce,
          path: `/ceremony/root?account=${encodeURIComponent(account)}&chainId=${chainId}${mode === "iframe" && inlineMount !== undefined ? "&checkoutFrame=1" : ""}`,
          popupName: "slice-wallet-root-sign",
          // Slice ID decides whether this exact request may bypass review. Keeping
          // every iframe hidden until that decision prevents a ceremony flash.
          revealOnReady: inlineMount !== undefined,
          window
        }))
      port.postMessage({
        ...message,
        ...(mode === "iframe" && inlineMount !== undefined
          ? { surface: "checkout_frame" as const }
          : {})
      } satisfies SliceWalletCeremonyRootSignRequest)
      const response = await waitForSliceWalletCeremonyMessage({
        handleIntermediateMessage: (value) => {
          let reveal: ReturnType<typeof parseSliceWalletCeremonyRevealMessage>
          try {
            reveal = parseSliceWalletCeremonyRevealMessage(value)
          } catch {
            return false
          }
          if (reveal.nonce !== message.nonce) {
            throw new Error("Slice Wallet reveal nonce does not match.")
          }
          surface.reveal()
          return true
        },
        parse: parseSliceWalletCeremonyRootResponse,
        port,
        surface,
        timeoutMs
      })
      if (response.nonce !== message.nonce) {
        throw new Error("Slice Wallet root response nonce does not match.")
      }
      if (response.type === "slice-wallet:ceremony-error") {
        throw toSliceWalletCeremonyError(response)
      }
      if (response.type === "slice-wallet:popup-required") {
        throw new SliceWalletUserGestureRequiredError(response.reason)
      }
      if (response.hash.toLowerCase() !== expectedHash.toLowerCase()) {
        throw new Error(
          "Slice Wallet root ceremony signed a different request."
        )
      }
      return response.signature
    }
    try {
      return await runSliceWalletCeremonyAttempt(() => run(resolvedMode, true))
    } catch (error) {
      if (!(error instanceof SliceWalletUserGestureRequiredError)) throw error
      return requireSliceWalletPopupGesture({
        broker: ceremonyBroker,
        kind: "root_sign",
        reason: error.reason,
        resume: () => runSliceWalletCeremonyAttempt(() => run("popup", false))
      })
    }
  }
