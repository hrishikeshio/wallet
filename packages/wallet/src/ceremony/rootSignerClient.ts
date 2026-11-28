import { type Address, type Hex, isAddressEqual } from "viem"
import { readSliceWalletGrantRevocation } from "../appAccountCalls"
import { decodeSliceWalletRootUserOperationCalls } from "../protocol/calls"
import { isSliceWalletManagementEndUpdate } from "../protocol/execution"
import type {
  SliceWalletPermissionAuthorization,
  SliceWalletProtocolValue
} from "../protocol/index"
import type {
  CreateSliceWalletCeremonyRootSignerParameters,
  SliceWalletCeremonyRootSignRequest,
  SliceWalletExtensionRoute,
  SliceWalletGrantRevocationProof,
  SliceWalletRootSignatureRequest,
  SliceWalletRootSigner
} from "../types"
import { toSliceWalletCeremonyError } from "../userRejectedRequest"
import {
  requireSliceWalletPopupGesture,
  SliceWalletUserGestureRequiredError
} from "./broker"
import { isMatchingAuthorization } from "./client"
import {
  createSliceWalletCeremonyNonce,
  openSliceWalletCeremonyChannel,
  resolveSliceWalletCeremonyMode,
  runSliceWalletCeremonyAttempt,
  waitForSliceWalletCeremonyMessage
} from "./popup"
import {
  parseSliceWalletCeremonyResponse,
  parseSliceWalletCeremonyRevealMessage,
  parseSliceWalletCeremonyRootResponse
} from "./protocol"

/**
 * Slice ID enabled the store-management key offered with a root operation in
 * place of signing it: nothing was signed or sent, and `authorization` is the
 * key's, ending when the person chose, for the app to register.
 */
export class SliceWalletManagementOfferAcceptedError extends Error {
  readonly authorization: SliceWalletPermissionAuthorization

  constructor({
    authorization
  }: {
    authorization: SliceWalletPermissionAuthorization
  }) {
    super(
      "Slice ID enabled store management in place of signing the operation."
    )
    this.name = "SliceWalletManagementOfferAcceptedError"
    this.authorization = authorization
  }
}

type ErrorWithCause = Error & { cause: Error }

const hasErrorCause = (error: Error): error is ErrorWithCause =>
  "cause" in error && error.cause instanceof Error

/**
 * The authorization of an accepted store-management offer, at any depth of
 * an error's causes, or null when the error is not one.
 */
export const readSliceWalletManagementOfferAuthorization = <Value>(
  error: Value
): SliceWalletPermissionAuthorization | null => {
  const seen = new Set<Error>()
  let current: Error | null = error instanceof Error ? error : null
  while (current !== null && !seen.has(current)) {
    seen.add(current)
    if (current instanceof SliceWalletManagementOfferAcceptedError)
      return current.authorization
    current = hasErrorCause(current) ? current.cause : null
  }
  return null
}

const isAuthorizationMessage = (value: SliceWalletProtocolValue) =>
  typeof value === "object" &&
  value !== null &&
  !Array.isArray(value) &&
  Reflect.get(value, "type") === "slice-wallet:ceremony-authorization"

/**
 * The app grants a root user operation revokes, with the call data their
 * proofs bind, or null when it revokes none. Read from the call data alone:
 * calls Kernel can't decode revoke nothing, and the window refuses them.
 */
const readRootGrantRevocation = ({
  account,
  request
}: {
  account: Address
  request: SliceWalletRootSignatureRequest
}) => {
  if (request.purpose !== "user_operation") return null
  const { callData } = request.userOperation
  let permissions: ReturnType<typeof readSliceWalletGrantRevocation>
  try {
    permissions = readSliceWalletGrantRevocation({
      account,
      calls: decodeSliceWalletRootUserOperationCalls({ account, callData })
    })
  } catch {
    return null
  }
  return permissions === null || permissions.length === 0
    ? null
    : { callData, permissionIds: permissions.map(({ id }) => id) }
}

export const createSliceWalletCeremonyRootSigner =
  ({
    account,
    afterBlock,
    ceremonyBroker,
    ceremonyMode = "popup",
    chainId,
    document,
    inlineMount,
    prepareRequest,
    readManagementOffer,
    signGrantRevocationProofs,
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
    // An operation that revokes app grants carries each one's proof, signed
    // locally by the grant's own session key: no prompt and no request, and
    // a missing key fails here, before any window opens. Any other request
    // reaches the window without waiting on anything.
    const revocation = readRootGrantRevocation({ account, request })
    let grantRevocationProofs:
      | readonly SliceWalletGrantRevocationProof[]
      | undefined
    if (revocation !== null) {
      if (signGrantRevocationProofs === undefined)
        throw new Error(
          "Revoking a wallet permission needs its key, which this app doesn't hold."
        )
      grantRevocationProofs = await signGrantRevocationProofs(revocation)
    }
    // The store-management key offered with this operation, read once: a
    // popup continuation or a restart offers the same one.
    const managementOffer =
      request.purpose === "user_operation" && inlineMount === undefined
        ? (readManagementOffer?.(request) ?? null)
        : null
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
              mode: ceremonyMode,
              window
            })
          : undefined
      nonce = warm?.nonce ?? nonce ?? createSliceWalletCeremonyNonce(window)
      const message = {
        account,
        ...(afterBlock === undefined || request.purpose !== "user_operation"
          ? {}
          : { afterBlock }),
        chainId,
        ...(extensionRoute == null ? {} : { extensionRoute }),
        ...(grantRevocationProofs === undefined
          ? {}
          : { grantRevocationProofs }),
        ...(managementOffer === null
          ? {}
          : { managementOffer: { signerId: managementOffer.signerId } }),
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
        // With an offer, Slice ID answers either with the signature or, the
        // key enabled in its place, with the key's authorization.
        parse: (value) =>
          managementOffer !== null && isAuthorizationMessage(value)
            ? parseSliceWalletCeremonyResponse(value)
            : parseSliceWalletCeremonyRootResponse(value),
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
      if (response.type === "slice-wallet:ceremony-authorizations") {
        throw new Error("Root signature response is invalid.")
      }
      if (response.type === "slice-wallet:ceremony-authorization") {
        // The offered key, with the end the person chose in the review where
        // Slice ID moved it there.
        const enabled =
          managementOffer !== null &&
          isSliceWalletManagementEndUpdate(
            response.authorization.session,
            managementOffer
          )
            ? response.authorization.session
            : managementOffer
        if (
          enabled === null ||
          !isMatchingAuthorization(
            response.authorization,
            enabled,
            window.location.origin
          )
        ) {
          throw new Error(
            "Slice Wallet root ceremony returned an invalid authorization."
          )
        }
        throw new SliceWalletManagementOfferAcceptedError({
          authorization: response.authorization
        })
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
