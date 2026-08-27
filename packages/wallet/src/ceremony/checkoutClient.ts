import type { Hex } from "viem"
import { getUserOperationHash } from "viem/account-abstraction"
import { type SliceWalletProtocolValue, sliceKernelConfig } from "../protocol"
import type {
  SliceWalletCeremonyMode,
  SliceWalletCheckoutCeremonyAuthorization,
  SliceWalletCheckoutCeremonyContextProof,
  SliceWalletCheckoutCeremonyRequest,
  SliceWalletUnsignedUserOperation
} from "../types"
import type { SliceWalletCheckoutCeremonyClient } from "../types/permission"
import { SliceWalletUserRejectedRequestError } from "../userRejectedRequest"
import { parseSliceWalletCheckoutCeremonyApprovedMessage } from "./checkoutProtocol"
import {
  createSliceWalletCeremonyNonce,
  openSliceWalletCeremonyChannel
} from "./popup"
import { parseSliceWalletCeremonyResponse } from "./protocol"

const sameOptionalAddress = (
  left: `0x${string}` | undefined,
  right: `0x${string}` | undefined
) => left?.toLowerCase() === right?.toLowerCase()

const sameOptionalHex = (left: Hex | undefined, right: Hex | undefined) =>
  left?.toLowerCase() === right?.toLowerCase()

const matchesAuthorizedCheckout = (
  previous: SliceWalletUnsignedUserOperation,
  next: SliceWalletUnsignedUserOperation
) =>
  previous.sender.toLowerCase() === next.sender.toLowerCase() &&
  previous.nonce === next.nonce &&
  previous.callData.toLowerCase() === next.callData.toLowerCase() &&
  sameOptionalAddress(previous.factory, next.factory) &&
  sameOptionalHex(previous.factoryData, next.factoryData) &&
  sameOptionalAddress(previous.paymaster, next.paymaster)

export const createSliceWalletCheckoutCeremonyClient = ({
  account,
  authorization,
  chainId,
  createContextProof,
  document,
  idOrigin,
  mode = "auto",
  window
}: {
  account: `0x${string}`
  authorization: SliceWalletCheckoutCeremonyAuthorization
  chainId: number
  createContextProof?: (
    ceremonyNonce: Hex
  ) => Promise<SliceWalletCheckoutCeremonyContextProof>
  document?: Document
  idOrigin: string
  mode?: SliceWalletCeremonyMode
  window: Window
}): SliceWalletCheckoutCeremonyClient => {
  let active:
    | {
        approved: boolean
        nonce: Hex
        port: MessagePort
        preparedUserOperation: SliceWalletUnsignedUserOperation
        surface: { close: () => void; readonly closed: boolean }
        terminal: boolean
        userOperationHash: Hex
      }
    | undefined

  const closeSession = (session = active) => {
    if (session === undefined) return
    session.port.close()
    session.surface.close()
    if (active === session) active = undefined
  }

  const close = () => closeSession()

  const authorize = async (
    userOperation: SliceWalletUnsignedUserOperation,
    simulationSignature?: Hex
  ) => {
    const userOperationHash = getUserOperationHash({
      chainId,
      entryPointAddress: sliceKernelConfig.entryPoint,
      entryPointVersion: "0.9",
      userOperation: { ...userOperation, signature: "0x" }
    })
    if (
      active !== undefined &&
      !active.surface.closed &&
      active.approved &&
      !active.terminal &&
      matchesAuthorizedCheckout(active.preparedUserOperation, userOperation)
    ) {
      active.preparedUserOperation = userOperation
      active.userOperationHash = userOperationHash
      return
    }
    close()
    const nonce = createSliceWalletCeremonyNonce(window)
    const channel = await openSliceWalletCeremonyChannel({
      document,
      idOrigin,
      mode,
      nonce,
      path: `/ceremony/checkout?account=${account}&chainId=${chainId}&grantKind=checkout`,
      popupName: "slice-wallet-checkout",
      window
    })
    let contextProof: SliceWalletCheckoutCeremonyContextProof | undefined
    try {
      contextProof = await createContextProof?.(nonce)
    } catch (error) {
      channel.port.close()
      channel.surface.close()
      throw error
    }
    const session = {
      approved: false,
      nonce,
      port: channel.port,
      preparedUserOperation: userOperation,
      surface: channel.surface,
      terminal: false,
      userOperationHash
    }
    active = session
    channel.port.postMessage({
      account,
      authorization,
      ...(contextProof === undefined ? {} : { contextProof }),
      chainId,
      nonce,
      ...(simulationSignature === undefined ? {} : { simulationSignature }),
      type: "slice-wallet:checkout-request",
      userOperation,
      userOperationHash,
      version: 1
    } satisfies SliceWalletCheckoutCeremonyRequest)

    await new Promise<void>((resolve, reject) => {
      const cleanup = () => {
        clearInterval(closed)
        clearTimeout(timeout)
        channel.port.removeEventListener("message", onMessage)
      }
      const closed = setInterval(() => {
        if (!channel.surface.closed) return
        cleanup()
        closeSession(session)
        reject(new SliceWalletUserRejectedRequestError())
      }, 100)
      const timeout = setTimeout(() => {
        cleanup()
        closeSession(session)
        reject(new Error("Slice checkout approval timed out."))
      }, 5 * 60_000)
      const onMessage = (event: MessageEvent<SliceWalletProtocolValue>) => {
        try {
          const approved = parseSliceWalletCheckoutCeremonyApprovedMessage(
            event.data
          )
          if (
            active !== session ||
            approved.nonce !== nonce ||
            approved.userOperationHash.toLowerCase() !==
              userOperationHash.toLowerCase()
          ) {
            throw new Error("Checkout approval does not match the operation.")
          }
          session.approved = true
          cleanup()
          resolve()
        } catch {
          try {
            const response = parseSliceWalletCeremonyResponse(event.data)
            if (response.type !== "slice-wallet:ceremony-error") return
            if (response.nonce !== nonce) return
            cleanup()
            closeSession(session)
            reject(
              response.code === "user_rejected"
                ? new SliceWalletUserRejectedRequestError()
                : new Error(response.message)
            )
          } catch {}
        }
      }
      channel.port.addEventListener("message", onMessage)
    })
  }

  const update: SliceWalletCheckoutCeremonyClient["update"] = (
    status,
    details = {}
  ) => {
    if (active === undefined || active.surface.closed) return
    const session = active
    session.port.postMessage({
      ...details,
      nonce: session.nonce,
      status,
      type: "slice-wallet:checkout-status",
      userOperationHash: details.userOperationHash ?? session.userOperationHash,
      version: 1
    })
    if (status === "confirmed" || status === "failed") {
      session.terminal = true
      window.setTimeout(
        () => closeSession(session),
        status === "confirmed" ? 8_000 : 2_000
      )
    }
  }

  return { authorize, close, update }
}
