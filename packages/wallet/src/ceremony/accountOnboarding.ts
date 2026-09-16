import type { SliceWalletProtocolValue } from "../protocol/index"
import type { SliceWalletAccountOnboarding } from "../types"
import { parseSliceWalletOnboardingDismissedMessage } from "./protocol"

/** The connected wallet and its optional success screen have separate lifetimes. */
export const createAccountOnboarding = () => {
  let pending: Promise<void> = Promise.resolve()
  let close = () => {}
  let owner: symbol | undefined
  const retain = ({
    port,
    surface,
    nonce
  }: Parameters<SliceWalletAccountOnboarding["retain"]>[0]) => {
    close()
    const token = Symbol("onboarding")
    owner = token
    pending = new Promise<void>((resolve) => {
      const finish = () => {
        if (owner !== token) return
        owner = undefined
        clearInterval(poll)
        port.removeEventListener("message", onMessage)
        port.close()
        surface.close()
        close = () => {}
        resolve()
      }
      const onMessage = (event: MessageEvent<SliceWalletProtocolValue>) => {
        try {
          if (
            parseSliceWalletOnboardingDismissedMessage(event.data).nonce ===
            nonce
          )
            finish()
        } catch {
          /* Unrelated or malformed messages cannot dismiss a surface. */
        }
      }
      const poll = setInterval(() => {
        if (surface.closed) finish()
      }, 100)
      port.addEventListener("message", onMessage)
      close = finish
    })
    return () => {
      if (owner === token) close()
    }
  }
  return {
    retain,
    wait: () => pending,
    close: () => close(),
    // Failed concurrent attempts may only dismiss the surface they retained.
    scope: (isCurrent = () => true): SliceWalletAccountOnboarding => {
      let release = () => {}
      return {
        retain: (input: Parameters<typeof retain>[0]) => {
          if (!isCurrent()) return false
          release = retain(input)
          return true
        },
        close: () => release()
      }
    }
  }
}
