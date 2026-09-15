import type { Hex } from "viem"
import type { SliceWalletProtocolValue } from "../protocol/index"
import type { openSliceWalletCeremonyChannel } from "./popup"

/** The connected wallet and its optional success screen have separate lifetimes. */
export const createAccountOnboarding = () => {
  let pending: Promise<void> = Promise.resolve()
  let close = () => {}
  const retain = ({
    port,
    surface,
    nonce
  }: Awaited<ReturnType<typeof openSliceWalletCeremonyChannel>> & {
    nonce: Hex
  }) => {
    close()
    pending = new Promise<void>((resolve) => {
      const finish = () => {
        clearInterval(poll)
        port.removeEventListener("message", onMessage)
        port.close()
        surface.close()
        close = () => {}
        resolve()
      }
      const onMessage = (event: MessageEvent<SliceWalletProtocolValue>) => {
        const value = event.data
        if (
          value &&
          typeof value === "object" &&
          "type" in value &&
          "nonce" in value &&
          "version" in value &&
          value.type === "slice-wallet:onboarding-dismissed" &&
          value.nonce === nonce &&
          value.version === 1
        )
          finish()
      }
      const poll = setInterval(() => {
        if (surface.closed) finish()
      }, 100)
      port.addEventListener("message", onMessage)
      close = finish
    })
  }
  return { retain, wait: () => pending, close: () => close() }
}
