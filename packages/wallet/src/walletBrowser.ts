/**
 * A wallet on the page, as a wallet's own browser injects one before the page
 * loads: `window.ethereum`, or an EIP-6963 announcement, which wallets make
 * synchronously when asked.
 */
export const hasInjectedWallet = (window: Window) => {
  if (Reflect.get(window, "ethereum") != null) return true
  let announced = false
  const onAnnounce = () => {
    announced = true
  }
  window.addEventListener("eip6963:announceProvider", onAnnounce)
  try {
    window.dispatchEvent(new Event("eip6963:requestProvider"))
  } finally {
    window.removeEventListener("eip6963:announceProvider", onAnnounce)
  }
  return announced
}

/**
 * A wallet app's own browser: a wallet on a touch-first page. Desktop browsers
 * carry wallet extensions, phone browsers rarely do, so a wallet where the
 * main pointer is a finger means the page runs inside the wallet app. Its
 * people sign in with that wallet, and it opens no second window.
 */
export const isWalletAppBrowser = (window: Window) =>
  typeof window.matchMedia === "function" &&
  window.matchMedia("(pointer: coarse) and (hover: none)").matches &&
  hasInjectedWallet(window)
