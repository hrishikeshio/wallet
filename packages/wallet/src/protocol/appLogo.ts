/** Branding is display-only; invalid URLs must not prevent account access. */
export const resolveSliceWalletAppLogo = (
  value: string | undefined,
  origin: string
): string | undefined => {
  if (!value || value.length > 2048) return undefined
  try {
    const url = new URL(value, origin)
    const loopback = (hostname: string) =>
      ["localhost", "127.0.0.1", "[::1]"].includes(hostname)
    const local = loopback(new URL(origin).hostname) && loopback(url.hostname)
    if (
      (url.protocol !== "https:" && !(local && url.protocol === "http:")) ||
      url.username ||
      url.password ||
      url.hash
    )
      return undefined
    return url.href
  } catch {
    return undefined
  }
}
