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

/** Read the connected page, not a server-fetched copy of its home page.
 * Branding is untrusted decoration and never supplies the connected origin.
 * Icons may sit anywhere in the document: Next.js streams a dynamic page's
 * metadata into `<body>`. The head's come first in document order. */
export const discoverSliceWalletAppLogo = (page: {
  baseURI: string
  querySelectorAll(selector: string): ArrayLike<{
    rel: string
    type: string
    getAttribute(name: string): string | null
  }>
}): string | undefined => {
  const candidates = Array.from(page.querySelectorAll("link[rel][href]"))
    .filter((link) =>
      link.rel
        .toLowerCase()
        .split(/\s+/)
        .some((rel) =>
          ["icon", "apple-touch-icon", "apple-touch-icon-precomposed"].includes(
            rel
          )
        )
    )
    .slice(0, 32)
    .flatMap((link) => {
      const href = resolveSliceWalletAppLogo(
        link.getAttribute("href") ?? undefined,
        page.baseURI
      )
      if (!href) return []
      const score =
        link.type.toLowerCase() === "image/svg+xml" ||
        /\.svg(?:[?]|$)/i.test(href)
          ? 4
          : Math.max(
              0,
              ...(link.getAttribute("sizes") ?? "").split(/\s+/).map((size) => {
                if (size.toLowerCase() === "any") return 3
                const match = /^(\d+)x(\d+)$/i.exec(size)
                if (!match || match[1] !== match[2]) return 0
                const width = Number(match[1])
                return width >= 512 ? 1 + 512 / width : width / 512
              })
            )
      return [{ href, score }]
    })
  return candidates.sort((a, b) => b.score - a.score)[0]?.href
}
