const sameUrl = (candidate: string, target: string) => {
  try {
    return new URL(candidate).href === target
  } catch {
    return false
  }
}

/**
 * Whether an error came from the paymaster at `paymasterUrl`: its request
 * failed, or it answered with a JSON-RPC error. viem keeps the URL on either
 * error, somewhere along its causes, so a failure of the bundler or of the
 * account's signature never reads as the paymaster's.
 */
export const isSliceWalletPaymasterFailure = (
  error: unknown,
  paymasterUrl: string
) => {
  const target = new URL(paymasterUrl).href
  let current = error
  for (let depth = 0; depth < 16; depth += 1) {
    if (typeof current !== "object" || current === null) return false
    if (
      "url" in current &&
      typeof current.url === "string" &&
      sameUrl(current.url, target)
    )
      return true
    current = "cause" in current ? current.cause : undefined
  }
  return false
}
