const sameUrl = (candidate: string, target: string) => {
  try {
    return new URL(candidate).href === target
  } catch {
    return false
  }
}

/**
 * The error, along `error`'s causes, that the paymaster at `paymasterUrl`
 * raised: its request failed, or it answered with a JSON-RPC error. viem keeps
 * the URL on either, so a failure of the bundler or of the account's
 * signature never reads as the paymaster's.
 */
const findPaymasterFailure = (error: unknown, paymasterUrl: string) => {
  const target = new URL(paymasterUrl).href
  let current = error
  for (let depth = 0; depth < 16; depth += 1) {
    if (typeof current !== "object" || current === null) return undefined
    if (
      "url" in current &&
      typeof current.url === "string" &&
      sameUrl(current.url, target)
    )
      return current
    current = "cause" in current ? current.cause : undefined
  }
  return undefined
}

/** Whether an error came from the paymaster at `paymasterUrl`. */
export const isSliceWalletPaymasterFailure = (
  error: unknown,
  paymasterUrl: string
) => findPaymasterFailure(error, paymasterUrl) !== undefined

/** The longest pause kept, whatever a paymaster asks. */
const maximumPauseMs = 60 * 60_000
/** Until when each Slice ID paymaster said it sponsors nothing on its chain. */
const pausedUntil = new Map<string, number>()

/**
 * Whether Slice ID's paymaster at `paymasterUrl` said it sponsors no
 * operation on its chain for now. The wallet then sends unsponsored without
 * asking it, until the time it named.
 */
export const isSliceIdSponsorshipPaused = (
  paymasterUrl: string,
  now = Date.now()
) => {
  const key = new URL(paymasterUrl).href
  const until = pausedUntil.get(key)
  if (until === undefined) return false
  if (until > now) return true
  pausedUntil.delete(key)
  return false
}

/**
 * Keeps the pause a failure of Slice ID's paymaster names: its JSON-RPC
 * error's `data.retryAfter`, in seconds, which it sends when no provider
 * serves the chain's EntryPoint for now. A refusal of one operation names
 * none, and pauses nothing.
 */
export const keepSliceIdSponsorshipPause = (
  error: unknown,
  paymasterUrl: string,
  now = Date.now()
) => {
  const failure = findPaymasterFailure(error, paymasterUrl)
  if (
    failure === undefined ||
    !("data" in failure) ||
    typeof failure.data !== "object" ||
    failure.data === null ||
    !("retryAfter" in failure.data)
  )
    return
  const seconds = Number(failure.data.retryAfter)
  if (!Number.isFinite(seconds) || seconds <= 0) return
  pausedUntil.set(
    new URL(paymasterUrl).href,
    now + Math.min(seconds * 1000, maximumPauseMs)
  )
}

/**
 * Slice ID's paymaster refused an operation a page showed as sponsored
 * before preparing it: nothing was signed or sent. The page shows the fee
 * the account pays, and asks again before it sends unsponsored.
 */
export class SliceIdSponsorshipRefusedError extends Error {
  constructor(options?: ErrorOptions) {
    super("Slice ID doesn't cover this network fee now.", options)
    this.name = "SliceIdSponsorshipRefusedError"
  }
}

/**
 * Runs `run` with Slice ID's paymaster at `paymasterUrl`, and again without
 * one where that paymaster sponsors nothing (an operation its policy
 * refuses, a provider's limit for the account reached, or no provider serving the
 * chain yet): the account then pays its own gas. A paymaster answers while
 * the operation is prepared, before it is signed, so `run` prepares from
 * scratch and may sign and send. While a pause the paymaster named lasts,
 * `run` goes unsponsored at once. Without a paymaster URL, `run` goes
 * unsponsored. Slice ID's paymaster is meant here, and an app's own only for
 * a grant whose account pays the fees its app doesn't: otherwise an app's
 * paymaster is never dropped.
 *
 * A page that showed the operation as sponsored before preparing it passes
 * `unsponsored: "review"`: a refusal, or a pause that lasts, then throws
 * `SliceIdSponsorshipRefusedError` instead of running unsponsored, so the
 * person sees the fee before any passkey prompt for it.
 */
export const withSliceIdSponsorship = async <Result>(
  paymasterUrl: string | undefined,
  run: (paymasterUrl: string | undefined) => Promise<Result>,
  { unsponsored = "send" }: { unsponsored?: "review" | "send" } = {}
): Promise<Result> => {
  if (paymasterUrl === undefined) return run(undefined)
  if (isSliceIdSponsorshipPaused(paymasterUrl)) {
    // A page that showed the operation as sponsored shows the fee first.
    if (unsponsored === "review") throw new SliceIdSponsorshipRefusedError()
    return run(undefined)
  }
  try {
    return await run(paymasterUrl)
  } catch (error) {
    if (!isSliceWalletPaymasterFailure(error, paymasterUrl)) throw error
    keepSliceIdSponsorshipPause(error, paymasterUrl)
    if (unsponsored === "review")
      throw new SliceIdSponsorshipRefusedError({ cause: error })
    return run(undefined)
  }
}
