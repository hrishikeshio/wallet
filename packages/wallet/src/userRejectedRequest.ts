export class SliceWalletUserRejectedRequestError extends Error {
  readonly code = 4001

  constructor(message = "User rejected the request") {
    super(message)
    this.name = "SliceWalletUserRejectedRequestError"
  }
}

const userRejectedRequestPattern =
  /(?:user (?:rejected|denied)(?: the)? (?:request|transaction(?: signature)?)|(?:request|transaction(?: signature)?) (?:rejected|denied) by user)/i

const walletSelectionMessage = "User requested wallet selection."
const connectedWalletMessage = "User chose the connected wallet."
const signOutMessage = "User asked to sign out."

/** Whether `error`, or an error it wraps, is the rejection saying `message`. */
const isRejectionSaying = <Value>(error: Value, message: string): boolean => {
  const seen = new Set<Error>()
  let current: Error | null = error instanceof Error ? error : null
  while (current && !seen.has(current)) {
    seen.add(current)
    if (
      hasErrorCode(current) &&
      current.code === 4001 &&
      current.message === message
    )
      return true
    current = hasErrorCause(current) ? current.cause : null
  }
  return false
}

export const isWalletSelectionRequestedError = <Value>(error: Value) =>
  isRejectionSaying(error, walletSelectionMessage)

/**
 * Whether the person continued with the external wallet already connected
 * to the app: Slice ID's sheet for that wallet's sign-in offers it, after
 * showing the access. Any other caller reads it as a rejection.
 */
export const isConnectedWalletRequestedError = <Value>(error: Value) =>
  isRejectionSaying(error, connectedWalletMessage)

/**
 * Whether the person chose to sign out of the app instead of signing in:
 * Slice ID's sheet for an app the wallet is already connected to offers it.
 * Any other caller reads it as a rejection.
 */
export const isSignOutRequestedError = <Value>(error: Value) =>
  isRejectionSaying(error, signOutMessage)

type ErrorWithCode = Error & { code: number }
type ErrorWithCause = Error & { cause: Error }

const hasErrorCode = (error: Error): error is ErrorWithCode =>
  "code" in error && typeof error.code === "number"

const hasErrorCause = (error: Error): error is ErrorWithCause =>
  "cause" in error && error.cause instanceof Error

export const isUserRejectedRequestError = <Value>(error: Value) => {
  if (typeof error === "string") {
    return userRejectedRequestPattern.test(error)
  }

  if (!(error instanceof Error)) {
    return false
  }

  const seen = new Set<Error>()
  let currentError: Error | null = error

  while (currentError && !seen.has(currentError)) {
    seen.add(currentError)

    if (
      userRejectedRequestPattern.test(currentError.message) ||
      (hasErrorCode(currentError) && currentError.code === 4001)
    ) {
      return true
    }

    currentError = hasErrorCause(currentError) ? currentError.cause : null
  }

  return false
}

export const toSliceWalletCeremonyError = ({
  code,
  message
}: {
  code: string
  message: string
}) =>
  code === "wallet_selection_requested"
    ? new SliceWalletUserRejectedRequestError(walletSelectionMessage)
    : code === "connected_wallet_requested"
      ? new SliceWalletUserRejectedRequestError(connectedWalletMessage)
      : code === "sign_out_requested"
        ? new SliceWalletUserRejectedRequestError(signOutMessage)
        : code === "user_rejected"
          ? new SliceWalletUserRejectedRequestError(message)
          : new Error(message)
