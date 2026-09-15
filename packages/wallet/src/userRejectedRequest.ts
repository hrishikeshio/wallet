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

export const isWalletSelectionRequestedError = <Value>(
  error: Value
): boolean => {
  const seen = new Set<Error>()
  let current: Error | null = error instanceof Error ? error : null
  while (current && !seen.has(current)) {
    seen.add(current)
    if (
      hasErrorCode(current) &&
      current.code === 4001 &&
      current.message === walletSelectionMessage
    )
      return true
    current = hasErrorCause(current) ? current.cause : null
  }
  return false
}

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
    : code === "user_rejected"
      ? new SliceWalletUserRejectedRequestError(message)
      : new Error(message)
