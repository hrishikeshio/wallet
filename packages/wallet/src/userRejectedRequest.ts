export class SliceWalletUserRejectedRequestError extends Error {
  readonly code = 4001

  constructor(message = "User rejected the request") {
    super(message)
    this.name = "SliceWalletUserRejectedRequestError"
  }
}

const userRejectedRequestPattern =
  /(?:user (?:rejected|denied)(?: the)? (?:request|transaction(?: signature)?)|(?:request|transaction(?: signature)?) (?:rejected|denied) by user)/i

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
  code === "user_rejected"
    ? new SliceWalletUserRejectedRequestError(message)
    : new Error(message)
