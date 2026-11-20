import type { Address, Hex } from "viem"

/**
 * The account no longer holds this execution key: it was uninstalled, or its
 * enable approval was spent or burned. Nothing was signed or sent with it;
 * the operation needs the account's root authority.
 */
export class SliceWalletExecutionKeyRemovedError extends Error {
  readonly code = "execution_key_removed"
  readonly account: Address
  readonly chainId: number
  readonly permissionId: Hex

  constructor({
    account,
    chainId,
    permissionId
  }: {
    account: Address
    chainId: number
    permissionId: Hex
  }) {
    super(
      `Wallet execution key ${permissionId} was removed from ${account} (execution_key_removed).`
    )
    this.name = "SliceWalletExecutionKeyRemovedError"
    this.account = account
    this.chainId = chainId
    this.permissionId = permissionId
  }
}

/**
 * The checkout key's last payment can still take this nonce: the chain
 * hasn't moved past it and its co-signature hasn't expired, two minutes at
 * most. Nothing was signed; the passkey pays this one.
 */
export class SliceWalletCheckoutKeyBusyError extends Error {
  readonly code = "checkout_key_busy"

  constructor() {
    super(
      "This checkout key's last payment is still pending (checkout_key_busy)."
    )
    this.name = "SliceWalletCheckoutKeyBusyError"
  }
}

// Its code, carried in the message across the signer frame.
const checkoutKeyBusyRejection = /\bcheckout_key_busy\b/

// Kernel v4 InvalidVid(bytes21), with or without its validation id.
const permissionRevokedRejection =
  /wallet_permission_not_found|invalid_wallet_permission|execution_key_removed|AA23 reverted:?\s+0x3ac16123(?:[0-9a-f]{64})?\b/i

const permissionExpiredRejection = /AA22 expired or not due/i
const permissionInstallRejection = /AA23 reverted:?\s+0x23a6725b\b/i // Kernel v4 ModuleInstallFailed().
const permissionValidationRejectionWithoutData = /AA23 reverted:?\s+0x\b/i

const getPermissionErrorMessage = (
  error: string | (Error & { details?: string })
) =>
  typeof error === "string" ? error : `${error.message} ${error.details ?? ""}`

type ErrorWithCause = Error & { cause: Error }

const hasErrorCause = (error: Error): error is ErrorWithCause =>
  "cause" in error && error.cause instanceof Error

/** Whether a removed execution key failed this operation, at any depth of its causes. */
export const isSliceWalletExecutionKeyRemovedError = <Value>(
  error: Value
): boolean => {
  const seen = new Set<Error>()
  let current: Error | null = error instanceof Error ? error : null
  while (current !== null && !seen.has(current)) {
    seen.add(current)
    if (current instanceof SliceWalletExecutionKeyRemovedError) return true
    current = hasErrorCause(current) ? current.cause : null
  }
  return false
}

export const getSliceWalletPermissionUnavailableReason = (
  error: string | (Error & { details?: string })
) => {
  if (isSliceWalletExecutionKeyRemovedError(error)) return "revoked" as const
  const message = getPermissionErrorMessage(error)
  if (permissionRevokedRejection.test(message)) return "revoked" as const
  if (permissionExpiredRejection.test(message)) return "expired" as const
  if (permissionInstallRejection.test(message)) return "invalid" as const
  if (permissionValidationRejectionWithoutData.test(message))
    return "invalid" as const
  if (checkoutKeyBusyRejection.test(message)) return "busy" as const
  return null
}
