/** An operation violates an explicit wallet validation rule, not a runtime failure. */
export class SliceWalletOperationValidationError extends Error {
  override name = "SliceWalletOperationValidationError"
}
