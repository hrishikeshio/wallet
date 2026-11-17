const toRevocationError = <T>(error: T) =>
  error instanceof Error
    ? error
    : new Error("Wallet permission revocation failed unexpectedly.")

export const revokeSliceWalletGrantState = async ({
  clearSession,
  clearStored,
  uninstall
}: {
  clearSession: () => Promise<void>
  clearStored: () => void
  /** Resolves whether every grant was revoked onchain. */
  uninstall: () => Promise<boolean>
}) => {
  let revokedOnchain: boolean
  try {
    revokedOnchain = await uninstall()
  } catch (error) {
    // Preserve both persisted and frame state so revocation remains retryable.
    throw toRevocationError(error)
  }

  try {
    await clearSession()
  } catch (error) {
    // A confirmed onchain revocation is authoritative: persisted state can be
    // removed even if an unavailable signer frame cannot be cleaned up. A
    // grant never installed ends only when its key is deleted, so until then
    // both states stay for a retry.
    if (!revokedOnchain) throw toRevocationError(error)
  }

  clearStored()
}
