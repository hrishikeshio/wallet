import type { SliceWalletRotationChainOutcome } from "../types/rotation"

/**
 * The recovery's request can't go ahead: one of the account's passkeys
 * cancelled its proposal, or burned its nonce so neither of its operations
 * can run (`cancelled`), or its window to execute closed (`expired`).
 * Starting over (`propose({ restart: true })`) makes a new request.
 */
export class SliceWalletRecoveryCancelledError extends Error {
  readonly reason: "cancelled" | "expired"
  constructor(reason: "cancelled" | "expired") {
    super(
      reason === "cancelled"
        ? "This recovery was cancelled with one of the account’s passkeys. You can start it again."
        : "This recovery expired before it was finished. You can start it again."
    )
    this.name = "SliceWalletRecoveryCancelledError"
    this.reason = reason
  }
}

/** A chain a recovery step hasn't reached, and why. */
export type SliceWalletRecoveryIncompleteChain = {
  chainId: number
  chainName: string
  error?: string
  status: SliceWalletRotationChainOutcome["status"] | "reverted"
}

/**
 * A recovery step that didn't run on every chain: nothing presents it as
 * done. What it signed stays journaled, so running the step again carries
 * it to the chains it missed without a new signature.
 */
export class SliceWalletRecoveryIncompleteError extends Error {
  readonly chains: readonly SliceWalletRecoveryIncompleteChain[]
  constructor(
    lead: string,
    chains: readonly SliceWalletRecoveryIncompleteChain[]
  ) {
    super(
      `${lead} ${chains
        .map(
          ({ chainName, error, status }) => `${chainName}: ${error ?? status}`
        )
        .join("; ")}`
    )
    this.chains = chains
    this.name = "SliceWalletRecoveryIncompleteError"
  }
}
