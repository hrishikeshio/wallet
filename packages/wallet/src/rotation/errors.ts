/** Raised by a payer whose chain can't cover an operation's prefund. */
export class SliceWalletRotationUnfundedError extends Error {
  readonly chainId: number
  readonly shortfall: bigint
  constructor({
    chainId,
    message,
    shortfall
  }: {
    chainId: number
    message: string
    shortfall: bigint
  }) {
    super(message)
    this.chainId = chainId
    this.name = "SliceWalletRotationUnfundedError"
    this.shortfall = shortfall
  }
}

/**
 * Raised by a payer that can't send an operation charging no fee (a
 * recovery operation): a bundler is paid through the fee, so only a payer
 * that sends handleOps itself can include it. Until one does, every later
 * entry waits on that chain.
 */
export class SliceWalletRotationRelayRequiredError extends Error {
  readonly chainId: number
  constructor({ chainId, message }: { chainId: number; message: string }) {
    super(message)
    this.chainId = chainId
    this.name = "SliceWalletRotationRelayRequiredError"
  }
}
