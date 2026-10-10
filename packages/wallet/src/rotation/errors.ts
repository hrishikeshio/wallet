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

/**
 * Raised when a chain's history of the account's replayable operations
 * can't be read whole: a read failed, the account has code but no
 * deployment to start from, an operation isn't a rotation, or the
 * EntryPoint's nonces count more than was read. Nothing is trusted from, or
 * sent to, that chain.
 */
export class SliceWalletRotationHistoryError extends Error {
  readonly chainId: number | undefined
  constructor(message: string, chainId?: number) {
    super(message)
    this.chainId = chainId
    this.name = "SliceWalletRotationHistoryError"
  }
}

/** Raised when the chains trusted to anchor the log disagree with each other. */
export class SliceWalletRotationForkError extends Error {
  constructor(message: string) {
    super(message)
    this.name = "SliceWalletRotationForkError"
  }
}
