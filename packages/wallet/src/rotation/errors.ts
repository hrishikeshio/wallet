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
