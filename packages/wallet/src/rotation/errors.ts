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
