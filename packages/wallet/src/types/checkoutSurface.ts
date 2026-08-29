/**
 * Values attested by a wallet-controlled observer from the currently visible
 * checkout surface. Page code must not construct this observation directly.
 */
export type SliceWalletCheckoutSurfaceObservation = {
  capturedAt: number
  items: readonly {
    name: string
    /** Exact visible fiat or token line total. */
    price: string
    productId: number
    quantity: string
    slicerId: number
    variant: string | null
    variantId: number
  }[]
  /** Required when the trusted checkout contains more than one store. */
  storeNames?: readonly string[]
  summary: string
  version: 1
}
