export type SliceWalletCheckoutSurfaceObservation = {
  capturedAt: number
  items: readonly {
    name: string
    price: string
    productId: number
    quantity: string
    slicerId: number
    variant: string | null
    variantId: number
  }[]
  merchant: string
  summary: string
  version: 1
}
