export type SliceWalletRpcValue =
  | boolean
  | null
  | number
  | string
  | readonly SliceWalletRpcValue[]
  | { readonly [key: string]: SliceWalletRpcValue }
