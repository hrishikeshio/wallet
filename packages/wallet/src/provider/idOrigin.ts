export const sliceWalletDefaultIdOrigin = "https://id.slice.so"

const sliceWalletStagingIdOrigin = "https://staging-id.slice.so"

export const isSliceWalletLoopbackOrigin = (value: string) => {
  try {
    const url = new URL(value)
    return (
      url.origin === value &&
      (url.protocol === "http:" || url.protocol === "https:") &&
      (url.hostname === "localhost" || url.hostname === "127.0.0.1")
    )
  } catch {
    return false
  }
}

export const resolveSliceWalletIdOrigin = (
  value: string = sliceWalletDefaultIdOrigin
) => {
  if (
    value !== sliceWalletDefaultIdOrigin &&
    value !== sliceWalletStagingIdOrigin &&
    !isSliceWalletLoopbackOrigin(value)
  ) {
    throw new Error(
      "Slice Wallet idOrigin must use an official Slice ID or loopback development origin."
    )
  }
  return value
}
