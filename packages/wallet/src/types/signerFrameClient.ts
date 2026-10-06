/**
 * Connects to (or leases) Slice ID's signer frame from the app's document.
 * Apart from `frame.ts`, which server runtimes without DOM types reach.
 */
export type ConnectSliceWalletSignerFrameParameters = {
  appOrigin?: string
  document: Document
  timeoutMs?: number
  window: Window
}
