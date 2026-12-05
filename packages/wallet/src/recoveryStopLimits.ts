/**
 * The bounds of an account's stored stops: how many entries it keeps beside
 * its target, and the call data and the signature of each. A one-prompt stop
 * is 612 bytes of call data; the evidence of a fee-paying stop is a cancel
 * and two burns for each request it ended.
 */
export const sliceWalletRecoveryStopLimits = {
  /** Bytes of an entry's `callData`. */
  callDataBytes: 4_096,
  /** The entries one account keeps. */
  entries: 8,
  /** Bytes of an entry's `signature`: three owners' approvals, each with its leanSPHINCS signature. */
  signatureBytes: 32_768
} as const
