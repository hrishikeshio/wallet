import { sliceWalletRecoveryStopLimits } from "../recoveryStopLimits"

/**
 * Every bound of the Slice relayer's own transactions. A relay request, an
 * operation it carries and each transaction sent for it stay within these,
 * whatever the account went through.
 *
 * Each gas cap is more than 1.5 times what the two-chain Anvil run measures
 * (`scripts/relay-two-chain-e2e.ts`, which fails otherwise), and no
 * transaction is sent with more than `transactionGas`. Both chains of that
 * run measure the same gas, so its figures hold no P-256 verification in
 * Solidity: a chain that verifies so adds it to an installation and to an
 * operation's validation.
 */
export const sliceWalletRelayLimits = {
  /** The chains one request names. */
  chains: 8,
  /** A deployment is sent with its simulated gas and this much room. */
  gasHeadroom: { denominator: 100n, numerator: 125n },
  /**
   * The gas a transaction is sent with at most: KernelFactory's deployment
   * of an account, the hand-in of one device approval, and any transaction
   * at all.
   */
  deploymentGas: 1_500_000n,
  installationGas: 900_000n,
  transactionGas: 2_000_000n,
  /** The signed operations one request carries, one per chain at most. */
  operations: 4,
  /** What one operation may hold and ask for. */
  operation: {
    /** Bytes of `callData`: ten calls of an account change. */
    callData: 8_192,
    callGasLimit: 1_000_000n,
    preVerificationGas: 100_000n,
    /** Bytes of `signature`: a device permission's passkey assertion. */
    signature: 2_048,
    verificationGasLimit: 800_000n
  },
  /**
   * Above an operation's signed verification and call gas, for EntryPoint's
   * own handling of it: EntryPoint wants the whole signed call gas on hand
   * before it calls the account.
   */
  operationOverheadGas: 200_000n,
  /** The approved passkeys one request asks to install. */
  passkeys: 4,
  /** The gas the state read that ends a simulation takes at most. */
  readGas: 10_000_000n,
  /** Bytes of the JSON body accepted by both relay entrypoints. */
  requestBodyBytes: 98_304,
  /**
   * What a zero-fee operation is signed with: the same limits on every
   * chain, so it needs no estimate and no chain to be reachable when it is
   * signed. Its fees are 0.
   */
  signedGas: {
    callGasLimit: 1_000_000n,
    preVerificationGas: 0n,
    verificationGasLimit: 800_000n
  },
  /** The stored stops one chain's plan considers: an account keeps as many. */
  storedStops: sliceWalletRecoveryStopLimits.entries
} as const
