import { sliceWalletRecoveryStopLimits } from "../recoveryStopLimits"

/**
 * Every bound of the Slice relayer's own transactions. A relay request, an
 * operation it carries and each transaction sent for it stay within these,
 * whatever the account went through.
 *
 * Each gas cap is more than 1.5 times what the two-chain Anvil run measures
 * (`scripts/relay-two-chain-e2e.ts`, which fails otherwise). A deployment,
 * an installation or an operation sent alone executes with no more than
 * `transactionGas`, and a batch with no more than `batchGas`; a chain that
 * takes its data's cost on Ethereum out of the gas limit (Arbitrum) adds
 * that gas on top. Both chains of that run measure the same gas, so its
 * figures hold no P-256 verification in Solidity: a chain that verifies so
 * adds it to an installation and to an operation's validation.
 */
export const sliceWalletRelayLimits = {
  /** The operations one `handleOps` batch carries at most. */
  batchOperations: 8,
  /**
   * The gas one batch asks for at most: each operation's verification and
   * call limits and `operationOverheadGas`, summed. Under a quarter of
   * Ethereum's block, and of every rollup's.
   */
  batchGas: 8_000_000n,
  /** The chains one request names. */
  chains: 8,
  /**
   * A deployment or an installation is sent with its simulated gas and this
   * much room, and any transaction with the gas a chain takes for its data
   * and this much room.
   */
  gasHeadroom: { denominator: 100n, numerator: 125n },
  /**
   * The gas a transaction is sent with at most: KernelFactory's deployment
   * of an account, the hand-in of one device approval, and any transaction
   * at all.
   */
  deploymentGas: 1_500_000n,
  installationGas: 900_000n,
  transactionGas: 2_000_000n,
  /**
   * What Slice keeps of an operation the account pays for, by gas group
   * (`getSliceWalletRotationGroup`): the operation is priced `percent`
   * above what the relayer expects to pay for its gas, and where that comes
   * to less than `minimumWei` at the operation's signed limits, the
   * difference is added to its `preVerificationGas`, which EntryPoint
   * charges in full. A local chain is priced as a rollup.
   */
  margin: {
    l1: { minimumWei: 10_000_000_000_000n, percent: 15n },
    rollup: { minimumWei: 3_000_000_000_000n, percent: 15n }
  },
  /** The signed operations one request carries, one per chain at most. */
  operations: 4,
  /** What one operation may hold and ask for. */
  operation: {
    /** Bytes of `callData`: ten calls of an account change. */
    callData: 8_192,
    /**
     * Turning recovery on with sixteen guardians and the target's markers
     * (1,024,696 measured), and a change from one such method to another,
     * with room.
     */
    callGasLimit: 1_300_000n,
    /**
     * An operation the account pays for carries the chain's data fee and
     * Slice's minimum in it: the most any chain's envelope admits.
     */
    preVerificationGas: 500_000n,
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
  /**
   * What an operation's `preVerificationGas` covers besides its own bytes
   * (`perByteGas` each): the gas a `handleOps` transaction spends on it that
   * EntryPoint doesn't measure, the transaction's 21,000 and EntryPoint's
   * own handling of the operation, as if it were sent alone.
   * `AccountChangeGas.t.sol` measures 110,574 for an operation of 1,760
   * bytes, 147,817 for 3,968 and 237,624 for 8,160, all under this.
   */
  preVerificationGas: { fixedGas: 85_000n, perByteGas: 20n },
  /** The operations one chain's sender holds queued at most: 8 batches. */
  queuedOperations: 64,
  /** The gas the state read that ends a simulation takes at most. */
  readGas: 10_000_000n,
  /** Bytes of the JSON body accepted by both relay entrypoints. */
  requestBodyBytes: 98_304,
  /** Bytes of a status read's JSON body: `chains` reads of `statusSteps` ids. */
  statusBodyBytes: 8_192,
  /** The step ids a status read names on one chain. */
  statusSteps: 7,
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
  storedStops: sliceWalletRecoveryStopLimits.entries,
  /** Bytes of a terms read's JSON body. */
  termsBodyBytes: 1_024
} as const
