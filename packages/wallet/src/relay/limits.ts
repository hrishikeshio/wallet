import { sliceWalletRecoveryStopLimits } from "../recoveryStopLimits"

/**
 * The catch-up copies one chain's plan sends at most: before a chain's own
 * operation, or alone where Slice sponsors the chain.
 */
const copies = 16

/**
 * Every bound of the Slice relayer's own transactions. A relay request, an
 * operation it carries and each transaction sent for it stay within these,
 * whatever the account went through.
 *
 * Each gas cap is more than 1.5 times what the two-chain Anvil run measures
 * (`scripts/relay-two-chain-e2e.ts`, which fails otherwise). A deployment
 * or an operation sent alone executes with no more than `transactionGas`,
 * and a batch with no more than `batchGas`; a chain that takes its data's
 * cost on Ethereum out of the gas limit (Arbitrum) adds that gas on top.
 * Both chains of that run measure the same gas, so its figures hold no
 * P-256 verification in Solidity: a chain that verifies so adds it to an
 * operation's validation.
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
   * The catch-up copies one chain's plan sends at most. Where Slice
   * sponsors the chain, one with the account's code that lacks more takes
   * the rest from the next request, and one without it is deployed only
   * with every copy it lacks; a chain's own operation goes behind no more
   * than these, and a chain that lacks more takes none.
   */
  copies,
  /**
   * A deployment is sent with its simulated gas and this much room, and any
   * transaction with the gas a chain takes for its data and this much room.
   */
  gasHeadroom: { denominator: 100n, numerator: 125n },
  /**
   * The gas a transaction is sent with at most: KernelFactory's deployment
   * of an account, and any transaction at all.
   */
  deploymentGas: 1_500_000n,
  transactionGas: 2_500_000n,
  /**
   * What Slice keeps of an operation the account pays for, on Ethereum
   * (`l1`) and on a rollup: the operation is priced `percent`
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
  operations: 8,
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
     * An operation the account pays for carries the chain's data fee,
     * Slice's minimum and what it repays for other chains' operations
     * (`coverSliceWalletAccountChangeOperations`) in it: the most any chain's
     * envelope admits. EntryPoint charges it in full, and the envelopes'
     * caps in ETH bound what it costs.
     */
    preVerificationGas: 5_000_000n,
    /**
     * Bytes of `signature`: three owners' approvals, each by both of its
     * keys (about 8.2 KiB, 9.5 KiB at the widest measured), with the roots
     * and proofs of one approval of several operations.
     */
    signature: 32_768,
    /**
     * A passkey's approval checked without the P-256 precompile, and, for a
     * chain's own operation that deploys the account, its creation with a
     * recovery method of a few guardians
     * (`sliceWalletAccountChangeGas.verificationGasLimit`). The transaction
     * still executes with no more than `transactionGas`.
     */
    verificationGasLimit: 1_600_000n
  },
  /**
   * Above an operation's signed verification and call gas, for EntryPoint's
   * own handling of it: EntryPoint wants the whole signed call gas on hand
   * before it calls the account.
   */
  operationOverheadGas: 200_000n,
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
  /**
   * Bytes of the JSON body accepted by both relay entrypoints: `operations`
   * whose call data and signature are at `operation`'s limits, as hex, and
   * 64 KiB for the rest.
   */
  requestBodyBytes: 8 * 2 * (8_192 + 32_768) + 65_536,
  /** Bytes of a status read's JSON body: `chains` reads of `statusSteps` ids. */
  statusBodyBytes: 12_288,
  /**
   * The step ids a status read names on one chain: the most a plan sends
   * there, a deployment, `copies` and an operation.
   */
  statusSteps: copies + 2,
  /**
   * What a one-prompt stop is signed with, and the verification gas a
   * catch-up copy is signed with at most: the same limits on every chain,
   * so a stop needs no estimate and no chain to be reachable when it is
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
