import { type Address, pad } from "viem"
import { entryPoint09Address } from "viem/account-abstraction"
import { encodeSliceWalletDeviceApprovalHandIn } from "../protocol/accountSignature"
import { getSliceWalletReplayableEntryPointHash } from "../rotation/operation"
import type {
  SliceWalletRelayCreation,
  SliceWalletRelayStep,
  SliceWalletRelayTransaction
} from "../types/relay"
import {
  encodeSliceWalletHandleOps,
  getSliceWalletRelayL1Gas,
  getSliceWalletRelayOperationBatchGas
} from "./batch"
import { sliceWalletRelayLimits } from "./limits"
import { getSliceWalletRelayFingerprint } from "./node"

/**
 * The transactions the relayer's own account (`sender`) sends for a chain's
 * steps, in their order. Each has no value, and is one of three shapes and
 * no other:
 *
 * - a deployment: the account's creation, KernelFactory's `deploy`, to the
 *   chain's KernelFactory;
 * - an installation: `installModule(true, nonce, packages, signature)` to
 *   the account, handing in the approval at the first nonce of its own key
 *   (`encodeSliceWalletDeviceApprovalHandIn`);
 * - an operation: EntryPoint's `handleOps` of that one operation
 *   (`encodeSliceWalletHandleOps`), with `sender` as the beneficiary
 *   EntryPoint repays the operation's `actualGasCost`: nothing for one that
 *   charges no fee.
 *
 * A device's WebAuthnSigner assertion is re-encoded for the chain's P-256
 * verifier (`encodeSliceWalletHandleOps`): which verifier checks it is not
 * part of what was signed. A root's packed approval names none and goes as
 * signed. Every byte follows from the account, the approval or the
 * operation and the chain, so a step has one fingerprint.
 *
 * Each transaction's `gas` is what it executes with at most: a deployment's
 * or an installation's cap, an operation's signed limits and EntryPoint's
 * overhead, within `transactionGas`. The limit it is sent with adds the
 * gas a chain takes for its data (`getSliceWalletRelayGasLimit`).
 */
export const buildSliceWalletRelayTransactions = ({
  account,
  chainId,
  creation,
  sender,
  steps
}: {
  account: Address
  chainId: number
  /** How the account is created: needed for a deployment. */
  creation: SliceWalletRelayCreation | null
  /** The relayer's own account on this chain. */
  sender: Address
  steps: readonly SliceWalletRelayStep[]
}): SliceWalletRelayTransaction[] =>
  steps.map((step) => {
    if (step.kind === "deploy") {
      if (creation === null)
        throw new Error("A deployment needs the account's creation.")
      const { factory: to, factoryData: data } = creation.call
      return {
        data,
        fingerprint: getSliceWalletRelayFingerprint(chainId, to, data),
        gas: sliceWalletRelayLimits.deploymentGas,
        kind: step.kind,
        subject: pad(account, { size: 32 }),
        to
      }
    }
    if (step.kind === "install") {
      const data = encodeSliceWalletDeviceApprovalHandIn({
        approvalIndex: step.approval.index,
        approvalSignature: step.approval.signature,
        credential: step.credential
      })
      return {
        data,
        fingerprint: getSliceWalletRelayFingerprint(chainId, account, data),
        gas: sliceWalletRelayLimits.installationGas,
        kind: step.kind,
        subject: step.credential.credentialIdHash,
        to: account
      }
    }
    // Every shape sent is named: anything else is refused here.
    if (step.kind !== "operation")
      throw new Error("The relayer sends no such transaction.")
    const { userOperation } = step.operation
    const gas = getSliceWalletRelayOperationBatchGas(userOperation)
    // What it executes: the chain's gas for its data is on top.
    if (gas > sliceWalletRelayLimits.transactionGas)
      throw new Error("An operation asks for more gas than a relay sends.")
    const data = encodeSliceWalletHandleOps({
      beneficiary: sender,
      chainId,
      userOperations: [userOperation]
    })
    return {
      data,
      fingerprint: getSliceWalletRelayFingerprint(
        chainId,
        entryPoint09Address,
        data
      ),
      gas,
      kind: step.kind,
      // EntryPoint's hash leaves the signature out: the chain's encoding of
      // it changes nothing there.
      subject: getSliceWalletReplayableEntryPointHash({
        chainId,
        userOperation
      }),
      to: entryPoint09Address
    }
  })

/**
 * The gas limit a transaction is sent with, from the gas its simulation
 * used: for a deployment or an installation that gas and a quarter more, at
 * most its cap; for an operation the limit it was simulated with, which
 * follows what the passkey signed. On a chain that takes its data's cost on
 * Ethereum out of the gas limit before it runs, `l1Gas` is added with room
 * (`getSliceWalletRelayL1Gas`): a simulation takes none of it, and the caps
 * bound what the transaction executes.
 */
export const getSliceWalletRelayGasLimit = ({
  gasUsed,
  l1Gas,
  transaction
}: {
  gasUsed: bigint
  /** The chain's gas for its data (`readSliceWalletRelayDataFee`); 0 elsewhere. */
  l1Gas: bigint
  transaction: Pick<SliceWalletRelayTransaction, "gas" | "kind">
}) => {
  const forData = getSliceWalletRelayL1Gas(l1Gas)
  if (transaction.kind === "operation") return transaction.gas + forData
  const { denominator, numerator } = sliceWalletRelayLimits.gasHeadroom
  const withRoom = (gasUsed * numerator) / denominator
  return (withRoom < transaction.gas ? withRoom : transaction.gas) + forData
}
