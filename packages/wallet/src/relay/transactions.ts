import {
  type Address,
  concat,
  encodeFunctionData,
  type Hex,
  keccak256,
  pad,
  toHex
} from "viem"
import {
  entryPoint09Abi,
  entryPoint09Address,
  toPackedUserOperation
} from "viem/account-abstraction"
import { encodeSliceWalletDeviceApprovalHandIn } from "../protocol/accountSignature"
import {
  adaptSliceWalletReplayableSignature,
  getSliceWalletReplayableEntryPointHash,
  toSliceWalletReplayableViemUserOperation
} from "../rotation/operation"
import type {
  SliceWalletRelayCreation,
  SliceWalletRelayStep,
  SliceWalletRelayTransaction
} from "../types/relay"
import { sliceWalletRelayLimits } from "./limits"

/** `keccak256(chainId ‖ to ‖ data)`, the chain id as 32 bytes. */
const fingerprintOf = (chainId: number, to: Address, data: Hex) =>
  keccak256(concat([toHex(chainId, { size: 32 }), to, data]))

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
 * - an operation: EntryPoint's `handleOps` of that one operation, with
 *   `sender` as the beneficiary EntryPoint pays nothing.
 *
 * A passkey's signature is re-encoded for the chain's P-256 verifier
 * (`adaptSliceWalletReplayableSignature`): which verifier checks it is not
 * part of what was signed. Every byte follows from the account, the
 * approval or the operation and the chain, so a step has one fingerprint.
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
        fingerprint: fingerprintOf(chainId, to, data),
        gas: sliceWalletRelayLimits.deploymentGas,
        kind: step.kind,
        subject: pad(account, { size: 32 }),
        to
      }
    }
    if (step.kind === "install") {
      const data = encodeSliceWalletDeviceApprovalHandIn({
        approvalIndex: step.approval.index,
        approvalSignature: adaptSliceWalletReplayableSignature({
          chainId,
          signature: step.approval.signature
        }),
        credential: step.credential
      })
      return {
        data,
        fingerprint: fingerprintOf(chainId, account, data),
        gas: sliceWalletRelayLimits.installationGas,
        kind: step.kind,
        subject: step.credential.credentialIdHash,
        to: account
      }
    }
    // Every shape sent is named: anything else is refused here.
    if (step.kind !== "operation")
      throw new Error("The relayer sends no such transaction.")
    const userOperation = {
      ...step.operation.userOperation,
      signature: adaptSliceWalletReplayableSignature({
        chainId,
        signature: step.operation.userOperation.signature
      })
    }
    const gas =
      userOperation.verificationGasLimit +
      userOperation.callGasLimit +
      sliceWalletRelayLimits.operationOverheadGas
    if (gas > sliceWalletRelayLimits.transactionGas)
      throw new Error("An operation asks for more gas than a relay sends.")
    const data = encodeFunctionData({
      abi: entryPoint09Abi,
      args: [
        [
          toPackedUserOperation(
            toSliceWalletReplayableViemUserOperation(userOperation)
          )
        ],
        sender
      ],
      functionName: "handleOps"
    })
    return {
      data,
      fingerprint: fingerprintOf(chainId, entryPoint09Address, data),
      gas,
      kind: step.kind,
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
 * follows what the passkey signed.
 */
export const getSliceWalletRelayGasLimit = ({
  gasUsed,
  transaction
}: {
  gasUsed: bigint
  transaction: Pick<SliceWalletRelayTransaction, "gas" | "kind">
}) => {
  if (transaction.kind === "operation") return transaction.gas
  const { denominator, numerator } = sliceWalletRelayLimits.gasHeadroom
  const withRoom = (gasUsed * numerator) / denominator
  return withRoom < transaction.gas ? withRoom : transaction.gas
}
