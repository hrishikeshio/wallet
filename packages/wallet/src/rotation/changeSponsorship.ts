import { size } from "viem"
import type { PaymasterClient } from "viem/account-abstraction"
import { assertSliceWalletExecutionSafety } from "../executionSafety"
import type { SliceWalletAccountTargetUserOperation } from "../protocol/index"
import { kernelEntryPoint } from "../protocol/kernel"
import { encodeSliceWalletRootOperationsSignature } from "../protocol/weightedOperations"
import {
  getSliceWalletRelayOperationBatchGas,
  getSliceWalletRelayOperationSize
} from "../relay/batch"
import { sliceWalletRelayLimits } from "../relay/limits"
import { getSliceWalletRelayOperationGas } from "../relay/quote"
import { getSliceWalletRootDummySignature } from "../rootValidator"
import type { SliceWalletRelayQuote } from "../types/relay"
import type { SliceWalletAccountChangeOperation } from "../types/rotation"

/**
 * The signature an operation of an account change carries at its largest:
 * the prefix, the root, the count, a proof of `proofLevels`, the
 * operation's own proposal hash with no proof, and the passkey's approval.
 */
export const getSliceWalletAccountChangeDummySignature = ({
  chainId,
  proofLevels
}: {
  chainId: number
  proofLevels: number
}) => {
  const word = `0x${"00".repeat(32)}` as const
  return encodeSliceWalletRootOperationsSignature({
    approvals: getSliceWalletRootDummySignature(chainId),
    proof: Array.from({ length: proofLevels }, () => word),
    proposal: { proof: [], root: word },
    root: word
  })
}

/**
 * An operation's gas at a quote, for the signature it will carry: one
 * approval of several operations with a proof of `proofLevels`, and its
 * paymaster's fields where it names one. With `repaysGas`, what else it
 * repays the relayer (`getSliceWalletRelayOperationGas`).
 */
export const priceSliceWalletAccountChangeOperation = ({
  chainId,
  limits,
  proofLevels,
  quote,
  repaysGas = 0n,
  unsigned
}: {
  chainId: number
  limits: { callGasLimit: bigint; verificationGasLimit: bigint }
  proofLevels: number
  quote: SliceWalletRelayQuote
  repaysGas?: bigint
  unsigned: Pick<
    SliceWalletAccountTargetUserOperation,
    "callData" | "factory" | "factoryData" | "paymaster" | "paymasterData"
  >
}) => {
  const signature = getSliceWalletAccountChangeDummySignature({
    chainId,
    proofLevels
  })
  return getSliceWalletRelayOperationGas({
    ...limits,
    chainId,
    quote,
    repaysGas,
    size: getSliceWalletRelayOperationSize({ ...unsigned, signature })
  })
}

/**
 * Whether an operation of an account change stays within its chain's safety
 * envelope and the relayer's gas for one operation.
 */
export const isWithinSliceWalletRelayBounds = (
  chainId: number,
  userOperation: SliceWalletAccountTargetUserOperation
) => {
  if (
    getSliceWalletRelayOperationBatchGas(userOperation) >
    sliceWalletRelayLimits.transactionGas
  )
    return false
  try {
    assertSliceWalletExecutionSafety({ chainId, userOperation })
    return true
  } catch {
    return false
  }
}

/**
 * A chain's own operation of an account change (from
 * `prepareSliceWalletAccountChange`) with `paymaster` paying for it, before
 * its approval (ERC-7677): the paymaster's stub fields, its gas priced again
 * at `quote` for their size (`proofLevels` as the change was prepared with),
 * and, unless the stub is final, the paymaster's data for the operation as
 * it will be signed. Slice's relayer sends it, and EntryPoint repays the
 * relayer from the paymaster's deposit.
 *
 * Null where the operation can't be priced with the paymaster's fields (a
 * stub that names no verification gas for the paymaster, or final data
 * longer than the stub's, whose bytes it wasn't priced for), or they'd take
 * it past its chain's safety envelope or the relayer's gas for one
 * operation: it stays the account's to pay. A paymaster that refuses or
 * fails throws, as its client does.
 */
export const sponsorSliceWalletAccountChangeOperation = async ({
  operation,
  paymaster,
  proofLevels,
  quote
}: {
  operation: SliceWalletAccountChangeOperation
  paymaster: Pick<PaymasterClient, "getPaymasterData" | "getPaymasterStubData">
  proofLevels: number
  quote: SliceWalletRelayQuote
}): Promise<SliceWalletAccountChangeOperation | null> => {
  const { chainId, repaysGas = 0n, userOperation } = operation
  const request = {
    callData: userOperation.callData,
    callGasLimit: userOperation.callGasLimit,
    chainId,
    entryPointAddress: kernelEntryPoint.address,
    ...(userOperation.factory == null || userOperation.factoryData == null
      ? {}
      : {
          factory: userOperation.factory,
          factoryData: userOperation.factoryData
        }),
    maxFeePerGas: userOperation.maxFeePerGas,
    maxPriorityFeePerGas: userOperation.maxPriorityFeePerGas,
    nonce: userOperation.nonce,
    preVerificationGas: userOperation.preVerificationGas,
    sender: userOperation.sender,
    verificationGasLimit: userOperation.verificationGasLimit
  }
  const stub = await paymaster.getPaymasterStubData(request)
  if (
    !("paymaster" in stub) ||
    stub.paymaster === undefined ||
    stub.paymasterVerificationGasLimit === undefined
  )
    return null
  const fields = {
    paymaster: stub.paymaster,
    paymasterData: stub.paymasterData ?? "0x",
    paymasterPostOpGasLimit: stub.paymasterPostOpGasLimit ?? 0n,
    paymasterVerificationGasLimit: stub.paymasterVerificationGasLimit
  }
  const gas = priceSliceWalletAccountChangeOperation({
    chainId,
    limits: userOperation,
    proofLevels,
    quote,
    repaysGas,
    unsigned: { ...userOperation, ...fields }
  })
  if (gas === null) return null
  const priced = { ...userOperation, ...gas, ...fields }
  if (!isWithinSliceWalletRelayBounds(chainId, priced)) return null
  if (stub.isFinal === true) {
    // A final authorization can already bind the gas fields from the stub
    // request. Repricing those fields requires a new authorization.
    if (
      gas.callGasLimit !== request.callGasLimit ||
      gas.verificationGasLimit !== request.verificationGasLimit ||
      gas.preVerificationGas !== request.preVerificationGas ||
      gas.maxFeePerGas !== request.maxFeePerGas ||
      gas.maxPriorityFeePerGas !== request.maxPriorityFeePerGas
    )
      return null
    return { chainId, repaysGas, userOperation: priced }
  }
  const final = await paymaster.getPaymasterData({
    ...request,
    ...gas,
    paymasterPostOpGasLimit: fields.paymasterPostOpGasLimit,
    paymasterVerificationGasLimit: fields.paymasterVerificationGasLimit
  })
  if (
    !("paymaster" in final) ||
    final.paymaster === undefined ||
    size(final.paymasterData ?? "0x") > size(fields.paymasterData)
  )
    return null
  const sponsored = {
    ...priced,
    paymaster: final.paymaster,
    paymasterData: final.paymasterData ?? "0x",
    paymasterPostOpGasLimit:
      final.paymasterPostOpGasLimit ?? fields.paymasterPostOpGasLimit,
    paymasterVerificationGasLimit:
      final.paymasterVerificationGasLimit ??
      fields.paymasterVerificationGasLimit
  }
  return isWithinSliceWalletRelayBounds(chainId, sponsored)
    ? { chainId, repaysGas, userOperation: sponsored }
    : null
}
