import type { Address, Hex } from "viem"
import {
  sliceKernelConfig,
  sliceKernelPasskeyBackend
} from "../../protocol/execution"
import type { WalletPolicyDescriptor } from "../../protocol/index"
import { assertWalletCallsMatchPolicy } from "../../protocol/policy"
import type {
  SliceAccountClient,
  SliceAccountClientExecutionReceipt,
  SliceAccountClientTransport
} from "../../types/accountClient"

export class SliceAccountClientExecutionError extends Error {
  /**
   * Why the passkey can send what failed: the bundler refused it, it lies
   * outside the key's policy or Slice's co-signing limits, or the account
   * can't pay a fee no paymaster pays.
   */
  readonly fallbackReason:
    | "bundler-rejected"
    | "outside-policy"
    | "unfunded"
    | null
  readonly wasBroadcast: boolean
  readonly account?: Address
  readonly userOperationHash?: Hex
  readonly receipt?: SliceAccountClientExecutionReceipt
  /**
   * The unconfirmed payment can be replaced: a passkey payment signed at its
   * nonce means only one of the two can land.
   */
  readonly replaceable?: true

  constructor(
    message: string,
    {
      cause,
      fallbackReason,
      wasBroadcast,
      account,
      userOperationHash,
      receipt,
      replaceable
    }: {
      cause?: Error
      fallbackReason?: "bundler-rejected" | "outside-policy" | "unfunded"
      wasBroadcast: boolean
      account?: Address
      userOperationHash?: Hex
      receipt?: SliceAccountClientExecutionReceipt
      replaceable?: true
    }
  ) {
    super(message, cause ? { cause } : undefined)
    this.name = "SliceAccountClientExecutionError"
    this.fallbackReason = fallbackReason ?? null
    this.wasBroadcast = wasBroadcast
    this.account = account
    this.userOperationHash = userOperationHash
    this.receipt = receipt
    this.replaceable = replaceable
  }
}

export const createKernelPasskeySliceAccountClient = ({
  account,
  chainId: clientChainId = sliceKernelConfig.chainId,
  policy,
  transport
}: {
  account: Address
  /**
   * Chain the Kernel account operates on. Defaults to Base; the staging fork
   * runs the same pinned contracts under a different chain id.
   */
  chainId?: number
  policy?: WalletPolicyDescriptor
  transport: SliceAccountClientTransport
}): SliceAccountClient => ({
  account,
  backend: sliceKernelPasskeyBackend,
  chainId: clientChainId,
  sendCalls: async ({
    calls,
    chainId,
    onSubmitted,
    paymasterContext,
    paymasterUrl
  }) => {
    const requestChainId = chainId ?? clientChainId
    if (requestChainId !== clientChainId) {
      throw new SliceAccountClientExecutionError(
        "Kernel passkey Slice account client received a mismatched chain.",
        { wasBroadcast: false }
      )
    }

    if (policy !== undefined) {
      try {
        assertWalletCallsMatchPolicy(calls, policy)
      } catch (error) {
        throw new SliceAccountClientExecutionError(
          error instanceof Error
            ? error.message
            : "Wallet calls are outside the delegated policy.",
          {
            ...(error instanceof Error ? { cause: error } : {}),
            fallbackReason: "outside-policy",
            wasBroadcast: false
          }
        )
      }
    }

    let executionId: Hex
    try {
      const submission = await transport.submitCalls({
        account,
        backend: sliceKernelPasskeyBackend,
        calls,
        chainId: requestChainId,
        ...(paymasterContext === undefined ? {} : { paymasterContext }),
        ...(paymasterUrl !== undefined ? { paymasterUrl } : {})
      })
      executionId = submission.executionId
    } catch (error) {
      if (error instanceof SliceAccountClientExecutionError) throw error
      throw new SliceAccountClientExecutionError(
        error instanceof Error
          ? error.message
          : "Kernel passkey user operation submission is unknown.",
        {
          ...(error instanceof Error ? { cause: error } : {}),
          // A transport failure can happen after the bundler accepted the
          // request but before its hash reached the client. Never duplicate
          // the operation automatically when submission outcome is unknown.
          wasBroadcast: true
        }
      )
    }
    onSubmitted?.(executionId)

    let receipt: Awaited<ReturnType<typeof transport.waitForExecutionReceipt>>
    try {
      receipt = await transport.waitForExecutionReceipt({ executionId })
    } catch (error) {
      throw new SliceAccountClientExecutionError(
        error instanceof Error
          ? error.message
          : "Kernel passkey user operation receipt is unavailable.",
        {
          ...(error instanceof Error ? { cause: error } : {}),
          account,
          userOperationHash: executionId,
          wasBroadcast: true
        }
      )
    }
    if (!receipt.success) {
      const reason = receipt.revertReason ? `: ${receipt.revertReason}` : ""
      throw new SliceAccountClientExecutionError(
        `Kernel passkey user operation failed${reason}`,
        { account, userOperationHash: executionId, receipt, wasBroadcast: true }
      )
    }

    return {
      ...(receipt.accountPaidFee === undefined
        ? {}
        : { accountPaidFee: receipt.accountPaidFee }),
      ...(receipt.accountPaidFeeFiat === undefined
        ? {}
        : { accountPaidFeeFiat: receipt.accountPaidFeeFiat }),
      executionId,
      ...(receipt.receipt === undefined ? {} : { receipt: receipt.receipt }),
      transactionHash: receipt.transactionHash
    }
  }
})
