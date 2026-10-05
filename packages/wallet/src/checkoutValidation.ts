import { type Address, type Hex, isAddressEqual } from "viem"
import { getUserOperationHash } from "viem/account-abstraction"
import { assertSliceWalletExecutionSafety } from "./executionSafety"
import {
  decodeSliceWalletRootUserOperationCalls,
  encodeSliceWalletCheckoutPermissionInstallCall,
  isKernelRootValidationNonce,
  isSliceWalletCheckoutLimitUpdate,
  type SliceWalletFrameSession,
  sliceWalletEntryPoint,
  type WalletCall
} from "./protocol/index"
import {
  decodeKernelStakerFactoryArgs,
  resolveSliceWalletDeployment
} from "./protocol/kernel"
import { SliceWalletOperationValidationError } from "./protocol/operationValidationError"
import type { SliceWalletUnsignedUserOperation } from "./types/frame"

/**
 * Root-account construction's deployment: the chain's Slice Staker forwarding
 * to the pinned KernelFactory (not delegated-authority admission).
 */
const isPinnedSliceWalletDeployment = ({
  chainId,
  factory,
  factoryData
}: {
  chainId: number
  factory: Address
  factoryData: Hex
}) => {
  const deployment = resolveSliceWalletDeployment({ chainId })
  if (deployment.staker === null) return false
  const kernelDeployment = decodeKernelStakerFactoryArgs({
    factory,
    factoryData,
    staker: deployment.staker
  })
  return (
    kernelDeployment !== null &&
    isAddressEqual(kernelDeployment.factory, deployment.factory)
  )
}

/** Shared browser/server check for the exact operation the native ceremony reviews. */
export const assertSliceWalletPreparedCheckout = (
  request: {
    account: Address
    chainId: number
    calls: readonly WalletCall[]
    expiresAt: number
    fasterCheckout?: { session: SliceWalletFrameSession; enabled?: true }
  },
  userOperation: SliceWalletUnsignedUserOperation,
  checkoutSession?: SliceWalletFrameSession
) => {
  if (Date.now() >= request.expiresAt)
    throw new SliceWalletOperationValidationError(
      "This checkout has expired. Prepare a fresh quote before approval."
    )
  if (!isAddressEqual(userOperation.sender, request.account))
    throw new SliceWalletOperationValidationError(
      "Checkout sender does not match the connected account."
    )
  if (!isKernelRootValidationNonce(userOperation.nonce))
    throw new SliceWalletOperationValidationError(
      "Checkout requires a root-validation nonce."
    )
  if (
    userOperation.paymaster !== undefined ||
    userOperation.paymasterData !== undefined ||
    userOperation.paymasterPostOpGasLimit !== undefined ||
    userOperation.paymasterVerificationGasLimit !== undefined
  )
    throw new SliceWalletOperationValidationError(
      "Checkout requires a canonical self-funded operation."
    )
  if (
    (userOperation.factory === undefined) !==
    (userOperation.factoryData === undefined)
  )
    throw new SliceWalletOperationValidationError(
      "Checkout factory fields are incomplete."
    )
  if (
    userOperation.factory !== undefined &&
    userOperation.factoryData !== undefined &&
    !isPinnedSliceWalletDeployment({
      chainId: request.chainId,
      factory: userOperation.factory,
      factoryData: userOperation.factoryData
    })
  )
    throw new SliceWalletOperationValidationError(
      "Checkout requires the pinned Slice wallet factory."
    )
  assertSliceWalletExecutionSafety({ chainId: request.chainId, userOperation })
  const offered = request.fasterCheckout?.session
  if (
    checkoutSession !== undefined &&
    (offered === undefined ||
      !isSliceWalletCheckoutLimitUpdate(checkoutSession, offered))
  )
    throw new SliceWalletOperationValidationError(
      "Prepared checkout changed its offered permission."
    )
  const expectedCalls =
    checkoutSession === undefined
      ? request.calls
      : [
          ...request.calls,
          encodeSliceWalletCheckoutPermissionInstallCall(checkoutSession)
        ]
  const calls = decodeSliceWalletRootUserOperationCalls({
    account: request.account,
    callData: userOperation.callData
  })
  if (
    calls.length !== expectedCalls.length ||
    calls.some((call, index) => {
      const expected = expectedCalls[index]
      return (
        !isAddressEqual(call.to, expected.to) ||
        (call.data ?? "0x").toLowerCase() !==
          (expected.data ?? "0x").toLowerCase() ||
        (call.value ?? 0n) !== (expected.value ?? 0n)
      )
    })
  )
    throw new SliceWalletOperationValidationError(
      "Prepared checkout changed the reviewed calls."
    )
  return getUserOperationHash({
    chainId: request.chainId,
    entryPointAddress: sliceWalletEntryPoint.address,
    entryPointVersion: sliceWalletEntryPoint.version,
    userOperation: { ...userOperation, signature: "0x" }
  })
}
