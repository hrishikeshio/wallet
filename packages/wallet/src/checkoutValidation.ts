import { type Address, type Hex, isAddressEqual } from "viem"
import { getUserOperationHash } from "viem/account-abstraction"
import { assertSliceWalletExecutionSafety } from "./executionSafety"
import { getSliceWalletCheckoutGrantTermsHash } from "./protocol/execution/checkoutLimits"
import {
  assertSliceCheckoutPolicyDescriptor,
  classifySliceSmartAccountCall,
  decodeSliceWalletRootUserOperationCalls,
  encodeSliceWalletCheckoutPermissionInstallCall,
  getKernelNonceValidation,
  getSliceWalletDevicePermissionId,
  isAcceptedSliceRotationCall,
  isKernelPermissionValidationNonce,
  isKernelRootValidationNonce,
  type SliceWalletCheckoutLimitsProposal,
  type SliceWalletFrameSession,
  sliceWalletEntryPoint,
  type WalletCall
} from "./protocol/index"
import {
  decodeKernelStakerFactoryArgs,
  resolveSliceWalletDeployment
} from "./protocol/kernel"
import { SliceWalletOperationValidationError } from "./protocol/operationValidationError"
import type {
  SliceWalletCheckoutReplacement,
  SliceWalletCheckoutUpkeep
} from "./types/checkoutPayment"
import type { SliceWalletUnsignedUserOperation } from "./types/frame"

/** The least fees a replacement takes: 10% over the replaced operation's, rounded up, as bundlers require. */
export const getSliceWalletCheckoutReplacementFees = (
  replaced: Pick<
    SliceWalletCheckoutReplacement,
    "maxFeePerGas" | "maxPriorityFeePerGas"
  >
) => ({
  maxFeePerGas: (replaced.maxFeePerGas * 11n + 9n) / 10n,
  maxPriorityFeePerGas: (replaced.maxPriorityFeePerGas * 11n + 9n) / 10n
})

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

/**
 * The Faster checkout key Slice ID installs with a payment: the account's
 * canonical checkout authority on the payment's chain, committing to terms.
 */
const assertSliceWalletInstalledCheckoutKey = (
  request: { account: Address; chainId: number },
  session: SliceWalletFrameSession
) => {
  if (
    session.grantKind !== "checkout" ||
    session.checkout === undefined ||
    !isAddressEqual(session.account, request.account) ||
    session.chainId !== request.chainId ||
    getSliceWalletCheckoutGrantTermsHash(session.checkout) === null
  )
    throw new SliceWalletOperationValidationError(
      "Prepared checkout installs a key that isn't this account's Faster checkout."
    )
  assertSliceCheckoutPolicyDescriptor(session.policy)
}

/**
 * A call the account makes on itself for its own upkeep: its accepted
 * administration (installs and uninstalls of Slice modules, its root, its
 * recovery, a stopped request's burns, the target's markers). Never a
 * transfer, a payment or a call elsewhere.
 */
const isSliceWalletAccountUpkeepCall = (
  call: WalletCall,
  { account, chainId }: { account: Address; chainId: number }
) => {
  const classified = {
    data: call.data ?? "0x",
    target: call.to,
    value: call.value ?? 0n
  }
  return (
    isAcceptedSliceRotationCall(classified, { chainId, sender: account }) ||
    classifySliceSmartAccountCall(classified, {
      allowAccountAdministration: true,
      chainId,
      sender: account
    }) === "account"
  )
}

/**
 * Shared browser/server check for the exact operation the native ceremony
 * reviews: the passkey's payment, with the Faster checkout key Slice ID
 * installs (`checkoutSession`) when the site offered it, or the same calls
 * signed with the account's key. A passkey's payment may carry the
 * account's own upkeep around them (`accountCalls`), and a device
 * passkey's names it (`devicePasskey`): its nonce is that passkey's
 * permission's.
 */
export const assertSliceWalletPreparedCheckout = (
  request: {
    account: Address
    chainId: number
    calls: readonly WalletCall[]
    expiresAt: number
    fasterCheckout?: {
      enabled?: true
      limits?: SliceWalletCheckoutLimitsProposal
    }
    replaces?: SliceWalletCheckoutReplacement
  },
  userOperation: SliceWalletUnsignedUserOperation,
  checkoutSession?: SliceWalletFrameSession,
  { accountCalls, devicePasskey }: SliceWalletCheckoutUpkeep = {}
) => {
  if (Date.now() >= request.expiresAt)
    throw new SliceWalletOperationValidationError(
      "This checkout has expired. Prepare a fresh quote before approval."
    )
  if (!isAddressEqual(userOperation.sender, request.account))
    throw new SliceWalletOperationValidationError(
      "Checkout sender does not match the connected account."
    )
  // A device passkey's payment runs on its own permission, enabled by that
  // operation where the chain doesn't hold it yet, and never replaces one.
  if (devicePasskey !== undefined) {
    const { permissionId } = getKernelNonceValidation(userOperation.nonce)
    if (
      permissionId?.toLowerCase() !==
        getSliceWalletDevicePermissionId(devicePasskey).toLowerCase() ||
      request.replaces !== undefined
    )
      throw new SliceWalletOperationValidationError(
        "Checkout isn't signed by the device passkey it names."
      )
  }
  // A payment Slice ID signed with the account's Faster checkout key pays
  // the reviewed calls alone, from a deployed account, and never replaces a
  // payment.
  const keyed =
    devicePasskey === undefined &&
    isKernelPermissionValidationNonce(userOperation.nonce)
  if (
    keyed &&
    (checkoutSession !== undefined ||
      accountCalls !== undefined ||
      request.replaces !== undefined ||
      userOperation.factory !== undefined)
  )
    throw new SliceWalletOperationValidationError(
      "A Faster checkout payment pays the reviewed calls alone."
    )
  if (
    !keyed &&
    devicePasskey === undefined &&
    !isKernelRootValidationNonce(userOperation.nonce)
  )
    throw new SliceWalletOperationValidationError(
      "Checkout requires a root-validation nonce."
    )
  if (
    accountCalls !== undefined &&
    [...accountCalls.before, ...accountCalls.after].some(
      (call) =>
        !isSliceWalletAccountUpkeepCall(call, {
          account: request.account,
          chainId: request.chainId
        })
    )
  )
    throw new SliceWalletOperationValidationError(
      "Prepared checkout calls more than the reviewed payment and the account's own upkeep."
    )
  if (request.replaces !== undefined) {
    const least = getSliceWalletCheckoutReplacementFees(request.replaces)
    if (
      userOperation.nonce !== request.replaces.nonce ||
      userOperation.maxFeePerGas < least.maxFeePerGas ||
      userOperation.maxPriorityFeePerGas < least.maxPriorityFeePerGas
    )
      throw new SliceWalletOperationValidationError(
        "Prepared checkout does not replace the pending payment."
      )
  }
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
  if (checkoutSession !== undefined) {
    if (request.fasterCheckout === undefined)
      throw new SliceWalletOperationValidationError(
        "Prepared checkout installs a key this payment didn't offer."
      )
    assertSliceWalletInstalledCheckoutKey(request, checkoutSession)
  }
  const expectedCalls = [
    ...(accountCalls?.before ?? []),
    ...request.calls,
    ...(checkoutSession === undefined
      ? []
      : [encodeSliceWalletCheckoutPermissionInstallCall(checkoutSession)]),
    ...(accountCalls?.after ?? [])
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
