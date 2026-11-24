import { timelockPolicyAbi, weightedValidatorAbi } from "@slicekit/abi/wallet"
/**
 * Transport-neutral sponsorship decision core. This module performs no
 * sponsorship execution or I/O: no submission, bundler, paymaster, payer, or
 * envelope concerns belong here. The boundary is enforced by
 * scripts/check-import-boundaries.ts.
 *
 */

import {
  productsModuleAbi,
  registryProductActionAbi,
  sliceCoreAbi
} from "@slicekit/abi"
import {
  getFundsModuleAddress,
  getProductsModuleAddress,
  getSliceCoreAddress,
  isSliceHookAddress
} from "@slicekit/abi/deployments"
import {
  type Address,
  concat,
  decodeFunctionData,
  erc20Abi,
  type Hex,
  isAddress,
  isAddressEqual,
  pad,
  size,
  slice,
  zeroAddress
} from "viem"
import { entryPoint09Abi, entryPoint09Address } from "viem/account-abstraction"
import { readSliceWalletInstallNonceKey } from "../../accountTargetMarkers"
import { sliceWalletKernelAddresses } from "../../constants"
import {
  kernelValidationManagementAbi,
  kernelValidatorLifecycleAbi
} from "../../kernel/abi"
import {
  decodeKernelNonce,
  parseKernelReplayablePermissionNonce
} from "../../kernel/nonce"
import {
  getKernelPermissionValidationId,
  kernelPermissionExecuteSelector
} from "../../kernel/permission"
import { createRecoveryCallPolicy } from "../../recovery"
import { sliceWalletChainRotationNonceKey } from "../../rotationNonce"
import type {
  SliceCallsBatchClassification,
  SliceCallsBatchClassified,
  SliceCheckoutSpendIntent,
  SliceSmartAccountCall
} from "../../types/commerce"
import { isSliceWalletRootInstallData } from "../../weightedRoot"
import { getSliceCheckoutPermissionInstall } from "../commerce/checkoutInstall"
import { sliceKernelTimelockPolicyAddress } from "./sliceKernelAddresses"
import { getSliceSmartAccountCalls } from "./sliceSmartAccountCalls"
import { maxAcceptedSliceCallsPerBatch } from "./sliceUserOperationLimits"

type SmartAccountCallClassification =
  | "account"
  | "auxiliary"
  | "invalid"
  | "slice"
  | "unknown"

const acceptedProductsModuleFunctions = [
  "addProduct",
  "buy",
  "editProduct",
  "editProductMetadata",
  "pay",
  "removeProduct",
  "setProductType",
  "setStoreConfig"
] as const
const acceptedSliceCoreFunctions = ["slice"] as const
const acceptedKernelValidationManagementFunctions = [
  "installModule",
  "setNonce",
  "uninstallModule"
] as const

const acceptedKernelPolicyModules = [
  sliceWalletKernelAddresses.scopedCallPolicy,
  sliceWalletKernelAddresses.gasPolicy,
  sliceWalletKernelAddresses.rateLimitPolicy,
  sliceWalletKernelAddresses.denySignaturePolicy,
  sliceWalletKernelAddresses.timelockPolicy,
  sliceWalletKernelAddresses.timestampPolicy
] as const
const acceptedKernelSignerModules = [
  sliceWalletKernelAddresses.webAuthnSigner,
  sliceWalletKernelAddresses.weightedSigner,
  sliceWalletKernelAddresses.cosignedSessionSigner
] as const
const normalizeAddress = (address: string) => address.toLowerCase()

const isAcceptedProductsModuleFunction = (functionName: string) =>
  acceptedProductsModuleFunctions.includes(
    functionName as (typeof acceptedProductsModuleFunctions)[number]
  )

const isAcceptedSliceCoreFunction = (functionName: string) =>
  acceptedSliceCoreFunctions.includes(
    functionName as (typeof acceptedSliceCoreFunctions)[number]
  )

const isAcceptedProductsModuleCalldata = (data: Hex, depth = 0): boolean => {
  if (depth > 1) return false

  try {
    const decoded = decodeFunctionData({ abi: productsModuleAbi, data })
    if (decoded.functionName === "multicall") {
      return decoded.args[0].every((innerData) =>
        isAcceptedProductsModuleCalldata(innerData, depth + 1)
      )
    }
    return isAcceptedProductsModuleFunction(decoded.functionName)
  } catch {
    return false
  }
}

const isAcceptedSliceCoreCalldata = (data: Hex) => {
  try {
    const decoded = decodeFunctionData({ abi: sliceCoreAbi, data })
    return isAcceptedSliceCoreFunction(decoded.functionName)
  } catch {
    return false
  }
}

const isAcceptedTokenApproval = ({
  acceptedTokenApprovalSpenders,
  data,
  fundsModuleAddress,
  productsModuleAddress,
  target,
  value
}: SliceSmartAccountCall & {
  acceptedTokenApprovalSpenders: readonly Address[]
  fundsModuleAddress: Address
  productsModuleAddress: Address
}) => {
  if (value !== 0n || !isAddress(target)) return false

  try {
    const decoded = decodeFunctionData({ abi: erc20Abi, data })
    if (decoded.functionName !== "approve") return false

    const [spender] = decoded.args
    return (
      normalizeAddress(spender) === normalizeAddress(productsModuleAddress) ||
      normalizeAddress(spender) === normalizeAddress(fundsModuleAddress) ||
      acceptedTokenApprovalSpenders.some((candidate) =>
        isAddressEqual(candidate, spender)
      )
    )
  } catch {
    return false
  }
}

const isAcceptedGeneratedHookCalldata = ({
  data,
  target,
  value
}: SliceSmartAccountCall) => {
  if (value !== 0n || !isSliceHookAddress(target)) return false

  try {
    const decoded = decodeFunctionData({ abi: registryProductActionAbi, data })
    return decoded.functionName === "configureProduct"
  } catch {
    return false
  }
}

const isAcceptedKernelValidationManagementFunction = (functionName: string) =>
  acceptedKernelValidationManagementFunctions.includes(
    functionName as (typeof acceptedKernelValidationManagementFunctions)[number]
  )

const isAcceptedKernelModule = (moduleType: bigint, module: Address) => {
  if (moduleType === 5n) {
    return acceptedKernelPolicyModules.some((candidate) =>
      isAddressEqual(candidate, module)
    )
  }
  if (moduleType === 6n) {
    return acceptedKernelSignerModules.some((candidate) =>
      isAddressEqual(candidate, module)
    )
  }
  // A store-management key's or an app grant's scoped execution hook.
  if (moduleType === 11n) {
    return (
      isAddressEqual(module, sliceWalletKernelAddresses.slicerRegistryHook) ||
      isAddressEqual(module, sliceWalletKernelAddresses.spendingLimitHook)
    )
  }
  return false
}

const isAcceptedKernelInstall = (install: {
  internalData: Hex
  module: Address
  moduleType: bigint
}) => {
  if (!isAcceptedKernelModule(install.moduleType, install.module)) return false
  if (install.moduleType !== 6n) return true
  // `permissionId ‖ execute`: the signer grants its permission the execute
  // selector alone.
  return (
    size(install.internalData) === 8 &&
    slice(install.internalData, 4, 8) === kernelPermissionExecuteSelector
  )
}

/**
 * The Kernel install-nonce keys the account may set with its own
 * `setNonce`, and to which sequence. Each kind of key is told by its first
 * byte (`readSliceWalletInstallNonceKey`):
 *
 * - key 0, which app grants are approved on: any sequence above 0, and only
 *   where `grants` (an operation bound to its chain: ending open grants);
 * - the account target's version key: any sequence above 0. A chain that
 *   missed targets takes the latest in one step;
 * - a target's own key: exactly 1, the one value that says the chain holds
 *   that target.
 *
 * No other key. Kernel's floor (`setValidNonceFrom`) is another function,
 * and is never admitted: it would end every unused approval at once.
 */
const isAcceptedInstallNonceSetting = ({
  grants,
  key,
  sequence
}: {
  grants: boolean
  key: bigint
  sequence: bigint
}) => {
  switch (readSliceWalletInstallNonceKey(key)?.kind) {
    case "grants":
      return grants && sequence > 0n
    case "targetVersion":
      return sequence > 0n
    case "target":
      return sequence === 1n
    default:
      return false
  }
}

/**
 * The account burning the next sequence of a recovery request's own key
 * (`EntryPoint.incrementNonce`, which only moves the caller's own nonces),
 * so a stopped recovery's signed operations die. A request's key is a
 * permission's replayable key under a nonce key of its own, never 0: the
 * keys account changes run on are never burned.
 */
const isAcceptedRecoveryRequestBurnCall = (call: SliceSmartAccountCall) => {
  if (call.value !== 0n || !isAddressEqual(call.target, entryPoint09Address))
    return false
  try {
    const decoded = decodeFunctionData({
      abi: entryPoint09Abi,
      data: call.data
    })
    if (decoded.functionName !== "incrementNonce") return false
    const request = parseKernelReplayablePermissionNonce(decoded.args[0] << 64n)
    return request !== null && request.customKey !== 0n
  } catch {
    return false
  }
}

/**
 * The account moving on its chain-bound rotation key
 * (`EntryPoint.incrementNonce` of `sliceWalletChainRotationNonceKey`, which
 * only moves the caller's own nonces): what a catch-up copy does where it
 * runs, so an operation built from that chain's state before it never runs
 * after it.
 */
const isAcceptedRotationKeyBurnCall = (call: SliceSmartAccountCall) => {
  if (call.value !== 0n || !isAddressEqual(call.target, entryPoint09Address))
    return false
  try {
    const decoded = decodeFunctionData({
      abi: entryPoint09Abi,
      data: call.data
    })
    return (
      decoded.functionName === "incrementNonce" &&
      decoded.args[0] === sliceWalletChainRotationNonceKey
    )
  } catch {
    return false
  }
}

/** Root-authorized recovery administration on the account itself. */
const isAcceptedAccountValidationManagementCall = ({
  call,
  sender
}: {
  call: SliceSmartAccountCall
  sender: Address
}) => {
  if (call.value !== 0n) return false
  if (normalizeAddress(call.target) !== normalizeAddress(sender)) return false

  try {
    const decoded = decodeFunctionData({
      abi: kernelValidationManagementAbi,
      data: call.data
    })
    if (!isAcceptedKernelValidationManagementFunction(decoded.functionName)) {
      return false
    }
    if (decoded.functionName === "setNonce") {
      const [key, sequence] = decoded.args
      return isAcceptedInstallNonceSetting({ grants: true, key, sequence })
    }
    if (decoded.functionName === "uninstallModule") {
      return isAcceptedKernelModule(decoded.args[0], decoded.args[1])
    }
    // Every function admitted is named: anything else is refused here.
    if (decoded.functionName !== "installModule") return false
    const [packages] = decoded.args
    // A permission's policies and signer, then its scoped hook, if any, on
    // that same permission.
    const last = packages.at(-1)
    const hook = last?.moduleType === 11n ? last : null
    const validation = hook === null ? packages : packages.slice(0, -1)
    const signer = validation.at(-1)
    return (
      validation.length >= 2 &&
      signer?.moduleType === 6n &&
      validation.slice(0, -1).every((install) => install.moduleType === 5n) &&
      packages.every(isAcceptedKernelInstall) &&
      (hook === null ||
        hook.internalData.toLowerCase() ===
          concat([
            "0x01",
            getKernelPermissionValidationId(slice(signer.internalData, 0, 4))
          ]).toLowerCase())
    )
  } catch {
    return false
  }
}

const isAcceptedRootLifecycleCall = ({
  call
}: {
  call: SliceSmartAccountCall
}) => {
  if (
    call.value !== 0n ||
    !isAddressEqual(call.target, sliceWalletKernelAddresses.weightedValidator)
  ) {
    return false
  }
  try {
    const decoded = decodeFunctionData({
      abi: kernelValidatorLifecycleAbi,
      data: call.data
    })
    const [data] = decoded.args
    return decoded.functionName === "onInstall"
      ? isSliceWalletRootInstallData(data)
      : decoded.functionName === "onUninstall" && data === "0x"
  } catch {
    return false
  }
}

/**
 * One owner change of the root, the account's own: WeightedValidator's
 * `addOwner` of a passkey's key id at weight 1, or its `removeOwner`. The
 * key id is nonzero and not the account; the validator refuses the rest
 * (an owner held already, a removed one, the last one). Weights and the
 * threshold stay where an install put them.
 */
const isAcceptedRootOwnerCall = ({
  call,
  sender
}: {
  call: SliceSmartAccountCall
  sender: Address
}) => {
  if (
    call.value !== 0n ||
    !isAddressEqual(call.target, sliceWalletKernelAddresses.weightedValidator)
  )
    return false
  try {
    const decoded = decodeFunctionData({
      abi: weightedValidatorAbi,
      data: call.data
    })
    if (decoded.functionName === "addOwner") {
      const [owner, weight] = decoded.args
      return (
        weight === 1 &&
        !isAddressEqual(owner, zeroAddress) &&
        !isAddressEqual(owner, sender)
      )
    }
    if (decoded.functionName !== "removeOwner") return false
    const [owner] = decoded.args
    return !isAddressEqual(owner, zeroAddress) && !isAddressEqual(owner, sender)
  } catch {
    return false
  }
}

/** Root-authorized cancellation of a recovery proposal for the account. */
const isAcceptedRecoveryTimelockCancelCall = ({
  call,
  sender
}: {
  call: SliceSmartAccountCall
  sender: Address
}) => {
  if (call.value !== 0n) return false
  if (
    normalizeAddress(call.target) !==
    normalizeAddress(sliceKernelTimelockPolicyAddress)
  ) {
    return false
  }

  try {
    const decoded = decodeFunctionData({
      abi: timelockPolicyAbi,
      data: call.data
    })
    if (decoded.functionName !== "cancelProposal") return false

    const [, account] = decoded.args
    return normalizeAddress(account) === normalizeAddress(sender)
  } catch {
    return false
  }
}

/**
 * The permissions a replayable change may install or remove: recovery (its
 * rotation-only call policy and timelock, the guardians' weighted signer).
 * Nothing an app is granted.
 */
const rotationPermissionShapes = [
  {
    policies: [
      sliceWalletKernelAddresses.scopedCallPolicy,
      sliceWalletKernelAddresses.timelockPolicy
    ],
    signer: sliceWalletKernelAddresses.weightedSigner
  }
] as const
const rotationPermissionModules = rotationPermissionShapes.flatMap(
  ({ policies, signer }) => [...policies, signer]
)

const isAcceptedRotationPermissionCall = ({
  call,
  chainId,
  sender
}: {
  call: SliceSmartAccountCall
  chainId: number
  sender: Address
}) => {
  if (call.value !== 0n || !isAddressEqual(call.target, sender)) return false
  try {
    const decoded = decodeFunctionData({
      abi: kernelValidationManagementAbi,
      data: call.data
    })
    if (decoded.functionName === "uninstallModule") {
      const [moduleType, module] = decoded.args
      return (
        (moduleType === 5n || moduleType === 6n) &&
        rotationPermissionModules.some((candidate) =>
          isAddressEqual(candidate, module)
        )
      )
    }
    if (decoded.functionName === "setNonce") {
      // The target's markers. Key 0 stays with operations bound to their
      // chain.
      const [key, sequence] = decoded.args
      return isAcceptedInstallNonceSetting({ grants: false, key, sequence })
    }
    // Every function admitted is named: anything else is refused here,
    // whatever the ABI above comes to hold.
    if (decoded.functionName !== "installModule") return false
    const [packages] = decoded.args
    const signer = packages.at(-1)
    const shape = rotationPermissionShapes.find(
      (candidate) =>
        signer !== undefined && isAddressEqual(candidate.signer, signer.module)
    )
    if (
      shape === undefined ||
      packages.length !== shape.policies.length + 1 ||
      !packages.every(isAcceptedKernelInstall) ||
      !shape.policies.every((policy, index) => {
        const install = packages[index]
        return (
          install !== undefined &&
          install.moduleType === 5n &&
          isAddressEqual(install.module, policy)
        )
      })
    )
      return false
    // A recovery's call policy is the rotation-only one, nothing broader.
    const callPolicy = packages.find((install) =>
      isAddressEqual(
        install.module,
        sliceWalletKernelAddresses.scopedCallPolicy
      )
    )
    return (
      callPolicy === undefined ||
      (size(callPolicy.moduleData) > 32 &&
        slice(callPolicy.moduleData, 32).toLowerCase() ===
          createRecoveryCallPolicy({ chainId }).data.toLowerCase())
    )
  } catch {
    return false
  }
}

/**
 * What a recovery may propose, and so what its execution runs: the rotation
 * of the root (WeightedValidator) and nothing else, as the recovery
 * permission's ScopedCallPolicy bounds it.
 */
export const isAcceptedSliceRecoveryExecutionCalls = (
  calls: readonly SliceSmartAccountCall[]
) =>
  calls.length > 0 &&
  calls.length <= maxAcceptedSliceCallsPerBatch &&
  calls.every((call) => isAcceptedRootLifecycleCall({ call }))

/**
 * A recovery proposal, signed once for every chain: the account's own
 * `createProposal` on TimelockPolicy, for the permission whose key signs the
 * operation (at `nonce`, the start of the request's own key), proposing the
 * operation at that key's next nonce, which may only rotate the WebAuthn
 * root.
 */
export const isAcceptedSliceRecoveryProposalCall = (
  call: SliceSmartAccountCall,
  { nonce }: { nonce: bigint }
) => {
  const { permissionId } = decodeKernelNonce(nonce)
  if (
    permissionId === undefined ||
    call.value !== 0n ||
    !isAddressEqual(call.target, sliceKernelTimelockPolicyAddress)
  )
    return false
  try {
    const decoded = decodeFunctionData({
      abi: timelockPolicyAbi,
      data: call.data
    })
    if (decoded.functionName !== "createProposal") return false
    const [id, proposalCallData, proposalNonce] = decoded.args
    if (
      id.toLowerCase() !==
        pad(permissionId, { dir: "right", size: 32 }).toLowerCase() ||
      proposalNonce !== nonce + 1n
    )
      return false
    const proposed = getSliceSmartAccountCalls(proposalCallData)
    return proposed !== null && isAcceptedSliceRecoveryExecutionCalls(proposed)
  } catch {
    return false
  }
}

/**
 * Whether a call may run in Kernel's replayable mode, signed once for every
 * chain: rotating the root (WeightedValidator), adding or removing one of
 * its owners, installing or removing a recovery permission, cancelling the
 * account's own recovery proposal, burning a recovery request's key, moving
 * the account's chain-bound rotation key on, or writing the account
 * target's two markers. Every other call stays chain-bound.
 */
export const isAcceptedSliceRotationCall = (
  call: SliceSmartAccountCall,
  { chainId, sender }: { chainId: number; sender: Address }
) =>
  isAcceptedRootLifecycleCall({ call }) ||
  isAcceptedRootOwnerCall({ call, sender }) ||
  isAcceptedRecoveryTimelockCancelCall({ call, sender }) ||
  isAcceptedRecoveryRequestBurnCall(call) ||
  isAcceptedRotationKeyBurnCall(call) ||
  isAcceptedRotationPermissionCall({ call, chainId, sender })

/**
 * Classifies a call against the static Slice policy. Dynamic slicer-address
 * resolution remains the responsibility of the caller.
 */
export const classifySliceSmartAccountCall = (
  call: SliceSmartAccountCall,
  {
    acceptedTokenApprovalSpenders = [],
    allowAccountAdministration,
    chainId,
    sender
  }: {
    acceptedTokenApprovalSpenders?: readonly Address[]
    allowAccountAdministration: boolean
    chainId: number
    sender: Address
  }
): SmartAccountCallClassification => {
  if (
    allowAccountAdministration &&
    (isAcceptedAccountValidationManagementCall({ call, sender }) ||
      isAcceptedRootLifecycleCall({ call }) ||
      isAcceptedRootOwnerCall({ call, sender }) ||
      isAcceptedRecoveryTimelockCancelCall({ call, sender }) ||
      isAcceptedRecoveryRequestBurnCall(call))
  ) {
    return "account"
  }

  // Commerce addresses exist only on Slice commerce chains. Resolve them only
  // after chain-agnostic Kernel administration has been classified.
  let productsModuleAddress: Address
  let fundsModuleAddress: Address
  let sliceCoreAddress: Address
  try {
    productsModuleAddress = getProductsModuleAddress(chainId)
    fundsModuleAddress = getFundsModuleAddress(chainId)
    sliceCoreAddress = getSliceCoreAddress(chainId)
  } catch {
    return "invalid"
  }
  const target = normalizeAddress(call.target)

  if (target === normalizeAddress(productsModuleAddress)) {
    return isAcceptedProductsModuleCalldata(call.data) ? "slice" : "invalid"
  }
  if (target === normalizeAddress(fundsModuleAddress)) return "slice"
  if (target === normalizeAddress(sliceCoreAddress)) {
    return isAcceptedSliceCoreCalldata(call.data) ? "slice" : "invalid"
  }
  if (isAcceptedGeneratedHookCalldata(call)) return "slice"
  if (
    isAcceptedTokenApproval({
      ...call,
      acceptedTokenApprovalSpenders,
      fundsModuleAddress,
      productsModuleAddress
    })
  ) {
    return "auxiliary"
  }
  return "unknown"
}

export const classifySliceSmartAccountCallsBatch = (
  calls: readonly SliceSmartAccountCall[],
  context: {
    acceptedTokenApprovalSpenders?: readonly Address[]
    allowAccountAdministration: boolean
    chainId: number
    sender: Address
  }
): SliceCallsBatchClassification => {
  if (calls.length === 0) return { status: "rejected", reason: "empty" }
  if (calls.length > maxAcceptedSliceCallsPerBatch) {
    return { status: "rejected", reason: "too_many_calls" }
  }

  const classifications = calls.map((call) =>
    classifySliceSmartAccountCall(call, context)
  )
  if (classifications.includes("invalid")) {
    return { status: "rejected", reason: "invalid_call" }
  }

  return {
    status: "classified",
    includesAccountAdministration: classifications.includes("account"),
    includesSliceIntent: classifications.some(
      (classification) =>
        classification === "slice" || classification === "account"
    ),
    unknownTargets: [
      ...new Set(
        calls
          .filter((_, index) => classifications[index] === "unknown")
          .map((call) => normalizeAddress(call.target) as Address)
      )
    ]
  }
}

export const isAcceptedSliceCallsOutcome = ({
  batch,
  unknownTargetsAreSlicers
}: {
  batch: SliceCallsBatchClassified
  unknownTargetsAreSlicers: readonly boolean[]
}): boolean => {
  if (unknownTargetsAreSlicers.length !== batch.unknownTargets.length) {
    return false
  }
  if (unknownTargetsAreSlicers.some((isSlicer) => isSlicer !== true)) {
    return false
  }
  return batch.unknownTargets.length > 0 || batch.includesSliceIntent
}

export const getSliceCheckoutSpendIntentFromCalls = (
  calls: readonly SliceSmartAccountCall[],
  chainId: number,
  expectedBuyer?: Address
): SliceCheckoutSpendIntent | null => {
  const productsModuleAddress = getProductsModuleAddress(chainId)
  if (calls.length === 0) return null
  const lastCall = calls[calls.length - 1]
  const permissionInstall = getSliceCheckoutPermissionInstall(lastCall, chainId)
  const paymentCalls = permissionInstall === null ? calls : calls.slice(0, -1)
  const checkoutCall = paymentCalls.at(-1)
  if (
    checkoutCall === undefined ||
    !isAddressEqual(checkoutCall.target, productsModuleAddress)
  )
    return null

  const approvals: SliceCheckoutSpendIntent["approvals"] = []
  let previousToken: Address | undefined
  for (let index = 0; index < paymentCalls.length - 1; index += 1) {
    const approvalCall = paymentCalls[index]
    if (approvalCall.value !== 0n) return null
    try {
      const approval = decodeFunctionData({
        abi: erc20Abi,
        data: approvalCall.data
      })
      if (approval.functionName !== "approve") return null
      const [spender, amount] = approval.args
      const token = approvalCall.target
      // A zero approval caps a token the order pays nothing in, where a site
      // found an allowance left to Slice Products.
      if (
        !isAddressEqual(spender, productsModuleAddress) ||
        (previousToken !== undefined &&
          previousToken.toLowerCase() >= token.toLowerCase())
      ) {
        return null
      }
      previousToken = token
      approvals.push({ amount, currency: token })
    } catch {
      return null
    }
  }

  let decoded: ReturnType<typeof decodeFunctionData<typeof productsModuleAbi>>
  try {
    decoded = decodeFunctionData({
      abi: productsModuleAbi,
      data: checkoutCall.data
    })
  } catch {
    return null
  }
  if (decoded.functionName !== "buy" && decoded.functionName !== "pay") {
    return null
  }

  const [buyer, paymentParams] =
    decoded.functionName === "buy"
      ? [decoded.args[0], decoded.args[2]]
      : [decoded.args[0], decoded.args[1]]
  if (
    (expectedBuyer !== undefined && !isAddressEqual(buyer, expectedBuyer)) ||
    (permissionInstall !== null && !isAddressEqual(buyer, lastCall.target))
  ) {
    return null
  }
  if (
    (decoded.functionName === "buy" && decoded.args[1].length === 0) ||
    (decoded.functionName === "pay" && paymentParams.length === 0)
  ) {
    return null
  }

  const intent: SliceCheckoutSpendIntent = {
    ...(permissionInstall === null ? {} : { permissionInstall }),
    approvals,
    buyer,
    functionName: decoded.functionName,
    nativeValue: checkoutCall.value,
    payments: [],
    purchases: []
  }

  // The tokens the order names, and those a payment sends an amount of.
  const usedCurrencies = new Set<string>()
  const paidCurrencies = new Set<string>()
  for (const payment of paymentParams) {
    intent.payments.push({
      amount: payment.amount,
      currency: payment.currency,
      recipient: payment.recipient,
      slicerId: payment.slicerId
    })
    if (!isAddressEqual(payment.currency, zeroAddress)) {
      usedCurrencies.add(payment.currency.toLowerCase())
      if (payment.amount > 0n)
        paidCurrencies.add(payment.currency.toLowerCase())
    }
  }

  if (decoded.functionName === "buy") {
    const [, purchases, , referrer, platform] = decoded.args
    for (const purchase of purchases) {
      if (!isAddressEqual(purchase.currency, zeroAddress)) {
        usedCurrencies.add(purchase.currency.toLowerCase())
      }
      intent.purchases.push({
        buyer,
        currency: purchase.currency,
        platform,
        pricingData: [...purchase.data.pricingData],
        products: purchase.products.map((product) => ({
          productId: product.productId,
          quantity: product.quantity,
          variantId: product.variantId
        })),
        referrer,
        slicerId: purchase.slicerId
      })
    }
  }

  // Every approval names a token the order uses, and every token a payment
  // sends carries one. A product line's token carries one where it has a
  // price, which whoever prices the order checks. One the order pays nothing
  // in needs none: Slice's checkout approves and buys in one operation, so it
  // leaves no allowance for the line to spend.
  const approvedCurrencies = new Set(
    intent.approvals.map(({ currency }) => currency.toLowerCase())
  )
  if (
    [...approvedCurrencies].some((currency) => !usedCurrencies.has(currency)) ||
    [...paidCurrencies].some((currency) => !approvedCurrencies.has(currency))
  ) {
    return null
  }
  return intent
}
