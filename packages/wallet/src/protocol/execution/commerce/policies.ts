import {
  fundsModuleAbi,
  hookAbi,
  productsModuleAbi,
  sliceCoreAbi,
  slicerAbi
} from "@slicekit/abi"
import {
  getFundsModuleAddress,
  getProductsModuleAddress,
  getSliceCoreAddress,
  sliceHookAddressList
} from "@slicekit/abi/deployments"
import {
  type Abi,
  type AbiFunction,
  type Address,
  isAddress,
  isAddressEqual,
  maxUint256,
  pad,
  toFunctionSelector,
  toHex
} from "viem"
import {
  createPositiveAmountRule,
  getWalletPermissionValidAfter,
  getWalletPolicyHash,
  normalizeWalletPolicyDescriptor,
  toWalletPermissionPolicies,
  type WalletPolicyCallRule,
  type WalletPolicyDescriptor,
  walletPolicyWildcardTarget
} from "../../policy"
import type {
  CreateSliceCheckoutPolicyParameters,
  CreateSliceStoreManagementPolicyParameters
} from "../../types/commerce"
export const sliceStoreManagementOperations = [
  "batchWithdraw",
  "addProduct",
  "editProduct",
  "editProductMetadata",
  "release",
  "removeProduct",
  "setProductType",
  "setProductTypeHooks",
  "setStoreConfig",
  "slice",
  "configureProduct",
  "_addCurrencies"
] as const

const getSelector = ({
  abi,
  functionName
}: {
  abi: Abi
  functionName: string
}) => {
  const matches = abi.filter(
    (item): item is AbiFunction =>
      item.type === "function" && item.name === functionName
  )
  if (matches.length !== 1) {
    throw new Error(`Expected one ABI function named ${functionName}.`)
  }
  return toFunctionSelector(matches[0])
}

const buySelector = getSelector({ abi: productsModuleAbi, functionName: "buy" })
const paySelector = getSelector({ abi: productsModuleAbi, functionName: "pay" })
const approveSelector = toFunctionSelector("approve(address,uint256)")
const configureHookSelector = getSelector({
  abi: hookAbi,
  functionName: "configure"
})
// `HookScope.Product`: the hooks of a product or one of its variants
const productHookScope = 2
const addCurrenciesSelector = getSelector({
  abi: slicerAbi,
  functionName: "_addCurrencies"
})
const releaseSelector = getSelector({
  abi: slicerAbi,
  functionName: "release"
})
const batchWithdrawSelector = getSelector({
  abi: fundsModuleAbi,
  functionName: "batchWithdraw"
})
const sliceSelector = getSelector({
  abi: sliceCoreAbi,
  functionName: "slice"
})

const productManagementSelectors = sliceStoreManagementOperations
  .filter(
    (operation) =>
      operation !== "batchWithdraw" &&
      operation !== "configureProduct" &&
      operation !== "_addCurrencies" &&
      operation !== "release" &&
      operation !== "slice"
  )
  .map((functionName) => getSelector({ abi: productsModuleAbi, functionName }))

const generatedHookAddresses = sliceHookAddressList

const uniqueAddresses = (values: readonly Address[]) => [
  ...new Map(values.map((value) => [value.toLowerCase(), value])).values()
]

/** The most token contracts a checkout key's approvals may name. */
export const maximumSliceCheckoutTokenAddresses = 16

/**
 * A checkout key's rules. Its approvals name Slice Products at any amount: a
 * zero approval caps a token a free order names but pays nothing in. Keys
 * made before that approve positive amounts only (`positiveApprovalsOnly`);
 * they stay valid, and the passkey pays those orders.
 */
const buildSliceCheckoutPolicyDescriptor = (
  {
    account,
    chainId,
    expiresAt,
    startsAt = getWalletPermissionValidAfter(),
    tokenAddresses
  }: CreateSliceCheckoutPolicyParameters,
  positiveApprovalsOnly: boolean
): WalletPolicyDescriptor => {
  const tokens =
    tokenAddresses === undefined ? undefined : uniqueAddresses(tokenAddresses)
  // The zero address is the wildcard target: listing it would approve any token.
  if (
    tokens !== undefined &&
    (tokens.length > maximumSliceCheckoutTokenAddresses ||
      tokens.some(
        (token) =>
          !isAddress(token, { strict: false }) ||
          isAddressEqual(token, walletPolicyWildcardTarget)
      ))
  )
    throw new Error(
      `A checkout key approves at most ${maximumSliceCheckoutTokenAddresses} token contracts, each a nonzero address.`
    )
  const productsModuleAddress = getProductsModuleAddress(chainId)
  const approveRule = (target: Address): WalletPolicyCallRule => ({
    parameterRules: [
      {
        condition: "equal",
        offset: 0,
        params: [pad(productsModuleAddress, { size: 32 })]
      },
      ...(positiveApprovalsOnly ? [createPositiveAmountRule(32)] : [])
    ],
    selector: approveSelector,
    target,
    valueLimit: 0n
  })
  const buyerRule = {
    condition: "equal" as const,
    offset: 0,
    params: [pad(account, { size: 32 })]
  }
  return {
    account,
    calls: [
      {
        parameterRules: [buyerRule],
        selector: buySelector,
        target: productsModuleAddress,
        valueLimit: maxUint256
      },
      {
        parameterRules: [buyerRule],
        selector: paySelector,
        target: productsModuleAddress,
        valueLimit: maxUint256
      },
      // No list: Slice Products may take any token (the co-signer prices every
      // approval in dollars). A list keeps approvals to exactly those tokens.
      ...(tokens === undefined
        ? [approveRule(walletPolicyWildcardTarget)]
        : tokens.map(approveRule))
    ],
    chainId,
    grantKind: "checkout",
    validAfter: startsAt,
    validUntil: expiresAt,
    version: 1
  }
}

export const createSliceCheckoutPolicyDescriptor = (
  parameters: CreateSliceCheckoutPolicyParameters
) => buildSliceCheckoutPolicyDescriptor(parameters, false)

/**
 * Every rule set a checkout key may hold for these parameters: the current
 * one, then that of keys made before zero approvals, which stay valid.
 */
export const getSliceCheckoutPolicyDescriptors = (
  parameters: CreateSliceCheckoutPolicyParameters
) =>
  [false, true].map((positiveApprovalsOnly) =>
    buildSliceCheckoutPolicyDescriptor(parameters, positiveApprovalsOnly)
  )

/**
 * The tokens a checkout policy's rules let Slice Products take: undefined for
 * any token (the wildcard approval), else exactly these. Native payments are
 * always allowed.
 */
export const getSliceCheckoutPolicyTokenAddresses = ({
  calls,
  chainId
}: Pick<WalletPolicyDescriptor, "calls" | "chainId">):
  | readonly Address[]
  | undefined => {
  const productsModuleAddress = getProductsModuleAddress(chainId)
  const approvals = calls.filter(
    (call) =>
      call.selector.toLowerCase() === approveSelector &&
      !isAddressEqual(call.target, productsModuleAddress)
  )
  return approvals.some((call) =>
    isAddressEqual(call.target, walletPolicyWildcardTarget)
  )
    ? undefined
    : approvals.map((call) => call.target)
}

export const assertSliceCheckoutPolicyDescriptor = (
  descriptor: WalletPolicyDescriptor
) => {
  const normalized = normalizeWalletPolicyDescriptor(descriptor)
  if (normalized.grantKind !== "checkout") {
    throw new Error("Expected a checkout wallet policy.")
  }
  const tokenAddresses = getSliceCheckoutPolicyTokenAddresses(normalized)
  const parameters = {
    account: normalized.account,
    chainId: normalized.chainId,
    expiresAt: normalized.validUntil,
    startsAt: normalized.validAfter,
    ...(tokenAddresses === undefined ? {} : { tokenAddresses })
  }
  let expectedHashes: ReturnType<typeof getWalletPolicyHash>[]
  try {
    expectedHashes =
      getSliceCheckoutPolicyDescriptors(parameters).map(getWalletPolicyHash)
  } catch {
    throw new Error("Checkout wallet policy contains unsupported authority.")
  }
  if (!expectedHashes.includes(getWalletPolicyHash(normalized))) {
    throw new Error("Checkout wallet policy contains unsupported authority.")
  }
  return normalized
}

export const createSliceStoreManagementPolicyDescriptor = ({
  account,
  chainId,
  expiresAt,
  operations = sliceStoreManagementOperations,
  store,
  startsAt = getWalletPermissionValidAfter()
}: CreateSliceStoreManagementPolicyParameters): WalletPolicyDescriptor => {
  const selected = new Set(operations)
  if (
    selected.size === 0 ||
    operations.some(
      (operation) => !sliceStoreManagementOperations.includes(operation)
    )
  ) {
    throw new Error("Select at least one supported store-management operation.")
  }
  if (
    store !== undefined &&
    (!isAddress(store.address) ||
      isAddressEqual(store.address, walletPolicyWildcardTarget) ||
      store.slicerId < 0n ||
      store.slicerId > maxUint256 ||
      selected.has("slice") ||
      selected.has("batchWithdraw"))
  ) {
    throw new Error("Selected operations cannot be limited to this store.")
  }
  const productsModuleAddress = getProductsModuleAddress(chainId)
  const fundsModuleAddress = getFundsModuleAddress(chainId)
  const sliceCoreAddress = getSliceCoreAddress(chainId)
  const descriptor: WalletPolicyDescriptor = {
    account,
    calls: [
      ...productManagementSelectors.map((selector) => ({
        parameterRules: [],
        selector,
        target: productsModuleAddress,
        valueLimit: 0n
      })),
      ...generatedHookAddresses.map((target) => ({
        parameterRules: [
          {
            condition: "equal" as const,
            offset: 32,
            params: [pad(toHex(productHookScope), { size: 32 })]
          }
        ],
        selector: configureHookSelector,
        target,
        valueLimit: 0n
      })),
      {
        parameterRules: [],
        selector: addCurrenciesSelector,
        target: walletPolicyWildcardTarget,
        valueLimit: 0n
      },
      {
        parameterRules: [
          {
            condition: "equal",
            offset: 0,
            params: [pad(account, { size: 32 })]
          },
          {
            condition: "equal",
            offset: 64,
            params: [pad(toHex(1), { size: 32 })]
          }
        ],
        selector: releaseSelector,
        target: walletPolicyWildcardTarget,
        valueLimit: 0n
      },
      {
        parameterRules: [
          {
            condition: "equal",
            offset: 0,
            params: [pad(account, { size: 32 })]
          }
        ],
        selector: batchWithdrawSelector,
        target: fundsModuleAddress,
        valueLimit: 0n
      },
      {
        parameterRules: [],
        selector: sliceSelector,
        target: sliceCoreAddress,
        valueLimit: 0n
      }
    ],
    chainId,
    grantKind: "management",
    validAfter: startsAt,
    validUntil: expiresAt,
    version: 1
  }
  const selectedSelectors = new Set(
    [...selected].map((operation) => {
      if (operation === "configureProduct") return configureHookSelector
      if (operation === "_addCurrencies") return addCurrenciesSelector
      if (operation === "release") return releaseSelector
      if (operation === "batchWithdraw") return batchWithdrawSelector
      if (operation === "slice") return sliceSelector
      return getSelector({ abi: productsModuleAbi, functionName: operation })
    })
  )
  return normalizeWalletPolicyDescriptor({
    ...descriptor,
    calls: descriptor.calls
      .filter((call) => selectedSelectors.has(call.selector))
      .map((call) =>
        store === undefined
          ? call
          : isAddressEqual(call.target, walletPolicyWildcardTarget)
            ? { ...call, target: store.address }
            : {
                ...call,
                parameterRules: [
                  ...call.parameterRules,
                  {
                    condition: "equal" as const,
                    offset: 0,
                    params: [pad(toHex(store.slicerId), { size: 32 })]
                  }
                ]
              }
      )
  })
}

export const assertSliceStoreManagementPolicyDescriptor = (
  descriptor: WalletPolicyDescriptor,
  parentPolicy?: WalletPolicyDescriptor
) => {
  const normalized = normalizeWalletPolicyDescriptor(descriptor)
  if (normalized.grantKind !== "management") {
    throw new Error("Expected a store-management wallet policy.")
  }
  const expected = createSliceStoreManagementPolicyDescriptor({
    account: normalized.account,
    chainId: normalized.chainId,
    expiresAt: normalized.validUntil,
    startsAt: normalized.validAfter
  })
  const narrowsRule = (
    call: WalletPolicyCallRule,
    allowed: WalletPolicyCallRule
  ) =>
    call.selector === allowed.selector &&
    call.valueLimit <= allowed.valueLimit &&
    allowed.parameterRules.every((required) =>
      call.parameterRules.some(
        (rule) =>
          rule.condition === required.condition &&
          rule.offset === required.offset &&
          rule.params.length === required.params.length &&
          rule.params.every(
            (value, index) =>
              value.toLowerCase() === required.params[index]?.toLowerCase()
          )
      )
    )
  const isAttenuation = (parent: WalletPolicyDescriptor) =>
    isAddressEqual(normalized.account, parent.account) &&
    normalized.chainId === parent.chainId &&
    normalized.grantKind === parent.grantKind &&
    normalized.validAfter >= parent.validAfter &&
    normalized.validUntil <= parent.validUntil &&
    (parent.rateLimit === undefined ||
      (normalized.rateLimit !== undefined &&
        normalized.rateLimit.intervalSec === parent.rateLimit.intervalSec &&
        normalized.rateLimit.count <= parent.rateLimit.count)) &&
    normalized.calls.every((call) => {
      const rules = parent.calls.filter(
        (allowed) => allowed.selector === call.selector
      )
      const inherited =
        rules.find((allowed) => isAddressEqual(call.target, allowed.target)) ??
        rules.find((allowed) =>
          isAddressEqual(allowed.target, walletPolicyWildcardTarget)
        )
      if (inherited === undefined || !narrowsRule(call, inherited)) return false
      if (!isAddressEqual(call.target, walletPolicyWildcardTarget)) return true
      // Exact-target rules override wildcard rules. Removing such an override
      // must not let the remaining wildcard evade the parent's stricter rule.
      return rules.every((allowed) => {
        const effective =
          normalized.calls.find(
            (candidate) =>
              candidate.selector === call.selector &&
              isAddressEqual(candidate.target, allowed.target)
          ) ?? call
        return narrowsRule(effective, allowed)
      })
    })
  // Extra constraints may narrow a canonical rule, but cannot replace required
  // recipient/withdrawal constraints or expand a signed parent snapshot.
  if (
    !isAttenuation(normalizeWalletPolicyDescriptor(expected)) ||
    (parentPolicy !== undefined &&
      !isAttenuation(assertSliceStoreManagementPolicyDescriptor(parentPolicy)))
  ) {
    throw new Error("Store-management policy contains unsupported authority.")
  }
  return normalized
}

export const createSliceStoreManagementPermissionPolicies = (
  parameters: CreateSliceStoreManagementPolicyParameters
) =>
  toWalletPermissionPolicies(
    createSliceStoreManagementPolicyDescriptor(parameters)
  )
