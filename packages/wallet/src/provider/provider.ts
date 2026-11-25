import {
  type Address,
  type Hex,
  isAddress,
  isAddressEqual,
  isHex,
  numberToHex
} from "viem"
import { parseSliceWalletFrameSession } from "../ceremony/protocol"
import { isWholeByteHex, isWholeByteTypedData } from "../ceremony/validation"
import {
  getSliceWalletChainPolicy,
  type SliceWalletFrameSession,
  type SliceWalletProtocolValue
} from "../protocol/index"
import type {
  SliceWalletEip1193Provider,
  SliceWalletProviderEventMap,
  SliceWalletProviderRequestArguments,
  SliceWalletProviderValue
} from "../types"
import type { SliceWalletProviderConfig } from "../types/providerInternal"
import { SliceWalletUserRejectedRequestError } from "../userRejectedRequest"
import {
  invalidProviderRequest,
  SliceWalletProviderRpcError,
  unauthorizedProviderRequest,
  unsupportedProviderMethod
} from "./errors"
import {
  assertSliceWalletAppCallTargets,
  parseSliceWalletGrantPermissions,
  parseSliceWalletSendCalls,
  parseSliceWalletTransaction
} from "./protocol"
import { createSliceWalletProviderRuntime } from "./runtime"

type ProviderEvent = keyof SliceWalletProviderEventMap
type ProviderEventPayload = SliceWalletProviderEventMap[ProviderEvent]
type ProviderEventListener = (payload: ProviderEventPayload) => void
type FullProviderRuntime = ReturnType<typeof createSliceWalletProviderRuntime>
type ProviderRuntime = Omit<
  FullProviderRuntime,
  | "connect"
  | "connectWithExtension"
  | "getChainRuntime"
  | "requestExtension"
  | "switchAccount"
  | "waitForSuccessfulUserOperation"
> & {
  connect: (
    appLogo?: string,
    allowWalletSelection?: boolean
  ) => Promise<{ rootAccount: { address: Address } }>
  connectWithExtension: (
    extension: Parameters<FullProviderRuntime["connectWithExtension"]>[0]
  ) => Promise<{
    extension?: Awaited<
      ReturnType<FullProviderRuntime["connectWithExtension"]>
    >["extension"]
    wallet: { rootAccount: { address: Address } }
  }>
  requestExtension: (
    extension: Parameters<FullProviderRuntime["requestExtension"]>[0]
  ) => ReturnType<FullProviderRuntime["requestExtension"]>
  switchAccount: (
    extension?: Parameters<FullProviderRuntime["switchAccount"]>[0]
  ) => Promise<{
    extension?: Awaited<
      ReturnType<FullProviderRuntime["switchAccount"]>
    >["extension"]
    wallet: { rootAccount: { address: Address } }
  }>
  waitForSuccessfulUserOperation: (
    hash: Hex,
    chainId?: number
  ) => Promise<{ receipt: { transactionHash: Hex } }>
}
type ProviderDependencies = {
  createRuntime?: (config: SliceWalletProviderConfig) => ProviderRuntime
}

const paramsArray = (
  params: SliceWalletProviderRequestArguments["params"],
  label: string
) => {
  if (!Array.isArray(params)) {
    throw invalidProviderRequest(`${label} params must be an array.`)
  }
  return params
}

/**
 * Typed data as its values are checked before signing. Text that isn't JSON
 * has none to check: the runtime that parses it refuses it.
 */
const parseTypedData = (typedDataJson: string): SliceWalletProtocolValue => {
  try {
    return JSON.parse(typedDataJson) as SliceWalletProtocolValue
  } catch {
    return null
  }
}

const singleStringParam = (
  params: SliceWalletProviderRequestArguments["params"],
  label: string
) => {
  const values = paramsArray(params, label)
  if (values.length !== 1 || typeof values[0] !== "string") {
    throw invalidProviderRequest(`${label} expects one string parameter.`)
  }
  return values[0]
}

const assertNoParams = (
  params: SliceWalletProviderRequestArguments["params"],
  label: string
) => {
  if (params === undefined) return
  if (paramsArray(params, label).length !== 0) {
    throw invalidProviderRequest(`${label} expects no parameters.`)
  }
}

const singlePermissionId = (
  params: SliceWalletProviderRequestArguments["params"],
  label: string
) => {
  const value = singleStringParam(params, label)
  if (!/^0x[0-9a-fA-F]{8}$/.test(value)) {
    throw invalidProviderRequest(`${label} expects a four-byte permission id.`)
  }
  return value as Hex
}

const getConnectedAccount = async (
  runtime: Pick<ProviderRuntime, "getAccounts">
) => {
  const accounts = await runtime.getAccounts()
  const account = accounts[0]
  if (account === undefined) throw unauthorizedProviderRequest()
  return account
}

const hasGenericAuthorityDeployment = (chainId: number) => {
  try {
    return getSliceWalletChainPolicy(chainId).authorityAdmission.generic
  } catch {
    return false
  }
}

const accountPermission = (origin: string) => ({
  caveats: [],
  date: Date.now(),
  id: `eth_accounts:${origin}`,
  invoker: origin,
  parentCapability: "eth_accounts"
})

const parseConnectBranding = (input: {
  readonly [key: string]: SliceWalletProviderValue
}) => {
  if (
    (input.appLogo !== undefined && typeof input.appLogo !== "string") ||
    (input.allowWalletSelection !== undefined &&
      typeof input.allowWalletSelection !== "boolean")
  )
    throw invalidProviderRequest(
      "Connect branding must contain a string appLogo and a boolean allowWalletSelection."
    )
  return {
    appLogo: input.appLogo,
    allowWalletSelection: input.allowWalletSelection === true
  }
}

const parseRequestAccounts = (
  params: SliceWalletProviderRequestArguments["params"]
) => {
  // EIP-1193 also permits object-form params. Our optional branding extension
  // is array-only; object params retain the standard parameterless behavior.
  const values = Array.isArray(params) ? params : []
  if (values.length === 0) return parseConnectBranding({})
  const input = values[0]
  if (
    values.length !== 1 ||
    input === null ||
    typeof input !== "object" ||
    Array.isArray(input) ||
    Object.keys(input).some(
      (key) => key !== "appLogo" && key !== "allowWalletSelection"
    )
  )
    throw invalidProviderRequest(
      "eth_requestAccounts expects optional connect branding."
    )
  return parseConnectBranding(input)
}

/** What `wallet_connect`'s `grantPermissions` capability carries. */
const grantCapabilityKeys = new Set([
  "expiry",
  "feeLimit",
  "optional",
  "permissions",
  "rateLimit",
  "spendingLimits"
])

const parseWalletConnect = (
  params: SliceWalletProviderRequestArguments["params"]
) => {
  const values = paramsArray(params, "wallet_connect")
  const input = values[0]
  if (
    values.length !== 1 ||
    typeof input !== "object" ||
    input === null ||
    Array.isArray(input) ||
    Object.keys(input).some(
      (key) =>
        key !== "version" &&
        key !== "capabilities" &&
        key !== "appLogo" &&
        key !== "allowWalletSelection"
    ) ||
    input.version !== "1"
  ) {
    throw invalidProviderRequest("Slice Wallet supports wallet_connect v1.")
  }
  const { appLogo, allowWalletSelection } = parseConnectBranding(input)
  if (input.capabilities === undefined) return { appLogo, allowWalletSelection }
  if (
    typeof input.capabilities !== "object" ||
    input.capabilities === null ||
    Array.isArray(input.capabilities)
  ) {
    throw invalidProviderRequest(
      "wallet_connect capabilities must be an object."
    )
  }
  let grantPermissions:
    | {
        optional: boolean
        params: readonly [SliceWalletProviderValue]
      }
    | undefined
  for (const [name, capability] of Object.entries(input.capabilities)) {
    if (name === "grantPermissions") {
      if (
        typeof capability !== "object" ||
        capability === null ||
        Array.isArray(capability) ||
        Object.keys(capability).some((key) => !grantCapabilityKeys.has(key)) ||
        !("expiry" in capability) ||
        !("permissions" in capability) ||
        !("spendingLimits" in capability) ||
        (Reflect.get(capability, "optional") !== undefined &&
          typeof Reflect.get(capability, "optional") !== "boolean")
      ) {
        throw invalidProviderRequest(
          "wallet_connect grantPermissions capability is invalid."
        )
      }
      const grantCapability = capability as {
        readonly [key: string]: SliceWalletProviderValue | undefined
      }
      grantPermissions = {
        optional: grantCapability.optional === true,
        params: [
          Object.fromEntries(
            Object.entries(grantCapability).filter(
              ([key]) => key !== "optional"
            )
          )
        ]
      }
      continue
    }
    if (
      typeof capability === "object" &&
      capability !== null &&
      !Array.isArray(capability) &&
      Reflect.get(capability, "optional") === true
    ) {
      continue
    }
    throw new SliceWalletProviderRpcError(
      5700,
      `Unsupported wallet_connect capability: ${name}.`
    )
  }
  return {
    appLogo,
    allowWalletSelection,
    ...(grantPermissions === undefined ? {} : { grantPermissions })
  }
}

const assertEthAccountsRequest = (
  params: SliceWalletProviderRequestArguments["params"]
) => {
  const values = paramsArray(params, "wallet_requestPermissions")
  const permissions = values[0]
  if (
    values.length !== 1 ||
    typeof permissions !== "object" ||
    permissions === null ||
    Array.isArray(permissions) ||
    Object.keys(permissions).length !== 1 ||
    typeof permissions.eth_accounts !== "object" ||
    permissions.eth_accounts === null ||
    Array.isArray(permissions.eth_accounts)
  ) {
    throw invalidProviderRequest("Only eth_accounts permission is supported.")
  }
}

const assertEthAccountsRevocation = (
  params: SliceWalletProviderRequestArguments["params"]
) => {
  const values = paramsArray(params, "wallet_revokePermissions")
  const permission = values[0]
  const keyedRequest =
    typeof permission === "object" &&
    permission !== null &&
    !Array.isArray(permission) &&
    Object.keys(permission).length === 1 &&
    typeof permission.eth_accounts === "object" &&
    permission.eth_accounts !== null &&
    !Array.isArray(permission.eth_accounts)
  const returnedPermission =
    typeof permission === "object" &&
    permission !== null &&
    !Array.isArray(permission) &&
    permission.parentCapability === "eth_accounts"
  if (values.length !== 1 || (!keyedRequest && !returnedPermission)) {
    throw invalidProviderRequest("Only eth_accounts permission is supported.")
  }
}

const parseCapabilityChainIds = (
  value: SliceWalletProviderValue | undefined
) => {
  if (value === undefined) return null
  if (!Array.isArray(value)) {
    throw invalidProviderRequest("Capability chain ids must be an array.")
  }
  return value.map((chainId) => {
    if (
      typeof chainId !== "string" ||
      !/^0x(?:0|[1-9a-fA-F][0-9a-fA-F]*)$/.test(chainId)
    ) {
      throw invalidProviderRequest("Capability chain id must be hex.")
    }
    const parsedChainId = BigInt(chainId)
    if (parsedChainId > BigInt(Number.MAX_SAFE_INTEGER)) {
      throw invalidProviderRequest("Capability chain id is too large.")
    }
    return Number(parsedChainId)
  })
}

const parseChainId = (value: SliceWalletProviderValue | undefined) => {
  if (
    typeof value !== "string" ||
    !/^0x(?:0|[1-9a-fA-F][0-9a-fA-F]*)$/.test(value)
  ) {
    throw invalidProviderRequest("Wallet chain id must be hex.")
  }
  const chainId = BigInt(value)
  if (chainId > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw invalidProviderRequest("Wallet chain id is too large.")
  }
  return Number(chainId)
}

const assertAccountParam = (
  value: SliceWalletProviderValue,
  account: Address
) => {
  if (
    typeof value !== "string" ||
    !isAddress(value) ||
    value.toLowerCase() !== account.toLowerCase()
  ) {
    throw new SliceWalletProviderRpcError(
      4100,
      "Requested account is not connected."
    )
  }
}

/**
 * The store-management key an app offers with its calls, read as the
 * connected account's on the calls' chain, or refused.
 */
const parseManagementOffer = ({
  account,
  chainId,
  management
}: {
  account: Address
  chainId: number
  management: SliceWalletFrameSession
}) => {
  let session: SliceWalletFrameSession
  try {
    session = parseSliceWalletFrameSession(
      management as SliceWalletProtocolValue
    )
  } catch {
    throw invalidProviderRequest("The management session is invalid.")
  }
  if (
    session.grantKind !== "management" ||
    session.chainId !== chainId ||
    !isAddressEqual(session.account, account)
  ) {
    throw invalidProviderRequest(
      "The management session must be the connected account's store-management key on the calls' chain."
    )
  }
  return session
}

export const createSliceWalletProviderInternal = (
  config: SliceWalletProviderConfig,
  {
    createRuntime = createSliceWalletProviderRuntime
  }: ProviderDependencies = {}
): SliceWalletEip1193Provider => {
  const listeners = new Map<ProviderEvent, Set<ProviderEventListener>>()
  const getOrigin = () => {
    if (config.origin !== undefined) return config.origin
    const href = config.window?.location.href ?? globalThis.location?.href
    if (href === undefined) {
      throw new SliceWalletProviderRpcError(
        4100,
        "Wallet permissions require a browser origin."
      )
    }
    return new URL(href).origin
  }

  const emit = <Event extends ProviderEvent>(
    event: Event,
    payload: SliceWalletProviderEventMap[Event]
  ) => {
    for (const listener of listeners.get(event) ?? []) {
      try {
        listener(payload)
      } catch (error) {
        // A consumer callback must not turn a successfully committed wallet
        // transition into a rejected RPC request.
        if (typeof globalThis.reportError === "function") {
          try {
            globalThis.reportError(error)
          } catch {}
        }
      }
    }
  }

  const runtime = createRuntime({
    ...config,
    onConnectReady: () => emit("connectReady", null)
  })
  let connectGeneration = 0
  const readAccountName = () => {
    try {
      return runtime.getAccountName()
    } catch {
      return null
    }
  }
  // The name arrives with each connection through Slice ID and is stored
  // with the account; listeners hear when a connection changed it.
  let knownAccountName = readAccountName()
  const syncAccountName = () => {
    const name = readAccountName()
    if (name === knownAccountName) return
    knownAccountName = name
    emit("accountNameChanged", name)
  }

  const connect = async (appLogo?: string, allowWalletSelection = false) => {
    const generation = connectGeneration
    const before = await runtime.getAccounts()
    if (generation !== connectGeneration)
      throw new SliceWalletUserRejectedRequestError()
    const wallet = await runtime.connect(appLogo, allowWalletSelection)
    if (before.length === 0) {
      const chainId = numberToHex(runtime.chainId)
      emit("connect", { chainId })
      emit("accountsChanged", [wallet.rootAccount.address])
    }
    syncAccountName()
    return wallet.rootAccount.address
  }

  const disconnect = async () => {
    const before = await runtime.getAccounts()
    const cleanup = runtime.disconnect()
    if (before.length > 0) {
      emit("accountsChanged", [])
      emit("disconnect", { code: 4900, message: "Slice Wallet disconnected." })
    }
    try {
      await cleanup
    } finally {
      syncAccountName()
    }
  }

  const switchAccount: SliceWalletEip1193Provider["switchAccount"] = async (
    extension
  ) => {
    const before = await runtime.getAccounts()
    const result = await runtime.switchAccount(extension)
    const account = result.wallet.rootAccount.address
    if (
      before[0] === undefined ||
      before[0].toLowerCase() !== account.toLowerCase()
    ) {
      emit("accountsChanged", [account])
    }
    syncAccountName()
    return {
      account,
      ...(result.extension === undefined ? {} : { extension: result.extension })
    }
  }

  const connectWithExtension: SliceWalletEip1193Provider["connectWithExtension"] =
    async (extension) => {
      const generation = connectGeneration
      const before = await runtime.getAccounts()
      if (generation !== connectGeneration)
        throw new SliceWalletUserRejectedRequestError()
      const result = await runtime.connectWithExtension(extension)
      const account = result.wallet.rootAccount.address
      if (before.length === 0) {
        emit("connect", { chainId: numberToHex(runtime.chainId) })
        emit("accountsChanged", [account])
      }
      syncAccountName()
      return {
        account,
        ...(result.extension === undefined
          ? {}
          : { extension: result.extension })
      }
    }

  const requestExtension: SliceWalletEip1193Provider["requestExtension"] = (
    extension
  ) => runtime.requestExtension(extension)

  const subscribePendingCeremony: SliceWalletEip1193Provider["subscribePendingCeremony"] =
    (listener) => runtime.subscribePendingCeremony(listener)

  const sendCallsOrAuthorizeManagement: NonNullable<
    SliceWalletEip1193Provider["sendCallsOrAuthorizeManagement"]
  > = async ({ calls, chainId, management, onSubmitted }) => {
    // What `wallet_sendCalls` checks of the same calls.
    const account = await getConnectedAccount(runtime)
    if (calls.length === 0 || calls.length > 64) {
      throw invalidProviderRequest(
        "Wallet calls must contain between 1 and 64 calls."
      )
    }
    assertSliceWalletAppCallTargets({ account, calls })
    if (!runtime.supportedChainIds.includes(chainId)) {
      throw new SliceWalletProviderRpcError(
        5710,
        "Requested chain is unsupported."
      )
    }
    return runtime.sendCallsOrAuthorizeManagement(
      calls,
      chainId,
      management === undefined
        ? undefined
        : parseManagementOffer({ account, chainId, management }),
      onSubmitted
    )
  }

  const request = async ({
    method,
    params
  }: SliceWalletProviderRequestArguments): Promise<
    SliceWalletProviderValue | undefined
  > => {
    if (method === "eth_chainId") return numberToHex(runtime.chainId)
    if (method === "net_version") return String(runtime.chainId)
    if (method === "eth_accounts") return runtime.getAccounts()
    if (method === "eth_requestAccounts") {
      const { appLogo, allowWalletSelection } = parseRequestAccounts(params)
      return [await connect(appLogo, allowWalletSelection)]
    }
    if (method === "wallet_connect") {
      const parsed = parseWalletConnect(params)
      const wasConnected = (await runtime.getAccounts()).length > 0
      const account = await connect(parsed.appLogo, parsed.allowWalletSelection)
      let grantedPermission: SliceWalletProviderValue | undefined
      if (parsed.grantPermissions !== undefined) {
        try {
          grantedPermission = await runtime.createGrant(
            parseSliceWalletGrantPermissions({
              account,
              chainId: runtime.chainId,
              networkFees: await runtime.getNetworkFees(),
              now: Math.floor(Date.now() / 1_000),
              params: parsed.grantPermissions.params
            }),
            { reuseMatching: true }
          )
        } catch (error) {
          if (!parsed.grantPermissions.optional) {
            if (!wasConnected) await disconnect().catch(() => undefined)
            throw error
          }
        }
      }
      return {
        accounts: [
          {
            address: account,
            capabilities: {
              ...(grantedPermission === undefined
                ? {}
                : { grantPermissions: grantedPermission })
            }
          }
        ]
      }
    }
    if (method === "wallet_disconnect") {
      await disconnect()
      return undefined
    }
    if (method === "wallet_switchAccount") {
      assertNoParams(params, method)
      return (await switchAccount()).account
    }
    if (method === "wallet_requestPermissions") {
      assertEthAccountsRequest(params)
      await connect()
      return [accountPermission(getOrigin())]
    }
    if (method === "wallet_getPermissions") {
      return (await runtime.getAccounts()).length === 0
        ? []
        : [accountPermission(getOrigin())]
    }
    if (method === "wallet_revokePermissions") {
      assertEthAccountsRevocation(params)
      const before = await runtime.getAccounts()
      const revokedStoredAccount = await runtime.revokePermissions()
      if (before.length > 0 || revokedStoredAccount) {
        emit("accountsChanged", [])
        emit("disconnect", {
          code: 4900,
          message: "Slice Wallet permissions revoked."
        })
      }
      syncAccountName()
      return null
    }
    if (method === "wallet_switchEthereumChain") {
      const values = paramsArray(params, "wallet_switchEthereumChain")
      const value = values[0]
      if (
        values.length !== 1 ||
        typeof value !== "object" ||
        value === null ||
        Array.isArray(value) ||
        Object.keys(value).some((key) => key !== "chainId")
      ) {
        throw invalidProviderRequest(
          "wallet_switchEthereumChain expects one chain id."
        )
      }
      const chainId = parseChainId(value.chainId)
      const previousChainId = runtime.chainId
      runtime.switchChain(chainId)
      if (previousChainId !== chainId)
        emit("chainChanged", numberToHex(chainId))
      return null
    }
    if (method === "wallet_addEthereumChain") {
      const values = paramsArray(params, "wallet_addEthereumChain")
      const value = values[0]
      if (
        values.length !== 1 ||
        typeof value !== "object" ||
        value === null ||
        Array.isArray(value) ||
        typeof value.chainId !== "string"
      ) {
        throw invalidProviderRequest(
          "wallet_addEthereumChain expects one chain object."
        )
      }
      const chainId = parseChainId(value.chainId)
      if (!runtime.supportedChainIds.includes(chainId)) {
        throw new SliceWalletProviderRpcError(
          4902,
          "Requested chain is unsupported."
        )
      }
      return null
    }
    if (method === "wallet_getCapabilities") {
      const account = await getConnectedAccount(runtime)
      const values = paramsArray(params, "wallet_getCapabilities")
      if (values.length < 1 || values.length > 2) {
        throw invalidProviderRequest(
          "wallet_getCapabilities expects an account and optional chain ids."
        )
      }
      assertAccountParam(values[0], account)
      const requestedChainIds = parseCapabilityChainIds(values[1])
      const chainIds = (requestedChainIds ?? runtime.supportedChainIds).filter(
        (chainId) => runtime.supportedChainIds.includes(chainId)
      )
      return Object.fromEntries(
        chainIds.map((chainId) => [
          numberToHex(chainId),
          {
            atomic: { status: "supported" },
            paymasterService: { supported: true },
            // Slice ID sponsors here through its own paymaster: ask for
            // sponsorship without a paymaster URL.
            ...(runtime.paymasterAvailable(chainId)
              ? { sliceSponsorship: { supported: true } }
              : {}),
            ...(hasGenericAuthorityDeployment(chainId)
              ? {
                  slicePermissions: {
                    supportedTemplates: [
                      "native-transfer",
                      "erc20-transfer",
                      "permit2-allowance"
                    ],
                    version: "1"
                  }
                }
              : {})
          }
        ])
      )
    }
    if (method === "wallet_sendCalls") {
      const account = await getConnectedAccount(runtime)
      const request = parseSliceWalletSendCalls({
        account,
        chainId: runtime.chainId,
        params,
        paymasterAvailable: runtime.paymasterAvailable,
        supportedChainIds: runtime.supportedChainIds
      })
      assertSliceWalletAppCallTargets({ account, calls: request.calls })
      return {
        id: (
          await runtime.sendCalls(
            request.calls,
            request.id,
            request.paymasterService,
            request.chainId
          )
        ).id
      }
    }
    if (method === "wallet_getCallsStatus") {
      return runtime.getCallsStatus(singleStringParam(params, method))
    }
    if (method === "wallet_showCallsStatus") {
      throw unsupportedProviderMethod(method)
    }
    if (method === "eth_sendTransaction") {
      const account = await getConnectedAccount(runtime)
      const transaction = parseSliceWalletTransaction(params)
      assertAccountParam(transaction.from, account)
      assertSliceWalletAppCallTargets({ account, calls: [transaction.call] })
      if (
        transaction.chainId !== undefined &&
        transaction.chainId !== runtime.chainId
      ) {
        if (!runtime.supportedChainIds.includes(transaction.chainId)) {
          throw new SliceWalletProviderRpcError(
            4902,
            "Requested chain is not configured in Slice Wallet."
          )
        }
        throw new SliceWalletProviderRpcError(
          4901,
          "Requested chain is configured but inactive; switch chains first."
        )
      }
      const chainId = runtime.chainId
      const submitted = await runtime.sendCalls([transaction.call])
      const receipt = await runtime.waitForSuccessfulUserOperation(
        submitted.userOperationHash,
        chainId
      )
      return receipt.receipt.transactionHash
    }
    if (method === "personal_sign") {
      const account = await getConnectedAccount(runtime)
      const values = paramsArray(params, method)
      if (values.length !== 2) {
        throw invalidProviderRequest("personal_sign expects data and account.")
      }
      const data = values[0]
      if (typeof data !== "string" || !isHex(data, { strict: true })) {
        throw invalidProviderRequest("personal_sign data must be hex.")
      }
      // An odd number of digits has no bytes to sign: what would be signed
      // is not what the string reads as.
      if (!isWholeByteHex(data)) {
        throw invalidProviderRequest(
          "personal_sign data must have an even number of hex digits."
        )
      }
      assertAccountParam(values[1], account)
      return runtime.signMessage({ raw: data })
    }
    if (method === "eth_signTypedData_v4") {
      const account = await getConnectedAccount(runtime)
      const values = paramsArray(params, method)
      if (values.length !== 2) {
        throw invalidProviderRequest(
          "eth_signTypedData_v4 expects account and typed data."
        )
      }
      assertAccountParam(values[0], account)
      if (typeof values[1] !== "string") {
        throw invalidProviderRequest("Typed data must be serialized JSON.")
      }
      if (!isWholeByteTypedData(parseTypedData(values[1]))) {
        throw invalidProviderRequest(
          "Typed data bytes must have an even number of hex digits."
        )
      }
      return runtime.signTypedData(values[1])
    }
    if (method === "wallet_grantPermissions") {
      const account = await getConnectedAccount(runtime)
      // An identical grant this browser holds is reused: reconnecting asks
      // for it again, and neither a window nor an operation is needed.
      return runtime.createGrant(
        parseSliceWalletGrantPermissions({
          account,
          chainId: runtime.chainId,
          networkFees: await runtime.getNetworkFees(),
          now: Math.floor(Date.now() / 1000),
          params
        }),
        { reuseMatching: true }
      )
    }
    if (method === "wallet_getSessionPermissions") {
      assertNoParams(params, method)
      return runtime.getGrants()
    }
    if (method === "wallet_rotateSessionPermission") {
      return runtime.rotateGrant(singlePermissionId(params, method))
    }
    if (method === "wallet_revokeSessionPermission") {
      await runtime.revokeGrant(singlePermissionId(params, method))
      return null
    }

    const forwarded = await runtime.forwardRpc(method, params)
    if (forwarded.handled) return forwarded.result
    throw unsupportedProviderMethod(method)
  }

  return {
    get accountName() {
      return readAccountName()
    },
    cancelPendingCeremony: () => {
      // getAccounts may still be hydrating before a ceremony exists to abort.
      connectGeneration++
      runtime.cancelPendingCeremony()
    },
    prewarmConnect: (options) => runtime.prewarmConnect(options),
    cancelPrewarm: () => runtime.cancelPrewarm(),
    connectWithExtension,
    continueInPopup: () => runtime.continueInPopup(),
    destroy: () => {
      runtime.destroy()
      listeners.clear()
    },
    on: (event, listener) => {
      const callbacks = listeners.get(event) ?? new Set<ProviderEventListener>()
      callbacks.add(listener as ProviderEventListener)
      listeners.set(event, callbacks)
    },
    removeListener: (event, listener) => {
      listeners.get(event)?.delete(listener as ProviderEventListener)
    },
    get pendingCeremony() {
      return runtime.pendingCeremony
    },
    get activePopup() {
      return runtime.activePopup
    },
    showCeremonyWindow: () => runtime.showCeremonyWindow(),
    subscribeActivePopup: (listener) => runtime.subscribeActivePopup(listener),
    request,
    requestExtension,
    sendCallsOrAuthorizeManagement,
    subscribePendingCeremony,
    switchAccount
  }
}
