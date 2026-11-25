import { describe, expect, mock, spyOn, test } from "bun:test"
import { type Address, numberToHex } from "viem"
import {
  entryPoint09Address,
  type UserOperationReceipt
} from "viem/account-abstraction"
import { base, optimism } from "viem/chains"
import * as chains from "../protocol/chains"
import { sliceWalletKernelAddresses } from "../protocol/constants"
import { createSliceStoreManagementPolicyDescriptor } from "../protocol/execution/commerce/policies"
import {
  getSliceWalletP256SignerId,
  getWalletPermissionId,
  type SliceWalletFrameSession,
  type SliceWalletNetworkFeeSetting,
  type SliceWalletPermissionAuthorization,
  type SliceWalletProtocolValue,
  type WalletCall
} from "../protocol/index"
import type {
  SliceWalletCeremonyExtensionInput,
  SliceWalletProviderValue
} from "../types"
import type { SliceWalletProviderConfig } from "../types/providerInternal"
import { SliceWalletUserRejectedRequestError } from "../userRejectedRequest"
import { SliceWalletProviderRpcError } from "./errors"
import { createSliceWalletProviderInternal } from "./provider"

const account: Address = "0x0000000000000000000000000000000000000001"
const recipient: Address = "0x00000000000000000000000000000000000000aa"
const permissionId = "0x12345678" as const
const userOperationHash = `0x${"ab".repeat(32)}` as const
const transactionHash = `0x${"cd".repeat(32)}` as const

type ProviderDependencies = NonNullable<
  Parameters<typeof createSliceWalletProviderInternal>[1]
>
type ProviderRuntime = ReturnType<
  NonNullable<ProviderDependencies["createRuntime"]>
>

const browserWindow: Window = Object.create(null)
Object.defineProperty(browserWindow, "location", {
  value: { href: "https://portable.example/app" }
})

const config: SliceWalletProviderConfig = {
  chains: [
    {
      bundlerUrl: "https://bundler.example/base",
      chain: base,
      rpcUrl: "https://rpc.example/base"
    },
    {
      bundlerUrl: "https://bundler.example/op",
      chain: optimism,
      rpcUrl: "https://rpc.example/op"
    }
  ],
  defaultChainId: base.id,
  window: browserWindow
}

/** A store-management key the app's signer frame holds pending for `owner`. */
const managementSession = (owner: Address): SliceWalletFrameSession => {
  const policy = createSliceStoreManagementPolicyDescriptor({
    account: owner,
    chainId: base.id,
    expiresAt: 1_800_003_600,
    startsAt: 1_800_000_000
  })
  const publicKey = `0x04${"44".repeat(64)}` as const
  const signerId = getSliceWalletP256SignerId(publicKey)
  return {
    account: owner,
    chainId: base.id,
    coSignerAddress: `0x${"55".repeat(20)}`,
    expiresAt: 1_800_003_600,
    grantKind: "management",
    permissionId: getWalletPermissionId(policy, signerId),
    policy,
    publicKey,
    signerId
  }
}

const userOperationReceipt = {
  actualGasCost: 21_000n,
  actualGasUsed: 21_000n,
  entryPoint: entryPoint09Address,
  logs: [],
  nonce: 3n,
  receipt: {
    blockHash: `0x${"ef".repeat(32)}`,
    blockNumber: 12n,
    contractAddress: null,
    cumulativeGasUsed: 21_000n,
    effectiveGasPrice: 1n,
    from: account,
    gasUsed: 21_000n,
    logs: [],
    logsBloom: "0x",
    status: "success",
    to: account,
    transactionHash,
    transactionIndex: 0,
    type: "eip1559"
  },
  sender: account,
  success: true,
  userOpHash: userOperationHash
} satisfies UserOperationReceipt

const publicGrant = {
  account,
  chainId: base.id,
  createdAt: 1_800_000_000,
  expiresAt: 1_800_003_600,
  feeLimit: { amount: "0x1" as const, period: "week" as const },
  permissionId,
  permissions: [],
  spendingLimits: [],
  version: "1" as const
}

const createRuntime = () => {
  let connected = true
  let chainId: number = base.id
  // As the runtime stores it with the account, from its last connection.
  let accountName: string | null = null
  const connect = mock(async () => {
    connected = true
    return { rootAccount: { address: account } }
  })
  const disconnect = mock(async () => {
    connected = false
    accountName = null
  })
  const revokePermissions = mock(async () => {
    connected = false
    return true
  })
  const createGrant = mock(
    async (
      _grant: Parameters<ProviderRuntime["createGrant"]>[0],
      _options?: Parameters<ProviderRuntime["createGrant"]>[1]
    ) => ({
      account,
      chainId: base.id,
      createdAt: publicGrant.createdAt,
      expiresAt: publicGrant.expiresAt,
      feeLimit: publicGrant.feeLimit,
      permissionId,
      permissions: [],
      spendingLimits: [],
      version: "1" as const
    })
  )
  const getGrants = mock(async () => [publicGrant])
  const revokeGrant = mock(async () => {})
  const requestExtension = mock(async () => ({
    status: "preparation_failed" as const
  }))
  const rotateGrant = mock(async () => publicGrant)
  const sendCalls = mock(async (_calls, requestedId?: string) => ({
    id: requestedId ?? "generated-id",
    userOperationHash
  }))
  const sendCallsOrAuthorizeManagement = mock(
    async (
      _calls: readonly WalletCall[],
      _chainId: number,
      _management?: SliceWalletFrameSession
    ): ReturnType<ProviderRuntime["sendCallsOrAuthorizeManagement"]> => ({
      receipt: userOperationReceipt
    })
  )
  const runtime = {
    get chainId() {
      return chainId
    },
    connect,
    connectWithExtension: mock(async () => ({
      wallet: { rootAccount: { address: account } }
    })),
    cancelPendingCeremony: mock(() => {}),
    prewarmConnect: mock(async () => {}),
    cancelPrewarm: mock(() => {}),
    continueInPopup: mock(async () => userOperationHash),
    createGrant,
    destroy: mock(() => {}),
    disconnect,
    forwardRpc: mock(async () => ({ handled: false as const })),
    getAccounts: mock(async () => (connected ? [account] : [])),
    getNetworkFees: mock(
      async (): Promise<SliceWalletNetworkFeeSetting | null> => null
    ),
    getAccountName: mock(() => accountName),
    getCallsStatus: mock(async (id: string) => ({
      atomic: true,
      chainId: numberToHex(base.id),
      id,
      status: 100 as const,
      version: "2.0.0" as const
    })),
    getGrants,
    paymasterAvailable: mock(() => false),
    pendingCeremony: null,
    activePopup: null,
    showCeremonyWindow: mock(() => false),
    subscribeActivePopup: mock(() => () => undefined),
    revokeGrant,
    revokePermissions,
    requestExtension,
    subscribePendingCeremony: mock(() => () => undefined),
    rotateGrant,
    sendCalls,
    sendCallsOrAuthorizeManagement,
    signMessage: mock(async () => userOperationHash),
    signTypedData: mock(async () => userOperationHash),
    supportedChainIds: [base.id, optimism.id],
    switchAccount: mock(
      async (_extension?: SliceWalletCeremonyExtensionInput) =>
        ({ wallet: { rootAccount: { address: account } } }) as {
          extension?: SliceWalletProtocolValue
          wallet: { rootAccount: { address: Address } }
        }
    ),
    switchChain: mock((nextChainId: number) => {
      if (nextChainId !== base.id && nextChainId !== optimism.id) {
        throw new SliceWalletProviderRpcError(4902, "Unsupported chain.")
      }
      chainId = nextChainId
    }),
    waitForSuccessfulUserOperation: mock(async () => ({
      receipt: { transactionHash }
    }))
  } satisfies ProviderRuntime

  return {
    createGrant,
    disconnect,
    getGrants,
    revokeGrant,
    revokePermissions,
    requestExtension,
    rotateGrant,
    sendCalls,
    sendCallsOrAuthorizeManagement,
    runtime,
    /** What the next connection stores as the account's name. */
    setAccountName: (name: string | null) => {
      accountName = name
    }
  }
}

const createProvider = () => {
  const fixture = createRuntime()
  return {
    ...fixture,
    provider: createSliceWalletProviderInternal(config, {
      createRuntime: () => fixture.runtime
    })
  }
}

const request = (
  provider: ReturnType<typeof createProvider>["provider"],
  method: string,
  params?: readonly SliceWalletProviderValue[]
) => provider.request({ method, ...(params === undefined ? {} : { params }) })

const expectRpcError = async (
  promise: Promise<SliceWalletProviderValue | undefined>,
  code: number
) => {
  try {
    await promise
    throw new Error("Expected provider RPC failure.")
  } catch (error) {
    expect(error).toBeInstanceOf(SliceWalletProviderRpcError)
    expect((error as SliceWalletProviderRpcError).code).toBe(code)
  }
}

describe("Slice Wallet provider dispatch", () => {
  test("exposes the account's name from its last connection and announces changes", async () => {
    const f = createProvider()
    const changes: (string | null)[] = []
    f.provider.on("accountNameChanged", (name) => changes.push(name))
    expect(f.provider.accountName).toBeNull()
    f.setAccountName("Personal")
    await request(f.provider, "eth_requestAccounts")
    expect(f.provider.accountName).toBe("Personal")
    // The same name again announces nothing.
    await request(f.provider, "eth_requestAccounts")
    f.setAccountName("Work")
    await f.provider.switchAccount()
    expect(f.provider.accountName).toBe("Work")
    await request(f.provider, "wallet_disconnect")
    expect(f.provider.accountName).toBeNull()
    expect(changes).toEqual(["Personal", "Work", null])
    f.provider.destroy()
  })

  test("exposes the runtime popup focus and subscription independently of gesture deferral", () => {
    const f = createProvider()
    const listener = mock(() => undefined)
    expect(f.provider.activePopup).toBeNull()
    expect(f.provider.pendingCeremony).toBeNull()
    expect(f.provider.showCeremonyWindow?.()).toBe(false)
    expect(f.runtime.showCeremonyWindow).toHaveBeenCalledTimes(1)
    f.provider.subscribeActivePopup?.(listener)
    expect(f.runtime.subscribeActivePopup).toHaveBeenCalledWith(listener)
    f.provider.destroy()
  })
  for (const authenticate of [false, true])
    test(`cancellation during account hydration cannot open a late ceremony (authenticated: ${authenticate})`, async () => {
      const { provider, runtime } = createProvider()
      let finish = (_accounts: Address[]) => {}
      runtime.getAccounts.mockImplementationOnce(
        () =>
          new Promise<Address[]>((resolve) => {
            finish = resolve
          })
      )
      const attempt = authenticate
        ? provider.connectWithExtension({
            prepare: async () => ({ status: "prepared" })
          })
        : provider.request({ method: "eth_requestAccounts" })
      provider.cancelPendingCeremony()
      finish([])
      await expect(attempt).rejects.toBeInstanceOf(
        SliceWalletUserRejectedRequestError
      )
      expect(runtime.connect).not.toHaveBeenCalled()
      expect(runtime.connectWithExtension).not.toHaveBeenCalled()
      await provider.request({ method: "eth_requestAccounts" })
      expect(runtime.connect).toHaveBeenCalledTimes(1)
    })
  test("forwards rendered account readiness without emitting a wallet connection", () => {
    const fixture = createRuntime()
    let ready = () => {}
    const provider = createSliceWalletProviderInternal(config, {
      createRuntime: (config) => {
        ready = config.onConnectReady ?? (() => {})
        return fixture.runtime
      }
    })
    const onReady = mock(() => {})
    const onConnect = mock(() => {})
    provider.on("connectReady", onReady)
    provider.on("connect", onConnect)
    ready()
    expect(onReady).toHaveBeenCalledTimes(1)
    expect(onConnect).not.toHaveBeenCalled()
    provider.removeListener("connectReady", onReady)
    ready()
    expect(onReady).toHaveBeenCalledTimes(1)
  })
  test("accepts EIP-1193 object params without treating them as branding", async () => {
    const { provider, runtime } = createProvider()
    for (const params of [
      {},
      {
        appLogo: "https://ignored.example/icon.svg",
        allowWalletSelection: true
      }
    ]) {
      await expect(
        provider.request({ method: "eth_requestAccounts", params })
      ).resolves.toEqual([account])
      expect(runtime.connect).toHaveBeenLastCalledWith(undefined, false)
    }
  })
  test("connect methods reject malformed branding before starting a ceremony", async () => {
    const { provider, runtime } = createProvider()
    for (const method of ["eth_requestAccounts", "wallet_connect"]) {
      for (const invalid of [
        { appLogo: 42 },
        { allowWalletSelection: "yes" },
        { typo: true }
      ]) {
        await expectRpcError(
          request(provider, method, [
            {
              ...(method === "wallet_connect" ? { version: "1" } : {}),
              ...invalid
            }
          ]),
          -32602
        )
      }
    }
    await expectRpcError(
      request(provider, "eth_requestAccounts", [{}, {}]),
      -32602
    )
    expect(runtime.connect).not.toHaveBeenCalled()
  })
  test("preserves EIP-1193 user rejection errors", async () => {
    const { provider, runtime } = createProvider()
    const rejection = new SliceWalletUserRejectedRequestError()
    runtime.connect.mockImplementation(async () => {
      throw rejection
    })

    await expect(request(provider, "eth_requestAccounts")).rejects.toBe(
      rejection
    )
    expect(rejection.code).toBe(4001)
  })

  test("isolates throwing event listeners from RPC results and sibling listeners", async () => {
    const { provider } = createProvider()
    await request(provider, "wallet_disconnect")
    const nativeReportError = Object.getOwnPropertyDescriptor(
      globalThis,
      "reportError"
    )
    const listenerError = new Error("consumer listener failed")
    const reportError = mock(() => undefined)
    Object.defineProperty(globalThis, "reportError", {
      configurable: true,
      value: reportError
    })
    try {
      const accountEvents: string[][] = []
      provider.on("accountsChanged", () => {
        throw listenerError
      })
      provider.on("accountsChanged", (accounts) => {
        accountEvents.push([...accounts])
      })

      await expect(request(provider, "eth_requestAccounts")).resolves.toEqual([
        account
      ])
      expect(accountEvents).toEqual([[account]])
      expect(reportError).toHaveBeenCalledWith(listenerError)
    } finally {
      if (nativeReportError !== undefined) {
        Object.defineProperty(globalThis, "reportError", nativeReportError)
      }
    }
  })

  test("runs an opaque extension for an already-connected account without reconnecting", async () => {
    const { provider, requestExtension, runtime } = createProvider()
    const extension = { prepared: { kind: "slice-id" } } as const

    expect(await provider.requestExtension(extension)).toEqual({
      status: "preparation_failed"
    })
    expect(requestExtension).toHaveBeenCalledWith(extension)
    expect(runtime.connect).not.toHaveBeenCalled()
    expect(runtime.connectWithExtension).not.toHaveBeenCalled()
  })

  test("pins wallet_connect v1 and returns only granted capabilities", async () => {
    const { provider } = createProvider()

    expect(
      await request(provider, "wallet_connect", [
        { capabilities: {}, version: "1" }
      ])
    ).toEqual({ accounts: [{ address: account, capabilities: {} }] })

    await expectRpcError(
      request(provider, "wallet_connect", [
        { capabilities: { permissions: {} }, version: "1" }
      ]),
      5700
    )
    expect(
      await request(provider, "wallet_connect", [
        {
          capabilities: { signInWithEthereum: { optional: true } },
          version: "1"
        }
      ])
    ).toEqual({ accounts: [{ address: account, capabilities: {} }] })
    await expectRpcError(
      request(provider, "wallet_connect", [{ capabilities: {}, version: "2" }]),
      -32602
    )
  })

  test("forwards app branding with plain and capability-bearing connections", async () => {
    for (const method of ["eth_requestAccounts", "wallet_connect"]) {
      const { provider, runtime } = createProvider()
      await request(provider, method, [
        {
          appLogo: "/brand.svg",
          ...(method === "wallet_connect"
            ? { version: "1", capabilities: {} }
            : {})
        }
      ])
      expect(runtime.connect).toHaveBeenCalledWith("/brand.svg", false)
      await request(provider, method, [
        {
          appLogo: "/brand.svg",
          allowWalletSelection: true,
          ...(method === "wallet_connect"
            ? { version: "1", capabilities: {} }
            : {})
        }
      ])
      expect(runtime.connect).toHaveBeenLastCalledWith("/brand.svg", true)
    }
  })

  test("uses the standalone parser for required and optional connect-time grants", async () => {
    const expiry = Math.floor(Date.now() / 1_000) + 3_600
    const grantPermissions = {
      expiry,
      permissions: [
        {
          data: {
            recipient: "0x0000000000000000000000000000000000000002",
            template: "native-transfer"
          },
          type: "slice-call"
        }
      ],
      feeLimit: { sponsor: "0x0000000000000000000000000000000000000003" },
      rateLimit: { count: 1, intervalSec: 60 },
      spendingLimits: [
        { amount: "0x2386f26fc10000", period: "day", token: "native" }
      ]
    } as const
    const { createGrant, provider } = createProvider()
    const connected = await request(provider, "wallet_connect", [
      {
        capabilities: { grantPermissions },
        version: "1"
      }
    ])
    expect(connected).toEqual({
      accounts: [
        {
          address: account,
          capabilities: {
            grantPermissions: {
              account,
              chainId: base.id,
              createdAt: publicGrant.createdAt,
              expiresAt: publicGrant.expiresAt,
              feeLimit: publicGrant.feeLimit,
              permissionId,
              permissions: [],
              spendingLimits: [],
              version: "1"
            }
          }
        }
      ]
    })
    expect(createGrant.mock.calls[0]?.[1]).toEqual({ reuseMatching: true })
    // The capability's limits reach the grant's description; the account's
    // setting, unset, lets it pay Base's allowance after the app's paymaster.
    expect(createGrant.mock.calls[0]?.[0].policy).toMatchObject({
      feeLimit: {
        allowance: 10n ** 15n,
        periodSec: 604_800,
        sponsor: "0x0000000000000000000000000000000000000003"
      },
      rateLimit: { count: 1, intervalSec: 60 },
      spendingLimits: [
        {
          allowance: 10n ** 16n,
          periodSec: 86_400,
          token: "0x0000000000000000000000000000000000000000"
        }
      ]
    })

    // The account's own setting, as the registry answered it.
    const daily = createProvider()
    daily.runtime.getNetworkFees.mockImplementation(async () => ({
      allowance: "0",
      periodSec: 86_400
    }))
    await request(daily.provider, "wallet_connect", [
      { capabilities: { grantPermissions }, version: "1" }
    ])
    expect(daily.createGrant.mock.calls[0]?.[0].policy.feeLimit).toEqual({
      sponsor: "0x0000000000000000000000000000000000000003"
    })

    const optional = createProvider()
    expect(
      await request(optional.provider, "wallet_connect", [
        {
          capabilities: {
            grantPermissions: {
              expiry,
              optional: true,
              permissions: [],
              spendingLimits: []
            }
          },
          version: "1"
        }
      ])
    ).toEqual({ accounts: [{ address: account, capabilities: {} }] })
    expect(optional.createGrant).not.toHaveBeenCalled()
  })

  test("does not interpret authentication capabilities", async () => {
    const { provider, runtime } = createProvider()
    expect(
      await request(provider, "wallet_connect", [
        {
          capabilities: {
            session: { optional: true }
          },
          version: "1"
        }
      ])
    ).toEqual({ accounts: [{ address: account, capabilities: {} }] })
    expect(runtime.connectWithExtension).not.toHaveBeenCalled()
    await expectRpcError(
      request(provider, "wallet_connect", [
        {
          capabilities: {
            session: { optional: false }
          },
          version: "1"
        }
      ]),
      5700
    )
  })

  test("offers generic permissions on admitted chains and withholds them from de-admitted ones", async () => {
    const { provider } = createProvider()
    const chainIds = [numberToHex(base.id), numberToHex(optimism.id)]
    const capabilities = {
      atomic: { status: "supported" },
      paymasterService: { supported: true }
    }
    const slicePermissions = {
      supportedTemplates: [
        "native-transfer",
        "erc20-transfer",
        "permit2-allowance"
      ],
      version: "1"
    }
    // A manifest that admits a chain's generic authority offers them there,
    // and one that withdraws it withholds them.
    const lookup = chains.getSliceWalletChainPolicy
    const admitting = (admitted: readonly number[]) =>
      spyOn(chains, "getSliceWalletChainPolicy").mockImplementation(
        (chainId: number) => ({
          ...lookup(chainId),
          admitted: admitted.includes(chainId),
          authorityAdmission: {
            checkout: false,
            generic: admitted.includes(chainId),
            management: false
          }
        })
      )
    for (const [admitted, expected] of [
      [
        [base.id, optimism.id],
        {
          [numberToHex(base.id)]: { ...capabilities, slicePermissions },
          [numberToHex(optimism.id)]: { ...capabilities, slicePermissions }
        }
      ],
      [
        [base.id],
        {
          [numberToHex(base.id)]: { ...capabilities, slicePermissions },
          [numberToHex(optimism.id)]: capabilities
        }
      ]
    ] as const) {
      const policy = admitting(admitted)
      try {
        expect(
          await request(provider, "wallet_getCapabilities", [account, chainIds])
        ).toEqual(expected)
      } finally {
        policy.mockRestore()
      }
    }
    // Ethereum isn't one of this provider's chains.
    expect(
      await request(provider, "wallet_getCapabilities", [account, ["0x1"]])
    ).toEqual({})
    await expectRpcError(
      request(provider, "wallet_getCapabilities", [
        account,
        ["0x20000000000000"]
      ]),
      -32602
    )
  })

  test("advertises Slice ID sponsorship only on chains where the wallet has Slice ID's paymaster", async () => {
    const { provider, runtime } = createProvider()
    runtime.paymasterAvailable.mockImplementation(
      (chainId?: number) => chainId === base.id
    )

    expect(
      await request(provider, "wallet_getCapabilities", [
        account,
        [numberToHex(base.id), numberToHex(optimism.id)]
      ])
    ).toMatchObject({
      [numberToHex(base.id)]: { sliceSponsorship: { supported: true } },
      [numberToHex(optimism.id)]: { paymasterService: { supported: true } }
    })
    expect(
      await request(provider, "wallet_getCapabilities", [
        account,
        [numberToHex(optimism.id)]
      ])
    ).not.toHaveProperty([numberToHex(optimism.id), "sliceSponsorship"])
  })

  test("exposes only the finalized custom session-permission method names", async () => {
    const { getGrants, provider, revokeGrant, rotateGrant } = createProvider()

    expect(await request(provider, "wallet_getSessionPermissions", [])).toEqual(
      [publicGrant]
    )
    expect(
      await request(provider, "wallet_rotateSessionPermission", [permissionId])
    ).toEqual(publicGrant)
    expect(
      await request(provider, "wallet_revokeSessionPermission", [permissionId])
    ).toBeNull()
    expect(getGrants).toHaveBeenCalledTimes(1)
    expect(rotateGrant).toHaveBeenCalledWith(permissionId)
    expect(revokeGrant).toHaveBeenCalledWith(permissionId)

    await expectRpcError(
      request(provider, "wallet_getSessionPermissions", [permissionId]),
      -32602
    )

    await expectRpcError(request(provider, "slice_getGrants", []), 4200)
    await expectRpcError(
      request(provider, "wallet_getGrantedExecutionPermissions", []),
      4200
    )
    await expectRpcError(request(provider, "wallet_sendTransaction", []), 4200)
  })

  test("fails explicitly when calls-status presentation is not shipped", async () => {
    const { provider } = createProvider()
    await expectRpcError(
      request(provider, "wallet_showCallsStatus", ["call-id"]),
      4200
    )
  })

  test("switches configured chains, emits chainChanged, and disconnects", async () => {
    const { disconnect, provider } = createProvider()
    const accountEvents: string[][] = []
    const disconnectEvents: { code: number; message: string }[] = []
    const chainEvents: string[] = []
    provider.on("accountsChanged", (accounts) => {
      accountEvents.push([...accounts])
    })
    provider.on("disconnect", (error) => disconnectEvents.push(error))
    provider.on("chainChanged", (chainId) => chainEvents.push(chainId))

    expect(
      await request(provider, "wallet_switchEthereumChain", [
        { chainId: numberToHex(base.id) }
      ])
    ).toBeNull()
    expect(
      await request(provider, "wallet_switchEthereumChain", [
        { chainId: numberToHex(optimism.id) }
      ])
    ).toBeNull()
    expect(await request(provider, "eth_chainId")).toBe(
      numberToHex(optimism.id)
    )
    expect(chainEvents).toEqual([numberToHex(optimism.id)])

    await request(provider, "wallet_disconnect", [])
    expect(disconnect).toHaveBeenCalledTimes(1)
    expect(accountEvents).toEqual([[]])
    expect(disconnectEvents).toEqual([
      { code: 4900, message: "Slice Wallet disconnected." }
    ])
  })

  test("emits accountsChanged only after a different account is committed", async () => {
    const { provider, runtime } = createProvider()
    const events: string[][] = []
    provider.on("accountsChanged", (accounts) => events.push([...accounts]))

    await provider.switchAccount()
    expect(events).toEqual([])

    const next = "0x0000000000000000000000000000000000000003" as const
    runtime.switchAccount.mockImplementation(async () => ({
      wallet: { rootAccount: { address: next } }
    }))
    expect(await request(provider, "wallet_switchAccount", [])).toBe(next)
    expect(events).toEqual([[next]])

    runtime.switchAccount.mockImplementation(async () => {
      throw new Error("chooser cancelled")
    })
    await expect(request(provider, "wallet_switchAccount", [])).rejects.toThrow(
      "chooser cancelled"
    )
    expect(events).toEqual([[next]])
  })

  test("a switch carrying the app's session request returns its result with the chosen account", async () => {
    const { provider, runtime } = createProvider()
    const next = "0x0000000000000000000000000000000000000004" as const
    const session = { status: "granted" } as const
    runtime.switchAccount.mockImplementation(async () => ({
      extension: session,
      wallet: { rootAccount: { address: next } }
    }))
    const extension = { prepare: async () => ({ pendingId: "switch" }) }
    expect(await provider.switchAccount(extension)).toEqual({
      account: next,
      extension: session
    })
    expect(runtime.switchAccount).toHaveBeenLastCalledWith(extension)
  })

  test("accepts configured add-chain requests and rejects unknown chains", async () => {
    const { provider } = createProvider()

    expect(
      await request(provider, "wallet_addEthereumChain", [
        { chainId: numberToHex(optimism.id), chainName: "Optimism" }
      ])
    ).toBeNull()
    await expectRpcError(
      request(provider, "wallet_addEthereumChain", [{ chainId: "0x89" }]),
      4902
    )
  })

  test("rejects a transaction bound to a configured but inactive chain", async () => {
    const { provider } = createProvider()
    await expectRpcError(
      request(provider, "eth_sendTransaction", [
        {
          chainId: numberToHex(optimism.id),
          from: account,
          to: recipient
        }
      ]),
      4901
    )
    await expectRpcError(
      request(provider, "eth_sendTransaction", [
        { chainId: "0x89", from: account, to: recipient }
      ]),
      4902
    )
  })

  test("routes sendCalls to a configured inactive chain", async () => {
    const { provider, sendCalls } = createProvider()

    expect(
      await request(provider, "wallet_sendCalls", [
        {
          atomicRequired: true,
          calls: [{ to: recipient }],
          chainId: numberToHex(optimism.id),
          from: account,
          version: "2.0.0"
        }
      ])
    ).toEqual({ id: "generated-id" })
    expect(sendCalls).toHaveBeenCalledWith(
      [{ data: "0x", to: recipient, value: 0n }],
      undefined,
      undefined,
      optimism.id
    )
  })

  test("refuses calls to the account or a wallet contract before any ceremony", async () => {
    const { provider, sendCalls } = createProvider()
    for (const to of [account, sliceWalletKernelAddresses.timelockPolicy]) {
      await expectRpcError(
        request(provider, "wallet_sendCalls", [
          {
            atomicRequired: true,
            calls: [{ to: recipient }, { data: "0x", to }],
            chainId: numberToHex(base.id),
            from: account,
            version: "2.0.0"
          }
        ]),
        4100
      )
      await expectRpcError(
        request(provider, "eth_sendTransaction", [{ from: account, to }]),
        4100
      )
    }
    expect(sendCalls).not.toHaveBeenCalled()
  })

  test("sends calls with the account's store-management key offered, returning the receipt or the key's authorization", async () => {
    const { provider, sendCallsOrAuthorizeManagement } = createProvider()
    const management = managementSession(account)
    const calls = [{ data: "0x1234", to: recipient, value: 0n }] as const

    const onSubmitted = () => undefined
    await expect(
      provider.sendCallsOrAuthorizeManagement?.({
        calls,
        chainId: base.id,
        management,
        onSubmitted
      })
    ).resolves.toEqual({ receipt: userOperationReceipt })
    expect(sendCallsOrAuthorizeManagement).toHaveBeenCalledWith(
      calls,
      base.id,
      management,
      onSubmitted
    )

    // Slice ID enabled the key in place of the operation: its authorization
    // comes back, and the provider sent nothing itself.
    const authorization = {
      accountIndex: 0,
      appOrigin: "https://portable.example",
      enableNonce: "0",
      enableSignature: `0x${"12".repeat(65)}`,
      rootCredential: {
        credentialIdHash: `0x${"22".repeat(32)}`,
        publicKey: `0x04${"33".repeat(64)}`
      },
      session: management
    } satisfies SliceWalletPermissionAuthorization
    sendCallsOrAuthorizeManagement.mockImplementationOnce(async () => ({
      authorization
    }))
    await expect(
      provider.sendCallsOrAuthorizeManagement?.({ calls, chainId: base.id })
    ).resolves.toEqual({ authorization })
    expect(sendCallsOrAuthorizeManagement).toHaveBeenLastCalledWith(
      calls,
      base.id,
      undefined,
      undefined
    )
  })

  test("refuses an offer's calls as wallet_sendCalls would, and a key that isn't the account's on their chain", async () => {
    const { provider, sendCallsOrAuthorizeManagement } = createProvider()
    const management = managementSession(account)
    const calls = [{ to: recipient }] as const
    const send = (
      input: Parameters<
        NonNullable<typeof provider.sendCallsOrAuthorizeManagement>
      >[0]
    ) => provider.sendCallsOrAuthorizeManagement?.(input)

    await expect(
      send({ calls: [], chainId: base.id, management })
    ).rejects.toMatchObject({ code: -32602 })
    await expect(
      send({ calls: [{ to: account }], chainId: base.id, management })
    ).rejects.toMatchObject({ code: 4100 })
    await expect(
      send({ calls, chainId: 137, management })
    ).rejects.toMatchObject({ code: 5710 })
    // Another chain's, another account's, or a key the frame can't hold.
    await expect(
      send({ calls, chainId: optimism.id, management })
    ).rejects.toMatchObject({ code: -32602 })
    await expect(
      send({
        calls,
        chainId: base.id,
        management: managementSession(recipient)
      })
    ).rejects.toMatchObject({ code: -32602 })
    await expect(
      send({
        calls,
        chainId: base.id,
        management: { ...management, permissionId: "0x00000000" }
      })
    ).rejects.toMatchObject({
      code: -32602,
      message: "The management session is invalid."
    })
    expect(sendCallsOrAuthorizeManagement).not.toHaveBeenCalled()

    await request(provider, "wallet_disconnect")
    await expect(
      send({ calls, chainId: base.id, management })
    ).rejects.toMatchObject({ code: 4100 })
    expect(sendCallsOrAuthorizeManagement).not.toHaveBeenCalled()
  })

  test("signs a message only from hex of whole bytes", async () => {
    const { provider, runtime } = createProvider()

    expect(
      await request(provider, "personal_sign", ["0x68656c6c6f", account])
    ).toBe(userOperationHash)
    expect(runtime.signMessage).toHaveBeenCalledWith({ raw: "0x68656c6c6f" })
    expect(await request(provider, "personal_sign", ["0x", account])).toBe(
      userOperationHash
    )
    expect(runtime.signMessage).toHaveBeenCalledTimes(2)

    // An odd number of digits decodes as "\nhello" and hashes as other
    // bytes: it is neither, so it is refused before a ceremony opens.
    for (const data of ["0xa68656c6c6f", "0x0", "0xabc"])
      await expect(
        request(provider, "personal_sign", [data, account])
      ).rejects.toMatchObject({
        code: -32602,
        message: "personal_sign data must have an even number of hex digits."
      })
    for (const data of ["hello", "0xzz", "68656c6c6f"])
      await expect(
        request(provider, "personal_sign", [data, account])
      ).rejects.toMatchObject({
        code: -32602,
        message: "personal_sign data must be hex."
      })
    expect(runtime.signMessage).toHaveBeenCalledTimes(2)
  })

  test("signs typed data only when its bytes are whole", async () => {
    const { provider, runtime } = createProvider()
    const typedData = (data: string, id: string) =>
      JSON.stringify({
        domain: { chainId: base.id, name: "Notes" },
        message: { data, id },
        primaryType: "Note",
        types: {
          Note: [
            { name: "data", type: "bytes" },
            { name: "id", type: "bytes4" }
          ]
        }
      })

    const whole = typedData("0x0abc", "0x12345678")
    expect(
      await request(provider, "eth_signTypedData_v4", [account, whole])
    ).toBe(userOperationHash)
    expect(runtime.signTypedData).toHaveBeenCalledWith(whole)

    // Hashing pads `bytes` on the left and `bytesN` on the right: "0xabc"
    // would be signed as 0x0abc, "0x1234567" as 0x12345670.
    for (const [data, id] of [
      ["0xabc", "0x12345678"],
      ["0x0abc", "0x1234567"]
    ] as const)
      await expect(
        request(provider, "eth_signTypedData_v4", [
          account,
          typedData(data, id)
        ])
      ).rejects.toMatchObject({
        code: -32602,
        message: "Typed data bytes must have an even number of hex digits."
      })
    expect(runtime.signTypedData).toHaveBeenCalledTimes(1)
  })

  test("validates the permission being revoked", async () => {
    const { provider, revokePermissions } = createProvider()

    await expectRpcError(
      request(provider, "wallet_revokePermissions", [
        { parentCapability: "personal_sign" }
      ]),
      -32602
    )
    await expectRpcError(
      request(provider, "wallet_revokePermissions", [{ personal_sign: {} }]),
      -32602
    )
    expect(revokePermissions).not.toHaveBeenCalled()
    expect(
      await request(provider, "wallet_revokePermissions", [
        { eth_accounts: {} }
      ])
    ).toBeNull()
    expect(revokePermissions).toHaveBeenCalledTimes(1)

    expect(
      await request(provider, "wallet_revokePermissions", [
        { parentCapability: "eth_accounts" }
      ])
    ).toBeNull()
    expect(revokePermissions).toHaveBeenCalledTimes(2)
  })

  test("emits revocation events for a stored account that is already locked", async () => {
    const { provider } = createProvider()
    await request(provider, "wallet_disconnect")
    const events: string[] = []
    provider.on("accountsChanged", () => events.push("accountsChanged"))
    provider.on("disconnect", () => events.push("disconnect"))

    await request(provider, "wallet_revokePermissions", [{ eth_accounts: {} }])

    expect(events).toEqual(["accountsChanged", "disconnect"])
  })

  test("emits local disconnect state before cleanup settles", async () => {
    const { disconnect, provider } = createProvider()
    const events: string[] = []
    let rejectCleanup: ((error: Error) => void) | undefined
    disconnect.mockImplementation(
      () =>
        new Promise<void>((_resolve, reject) => {
          rejectCleanup = reject
        })
    )
    provider.on("accountsChanged", () => events.push("accountsChanged"))
    provider.on("disconnect", () => events.push("disconnect"))

    const requestPromise = request(provider, "wallet_disconnect")
    await Promise.resolve()
    await Promise.resolve()
    expect(events).toEqual(["accountsChanged", "disconnect"])

    rejectCleanup?.(new Error("cleanup failed"))
    await expect(requestPromise).rejects.toThrow("cleanup failed")
  })
})
