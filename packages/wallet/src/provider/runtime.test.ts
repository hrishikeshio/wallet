import { beforeEach, describe, expect, mock, test } from "bun:test"
import { iEntryPointAbi } from "@slicekit/abi/wallet"
import {
  type Address,
  createPublicClient,
  custom,
  decodeFunctionData,
  encodeAbiParameters,
  encodeFunctionResult,
  type Hex,
  maxUint256,
  multicall3Abi,
  numberToHex
} from "viem"
import { entryPoint09Address } from "viem/account-abstraction"
import { base, optimism } from "viem/chains"
import { parseSliceWalletCeremonyRootSignRequest } from "../ceremony/protocol"
import { createSliceStoreManagementPolicyDescriptor } from "../protocol/execution/commerce/policies"
import {
  buildRecoveryPermissionInitConfig,
  createSliceWalletRecoveryGuardians,
  getSliceWalletChainPolicy,
  getSliceWalletP256SignerId,
  getWalletPermissionId,
  type SliceWalletFrameSession,
  type SliceWalletPermissionAuthorization,
  type SliceWalletProtocolValue,
  serializeWalletPolicyDescriptor
} from "../protocol/index"
import { decodeKernelNonce, kernelAccountAbi } from "../protocol/kernel"
import { testOwnerKey } from "../protocol/test/testOwnerKey"
import { createRootChain } from "../test/rootChain"
import type {
  SliceWalletCeremonyBroker,
  SliceWalletRegistryCredential,
  SliceWalletRootSurfaceCache
} from "../types"
import type {
  SliceWalletProviderConfig,
  StoredGenericGrant,
  StoredGenericGrantRotation
} from "../types/providerInternal"
import {
  assertSliceWalletDeployedCredentialIdentity,
  assertSliceWalletRegistryAccountIdentity,
  deriveSliceWalletRegistryAccountAddress,
  readSliceWalletCredentialOwnership
} from "./accountIdentity"
import { SliceWalletGrantRevocationUnconfirmedError } from "./errors"
import { parseSliceWalletGrantPermissions } from "./protocol"
import {
  createSliceWalletProviderRuntime,
  executeSliceWalletGenericGrantReplacement,
  resumeSliceWalletGenericGrantReplacement
} from "./runtime"
import {
  readStoredSliceWalletAccount,
  readStoredSliceWalletGrant,
  readStoredSliceWalletGrantRotation,
  writeStoredSliceWalletAccount,
  writeStoredSliceWalletGrant,
  writeStoredSliceWalletGrantRotation
} from "./storage"

type RuntimeDependencies = NonNullable<
  Parameters<typeof createSliceWalletProviderRuntime>[1]
>
type ChainRuntimeFactory = NonNullable<
  RuntimeDependencies["createChainRuntime"]
>
type ChainRuntime = ReturnType<ChainRuntimeFactory>

const account = "0x0000000000000000000000000000000000000001" as const
const secondAccount = "0x0000000000000000000000000000000000000002" as const
const userOperationHash = `0x${"ab".repeat(32)}` as Hex
const credentialIdHash = `0x${"22".repeat(32)}` as const
/** The root owner's key: its passkey's, then its leanSPHINCS key. */
const rootPublicKey = testOwnerKey(`0x04${"33".repeat(64)}`)
const storedAccount = (
  accountAddress: typeof account | typeof secondAccount
) => ({
  accountAddress,
  accountIndex: 0,
  createdAt: "2026-01-01T00:00:00.000Z",
  credentialIdHash,
  factoryVersion: "slice-kernel-v4-ep09-r1",
  name: null,
  publicKey: rootPublicKey,
  recoveryGuardians: null,
  recoveryPermissionId: null,
  registrationKind: "initial" as const
})
const storageValues = new Map<string, string>()
const storage = {
  clear: () => storageValues.clear(),
  getItem: (key: string) => storageValues.get(key) ?? null,
  get length() {
    return storageValues.size
  },
  key: (index: number) => [...storageValues.keys()][index] ?? null,
  removeItem: (key: string) => storageValues.delete(key),
  setItem: (key: string, value: string) => storageValues.set(key, value)
} satisfies Storage

const config = {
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
  document: Object.create(null) as Document,
  storage,
  window: Object.assign(Object.create(null) as Window, {
    crypto: globalThis.crypto,
    location: { href: "https://dapp.example" }
  })
} satisfies SliceWalletProviderConfig

beforeEach(() => storageValues.clear())

test("uses the configured HTTP client for internal bundler receipt polling", async () => {
  const hash = `0x${"ab".repeat(32)}` as Hex
  const calls: string[] = []
  const fetchImpl: typeof fetch = Object.assign(
    async (input: Parameters<typeof fetch>[0], init?: RequestInit) => {
      const request = new Request(input, init)
      calls.push(request.url)
      const body = (await request.json()) as { id: number; method: string }
      expect(body.method).toBe("eth_getUserOperationReceipt")
      return Response.json({
        jsonrpc: "2.0",
        id: body.id,
        result: {
          userOpHash: hash,
          entryPoint: entryPoint09Address,
          sender: account,
          nonce: "0x0",
          actualGasCost: "0x1",
          actualGasUsed: "0x1",
          success: true,
          logs: [],
          receipt: {
            transactionHash: hash,
            blockHash: hash,
            blockNumber: "0x1",
            gasUsed: "0x1",
            cumulativeGasUsed: "0x1",
            status: "0x1",
            transactionIndex: "0x0",
            logs: [],
            logsBloom: "0x",
            effectiveGasPrice: "0x1",
            from: account,
            to: account,
            contractAddress: null,
            type: "0x2"
          }
        }
      })
    },
    { preconnect: () => {} }
  )
  const runtime = createSliceWalletProviderRuntime({
    ...config,
    fetch: fetchImpl
  })
  try {
    const receipt = await runtime.waitForSuccessfulUserOperation(hash)
    expect(receipt.success).toBe(true)
    expect(receipt.userOpHash).toBe(hash)
    expect(calls).toEqual(["https://bundler.example/base"])
  } finally {
    runtime.destroy()
  }
})

const createRotationGrant = (publicKey: Hex): StoredGenericGrant => {
  const policy = {
    account,
    calls: [
      {
        parameterRules: [],
        selector: "0x00000000",
        target: secondAccount,
        valueLimit: maxUint256
      }
    ],
    chainId: base.id,
    feeLimit: { allowance: 10n ** 15n, periodSec: 604_800 },
    grantKind: "generic",
    rateLimit: { count: 1, intervalSec: 3600 },
    spendingLimits: [],
    validAfter: 1_800_000_000,
    validUntil: 1_800_003_600,
    version: 1
  } as const
  const signerId = getSliceWalletP256SignerId(publicKey)
  return {
    account,
    chainId: base.id,
    createdAt: 1_800_000_000,
    enableNonce: "0",
    enableSignature: "0x1234",
    expiresAt: policy.validUntil,
    permissionId: getWalletPermissionId(policy, signerId),
    permissions: [
      {
        data: {
          recipient: secondAccount,
          template: "native-transfer"
        },
        type: "slice-call"
      }
    ],
    policy: serializeWalletPolicyDescriptor(policy),
    publicKey,
    signerId
  }
}

const createRotation = (
  phase: StoredGenericGrantRotation["phase"] = "prepared"
): StoredGenericGrantRotation => ({
  phase,
  predecessor: createRotationGrant(`0x04${"55".repeat(64)}`),
  replacement: createRotationGrant(`0x04${"66".repeat(64)}`),
  version: 1
})

const persistRotation = (rotation: StoredGenericGrantRotation) => {
  if (!writeStoredSliceWalletGrantRotation(storage, rotation)) {
    throw new Error("Test rotation journal could not be persisted.")
  }
  const persisted = readStoredSliceWalletGrantRotation(
    storage,
    base.id,
    account,
    1_800_000_001
  )
  if (persisted === null) {
    throw new Error("Test rotation journal could not be read back.")
  }
  return persisted
}

const replace = (
  events: string[],
  failures: { commit?: Error; disable?: Error; persist?: Error } = {}
) =>
  executeSliceWalletGenericGrantReplacement({
    abandonPrepared: async () => {
      events.push("abandon")
    },
    authorize: async () => {
      events.push("authorize")
      return "authorization"
    },
    commit: async (authorization) => {
      events.push(`commit:${authorization}`)
      if (failures.commit !== undefined) throw failures.commit
      return "complete"
    },
    disablePredecessor: async () => {
      events.push("disable")
      if (failures.disable !== undefined) throw failures.disable
    },
    discardPending: async () => {
      events.push("discard")
    },
    persistPrepared: async (authorization) => {
      events.push(`persist:${authorization}`)
      if (failures.persist !== undefined) throw failures.persist
    }
  })

describe("generic grant replacement ordering", () => {
  test("authorizes the new grant, revokes the previous one, then commits last", async () => {
    // The new grant installs itself on first use: no operation installs it,
    // so a replacement asks for at most two passkey prompts.
    const events: string[] = []
    await expect(replace(events)).resolves.toBe("complete")
    expect(events).toEqual([
      "authorize",
      "persist:authorization",
      "disable",
      "commit:authorization"
    ])
  })

  test("a declined revocation abandons the replacement and keeps the previous grant", async () => {
    const events: string[] = []
    const declined = new Error("the person declined the passkey prompt")
    await expect(replace(events, { disable: declined })).rejects.toBe(declined)
    expect(events).toEqual([
      "authorize",
      "persist:authorization",
      "disable",
      "abandon"
    ])
  })

  test("a revocation whose outcome is unknown keeps the journal", async () => {
    const events: string[] = []
    const unconfirmed = new SliceWalletGrantRevocationUnconfirmedError({
      cause: new Error("receipt polling timed out")
    })
    await expect(replace(events, { disable: unconfirmed })).rejects.toBe(
      unconfirmed
    )
    expect(events).toEqual(["authorize", "persist:authorization", "disable"])
  })

  test("a commit that fails after the revocation keeps the journal", async () => {
    const events: string[] = []
    const failure = new Error("active storage unavailable")
    await expect(replace(events, { commit: failure })).rejects.toBe(failure)
    expect(events).toEqual([
      "authorize",
      "persist:authorization",
      "disable",
      "commit:authorization"
    ])
  })

  test("discards the new key when its journal is rejected", async () => {
    const events: string[] = []
    const failure = new Error("rotation storage rejected")
    await expect(replace(events, { persist: failure })).rejects.toBe(failure)
    expect(events).toEqual(["authorize", "persist:authorization", "discard"])
  })

  test("resumes finalization after active storage fails post-disablement", async () => {
    const events: string[] = []
    const storageFailure = new Error("active storage unavailable")
    let journal = createRotation("prepared")
    let activeAttempts = 0
    const run = () =>
      resumeSliceWalletGenericGrantReplacement({
        abandonPrepared: async () => {
          events.push("abandon")
        },
        clearJournal: async () => {
          events.push("clear")
        },
        disablePredecessor: async () => {
          events.push("disable")
        },
        ensureFrameCommitted: async () => {
          events.push("frame")
        },
        initialRotation: journal,
        persistActiveGrant: async () => {
          activeAttempts += 1
          events.push(`active:${activeAttempts}`)
          if (activeAttempts === 1) throw storageFailure
        },
        setPhase: async (rotation, phase) => {
          journal = persistRotation({ ...rotation, phase })
          events.push(`phase:${phase}`)
          return journal
        },
        verifyFinalized: async () => {
          events.push("verify")
        }
      })

    await expect(run()).rejects.toBe(storageFailure)
    expect(journal.phase).toBe("frame-committed")
    expect(events).toEqual([
      "disable",
      "phase:predecessor-disabled",
      "frame",
      "phase:frame-committed",
      "active:1"
    ])

    // Past the revocation, a resume never asks for it again.
    await expect(run()).resolves.toMatchObject({
      phase: "active-grant-committed"
    })
    expect(events.slice(5)).toEqual([
      "frame",
      "active:2",
      "phase:active-grant-committed",
      "verify",
      "clear"
    ])
  })

  test("a declined revocation on resume abandons the replacement", async () => {
    const events: string[] = []
    const declined = new Error("the person declined the passkey prompt")
    await expect(
      resumeSliceWalletGenericGrantReplacement({
        abandonPrepared: async (rotation) => {
          events.push(`abandon:${rotation.phase}`)
        },
        clearJournal: async () => {
          events.push("clear")
        },
        disablePredecessor: async () => {
          events.push("disable")
          throw declined
        },
        ensureFrameCommitted: async () => {
          events.push("frame")
        },
        initialRotation: createRotation("prepared"),
        persistActiveGrant: async () => {
          events.push("active")
        },
        setPhase: async (rotation, phase) => {
          events.push(`phase:${phase}`)
          return { ...rotation, phase }
        },
        verifyFinalized: async () => {
          events.push("verify")
        }
      })
    ).rejects.toBe(declined)
    expect(events).toEqual(["disable", "abandon:prepared"])
  })
})

describe("registry-outage account identity", () => {
  const offlineClient = createPublicClient({
    chain: base,
    transport: custom({
      async request({ method }) {
        throw new Error(`Unexpected identity-derivation RPC: ${method}`)
      }
    })
  })
  const alternateRootPublicKey = testOwnerKey(
    `0x04${"44".repeat(64)}`,
    "alternate owner"
  )

  const createCredential = async (
    overrides: Partial<SliceWalletRegistryCredential> = {}
  ): Promise<SliceWalletRegistryCredential> => {
    const seed = {
      accountAddress: account,
      accountIndex: 0,
      createdAt: "2026-01-01T00:00:00.000Z",
      credentialIdHash,
      factoryVersion: "slice-kernel-v4-ep09-r1",
      publicKey: rootPublicKey,
      recoveryGuardians: null,
      recoveryPermissionId: null,
      registrationKind: "initial" as const,
      ...overrides
    }
    const derived = await deriveSliceWalletRegistryAccountAddress({
      client: offlineClient,
      credential: seed
    })
    return { ...seed, accountAddress: derived.address }
  }

  test("accepts valid undeployed and deployed local snapshots", async () => {
    const credential = await createCredential()
    await expect(
      assertSliceWalletRegistryAccountIdentity({
        client: offlineClient,
        credential
      })
    ).resolves.toMatchObject({ address: credential.accountAddress })

    const held = createRootChain({
      account: credential.accountAddress,
      state: { deployed: true, owners: [credential.publicKey] }
    })
    const root = await readSliceWalletCredentialOwnership({
      account: credential.accountAddress,
      chainId: base.id,
      client: held.client,
      credential
    })
    expect(() =>
      assertSliceWalletDeployedCredentialIdentity({ credential, root })
    ).not.toThrow()
  })

  test("rejects tampered address, index, root, and recovery metadata", async () => {
    const credential = await createCredential()
    const tamperedSnapshots = [
      { ...credential, accountAddress: secondAccount },
      { ...credential, accountIndex: 1 },
      { ...credential, publicKey: alternateRootPublicKey }
    ] satisfies readonly SliceWalletRegistryCredential[]

    for (const tampered of tamperedSnapshots) {
      await expect(
        assertSliceWalletRegistryAccountIdentity({
          client: offlineClient,
          credential: tampered
        })
      ).rejects.toThrow("does not match its root")
    }

    const recoveryGuardians = createSliceWalletRecoveryGuardians({
      keys: [
        {
          address: "0x0000000000000000000000000000000000000011",
          kind: "wallet"
        }
      ],
      threshold: 1
    })
    const recovery = await buildRecoveryPermissionInitConfig({
      client: offlineClient,
      recoveryGuardians
    })
    const recovered = await createCredential({
      recoveryGuardians,
      recoveryPermissionId: recovery.permissionId
    })
    await expect(
      assertSliceWalletRegistryAccountIdentity({
        client: offlineClient,
        credential: {
          ...recovered,
          recoveryGuardians: createSliceWalletRecoveryGuardians({
            keys: [
              {
                address: "0x0000000000000000000000000000000000000012",
                kind: "wallet"
              }
            ],
            threshold: 1
          })
        }
      })
    ).rejects.toThrow("recovery metadata is inconsistent")
    await expect(
      assertSliceWalletRegistryAccountIdentity({
        client: offlineClient,
        credential: {
          ...recovered,
          recoveryPermissionId: "0x01020304"
        }
      })
    ).rejects.toThrow("recovery metadata is inconsistent")
  })

  test("rejects a deployed account whose root doesn't hold its passkey as an owner", async () => {
    const credential = await createCredential()
    const held = createRootChain({
      account: credential.accountAddress,
      state: { deployed: true, owners: [alternateRootPublicKey] }
    })
    const root = await readSliceWalletCredentialOwnership({
      account: credential.accountAddress,
      chainId: base.id,
      client: held.client,
      credential
    })
    expect(root.owners).toEqual([])
    expect(() =>
      assertSliceWalletDeployedCredentialIdentity({ credential, root })
    ).toThrow("does not match local metadata")
  })

  test("rejects an owner whose weight alone doesn't reach the root's threshold", async () => {
    const credential = await createCredential()
    const held = createRootChain({
      account: credential.accountAddress,
      state: {
        deployed: true,
        owners: [credential.publicKey, alternateRootPublicKey],
        threshold: 2
      }
    })
    const root = await readSliceWalletCredentialOwnership({
      account: credential.accountAddress,
      chainId: base.id,
      client: held.client,
      credential
    })
    // An owner, but one approval of its is not the root's.
    expect(root.owners).toHaveLength(1)
    expect(root.signers).toEqual([])
    expect(() =>
      assertSliceWalletDeployedCredentialIdentity({ credential, root })
    ).toThrow("does not match local metadata")
  })

  test.each(["added", "existing_account"] as const)(
    "accepts a %s passkey only while the chain holds it as an owner of the root",
    async (registrationKind) => {
      const original = await createCredential()
      const credential = {
        ...original,
        publicKey: alternateRootPublicKey,
        registrationKind
      }
      const held = createRootChain({
        account: original.accountAddress,
        state: { deployed: true, owners: [alternateRootPublicKey] }
      })
      await expect(
        assertSliceWalletRegistryAccountIdentity({
          client: held.client,
          credential
        })
      ).resolves.toMatchObject({ address: original.accountAddress })
      expect(held.requests).toEqual(["eth_call"])
      // Beside the passkey the account was created with.
      held.state = {
        deployed: true,
        owners: [rootPublicKey, alternateRootPublicKey]
      }
      await expect(
        assertSliceWalletRegistryAccountIdentity({
          client: held.client,
          credential
        })
      ).resolves.toMatchObject({ address: original.accountAddress })
      for (const owners of [[rootPublicKey], "other"] as const) {
        held.state = { deployed: true, owners }
        await expect(
          assertSliceWalletRegistryAccountIdentity({
            client: held.client,
            credential
          })
        ).rejects.toThrow(
          owners === "other"
            ? "must be deployed"
            : "does not match local metadata"
        )
      }
      held.state = { deployed: false, owners: [alternateRootPublicKey] }
      await expect(
        assertSliceWalletRegistryAccountIdentity({
          client: held.client,
          credential
        })
      ).rejects.toThrow("must be deployed")
      expect(credential.registrationKind).toBe(registrationKind)
      const unavailable = createPublicClient({
        chain: base,
        transport: custom(
          {
            request: async () => {
              throw new Error("RPC unavailable")
            }
          },
          { retryCount: 0 }
        )
      })
      await expect(
        assertSliceWalletRegistryAccountIdentity({
          client: unavailable,
          credential
        })
      ).rejects.toThrow("RPC unavailable")
    }
  )

  test.each(["initial", "existing_account", "added", "sub_account"] as const)(
    "hydrates a %s passkey the chain holds as an owner during a registry outage",
    async (registrationKind) => {
      const original = await createCredential()
      const credential =
        registrationKind === "initial" || registrationKind === "sub_account"
          ? { ...original, registrationKind }
          : { ...original, publicKey: alternateRootPublicKey, registrationKind }
      const held = createRootChain({
        account: original.accountAddress,
        state: {
          deployed: true,
          owners:
            registrationKind === "initial" || registrationKind === "sub_account"
              ? [alternateRootPublicKey, credential.publicKey]
              : [rootPublicKey, credential.publicKey]
        }
      })
      const rpcUrl = config.chains[0].rpcUrl
      const fetch: typeof globalThis.fetch = Object.assign(
        async (input: RequestInfo | URL, init?: RequestInit) => {
          const request = new Request(input, init)
          if (request.url !== rpcUrl)
            return Response.json(
              { error: "Registry unavailable" },
              { status: 503 }
            )
          const rpc = (await request.json()) as {
            id: number
            method: "eth_call" | "eth_getCode"
            params: [{ data: Hex; to: Address }, string] | [Address, string]
          }
          return Response.json({
            id: rpc.id,
            jsonrpc: "2.0",
            result: await held.client.request({
              method: rpc.method,
              params: rpc.params
            } as never)
          })
        },
        { preconnect: () => {} }
      )
      const runtime = () =>
        createSliceWalletProviderRuntime(
          { ...config, fetch },
          {
            acquireFrame: async () => ({
              destroy: () => {},
              request: async () => "unlocked"
            }),
            createRootSurface: () => ({
              destroy: () => {},
              take: async () => undefined,
              warm: () => {}
            })
          }
        )
      writeStoredSliceWalletAccount(storage, { ...credential, name: null })
      const active = runtime()
      try {
        expect(await active.getAccounts()).toEqual([original.accountAddress])
        expect(readStoredSliceWalletAccount(storage)).toMatchObject({
          registrationKind,
          publicKey: credential.publicKey,
          accountAddress: original.accountAddress
        })
      } finally {
        active.destroy()
      }
      held.state = {
        deployed: true,
        owners: [
          registrationKind === "initial" || registrationKind === "sub_account"
            ? alternateRootPublicKey
            : rootPublicKey
        ]
      }
      const inactive = runtime()
      try {
        expect(await inactive.getAccounts()).toEqual([])
      } finally {
        inactive.destroy()
      }
    }
  )
})

const createRuntimeFixture = (
  override?: (chainId: number, creation: number) => Partial<ChainRuntime>
) => {
  const brokerByChain = new Map<number, SliceWalletCeremonyBroker>()
  const callsByChain = new Map<number, Set<string>>()
  const lockAccountByChain = new Map<number, ReturnType<typeof mock>>()
  const sendCallsByChain = new Map<number, ReturnType<typeof mock>>()
  const managementSendsByChain = new Map<number, ReturnType<typeof mock>>()
  const revokeGrantByChain = new Map<number, ReturnType<typeof mock>>()
  const statusChains: number[] = []
  let creation = 0
  const createChainRuntime: ChainRuntimeFactory = (chainConfig) => {
    creation += 1
    brokerByChain.set(chainConfig.chain.id, chainConfig.ceremonyBroker)
    const calls = new Set<string>()
    callsByChain.set(chainConfig.chain.id, calls)
    const sendCalls = mock(async (_calls, requestedId?: string) => ({
      id: requestedId ?? `call-${chainConfig.chain.id}`,
      userOperationHash
    }))
    sendCallsByChain.set(chainConfig.chain.id, sendCalls)
    const sendCallsOrAuthorizeManagement = mock(async () => null as never)
    managementSendsByChain.set(
      chainConfig.chain.id,
      sendCallsOrAuthorizeManagement
    )
    const revokeGrant = mock(async () => undefined)
    revokeGrantByChain.set(chainConfig.chain.id, revokeGrant)
    const lockAccount = mock(async () => undefined)
    lockAccountByChain.set(chainConfig.chain.id, lockAccount)
    const runtime = {
      chainId: chainConfig.chain.id,
      chooseAccount: mock(async () => null as never),
      commitAccount: mock(() => null as never),
      connect: mock(async () => null as never),
      connectWithExtension: mock(async () => null as never),
      createGrant: mock(async () => null as never),
      destroy: mock(() => undefined),
      prewarmConnect: mock(async () => {}),
      cancelPrewarm: mock(() => {}),
      forwardRpc: mock(async () => ({ handled: false as const })),
      getAccounts: mock(async () => [account]),
      getNetworkFees: mock(async () => null),
      getCallsStatus: mock(async (id: string) => {
        statusChains.push(chainConfig.chain.id)
        return {
          atomic: true,
          chainId: numberToHex(chainConfig.chain.id),
          id,
          status: 100 as const,
          version: "2.0.0" as const
        }
      }),
      getGrants: mock(async () => []),
      hasCall: (id: string) => calls.has(id),
      lockAccount,
      paymasterAvailable: false,
      revokeGrant,
      requestExtension: mock(async () => ({
        status: "preparation_failed" as const
      })),
      rotateGrant: mock(async () => null as never),
      sendCalls,
      sendCallsOrAuthorizeManagement,
      signMessage: mock(async () => userOperationHash),
      signTypedData: mock(async () => userOperationHash),
      syncRootSurface: mock(() => {}),
      waitForSuccessfulUserOperation: mock(async () => null as never)
    } satisfies ChainRuntime
    return { ...runtime, ...override?.(chainConfig.chain.id, creation) }
  }
  return {
    brokerByChain,
    callsByChain,
    createChainRuntime,
    lockAccountByChain,
    managementSendsByChain,
    revokeGrantByChain,
    sendCallsByChain,
    statusChains
  }
}

describe("multichain provider runtime routing", () => {
  test("a superseded connection cannot displace the winner's account", async () => {
    const seed = storedAccount(account)
    const derived = await deriveSliceWalletRegistryAccountAddress({
      client: createPublicClient({
        chain: base,
        transport: custom({
          request: async () => {
            throw new Error("Unexpected RPC")
          }
        })
      }),
      credential: seed
    })
    const credential = {
      ...seed,
      accountAddress: derived.address,
      name: null,
      networkFees: null
    }
    const gates = [Promise.withResolvers<void>(), Promise.withResolvers<void>()]
    const starts = [
      Promise.withResolvers<void>(),
      Promise.withResolvers<void>()
    ]
    let index = 0
    const runtime = createSliceWalletProviderRuntime(config, {
      acquireFrame: async () => ({
        destroy: () => {},
        request: async () => null
      }),
      connectAccount: async () => {
        const current = index++
        starts[current]?.resolve()
        await gates[current]?.promise
        return credential
      }
    })
    try {
      const first = runtime.connect(undefined, true)
      void first.catch(() => {})
      await starts[0]?.promise
      const second = runtime.connect(undefined, true)
      await starts[1]?.promise
      gates[1]?.resolve()
      expect((await second).rootAccount.address).toBe(credential.accountAddress)
      gates[0]?.resolve()
      await expect(first).rejects.toThrow("superseded")
      expect(readStoredSliceWalletAccount(storage)?.accountAddress).toBe(
        credential.accountAddress
      )
    } finally {
      runtime.destroy()
    }
  })
  test("connects a passkey-only account without requiring recovery enrollment", async () => {
    const seed = storedAccount(account)
    const derived = await deriveSliceWalletRegistryAccountAddress({
      client: createPublicClient({
        chain: base,
        transport: custom({
          request: async () => {
            throw new Error("Unexpected RPC")
          }
        })
      }),
      credential: seed
    })
    // The connection carries the account's name in Slice ID; it is stored
    // with the account, as the provider keeps it across reloads.
    const credential = {
      ...seed,
      accountAddress: derived.address,
      name: "Personal - Groceries",
      networkFees: null
    }
    const runtime = createSliceWalletProviderRuntime(config, {
      acquireFrame: async () => ({
        destroy: () => undefined,
        request: async () => null
      }),
      connectAccount: async () => credential
    })
    expect(runtime.getAccountName()).toBeNull()
    const wallet = await runtime.connect()
    expect(wallet.rootAccount.address).toBe(credential.accountAddress)
    expect(readStoredSliceWalletAccount(storage)).toMatchObject({
      accountAddress: credential.accountAddress,
      name: "Personal - Groceries",
      recoveryGuardians: null,
      recoveryPermissionId: null
    })
    expect(runtime.getAccountName()).toBe("Personal - Groceries")
    runtime.destroy()
  })

  test("forwards the configured ceremony surface to account connection", async () => {
    const stopped = new Error("stop after capturing account ceremony input")
    const connectAccount = mock(async () => {
      throw stopped
    })
    const runtime = createSliceWalletProviderRuntime(
      {
        ...config,
        ceremonyMode: "auto",
        appLogo: "https://app.example/config.svg"
      },
      {
        acquireFrame: async () => ({
          destroy: () => undefined,
          request: async () => null
        }),
        connectAccount
      }
    )

    await expect(runtime.connect()).rejects.toBe(stopped)
    expect(connectAccount).toHaveBeenCalledWith(
      expect.objectContaining({
        ceremonyMode: "auto",
        appLogo: "https://app.example/config.svg",
        document: config.document
      })
    )
    await expect(
      runtime.connect("https://app.example/request.svg")
    ).rejects.toBe(stopped)
    expect(connectAccount).toHaveBeenLastCalledWith(
      expect.objectContaining({ appLogo: "https://app.example/request.svg" })
    )
    await expect(
      runtime.connectWithExtension({
        appLogo: "https://app.example/session.svg",
        allowWalletSelection: true,
        prepared: null
      })
    ).rejects.toBe(stopped)
    expect(connectAccount).toHaveBeenLastCalledWith(
      expect.objectContaining({
        appLogo: "https://app.example/session.svg",
        allowWalletSelection: true
      })
    )
    await expect(runtime.connect(undefined, true)).rejects.toBe(stopped)
    expect(connectAccount).toHaveBeenLastCalledWith(
      expect.objectContaining({ allowWalletSelection: true })
    )
  })

  test("routes extension-owned account ceremonies to the attested site origin", async () => {
    const stopped = new Error("stop after capturing extension route")
    const connectAccount = mock(async () => {
      throw stopped
    })
    const extensionWindow = Object.assign(Object.create(null) as Window, {
      crypto: globalThis.crypto,
      location: {
        href: "chrome-extension://jdcifdpmfidcblbghgolnhdilgkccfeo/popup.html",
        protocol: "chrome-extension:"
      }
    })
    const runtime = createSliceWalletProviderRuntime(
      {
        ...config,
        origin: "http://localhost:3001",
        window: extensionWindow
      },
      {
        acquireFrame: async () => ({
          destroy: () => undefined,
          request: async () => null
        }),
        connectAccount
      }
    )

    await expect(runtime.connect()).rejects.toBe(stopped)
    expect(connectAccount).toHaveBeenCalledWith(
      expect.objectContaining({
        extensionRoute: {
          channel: "chromium-extension",
          id: expect.any(String),
          origin: "http://localhost:3001",
          version: 1
        }
      })
    )
  })

  test("routes calls to an inactive configured chain", async () => {
    const fixture = createRuntimeFixture()
    const runtime = createSliceWalletProviderRuntime(config, fixture)

    await runtime.sendCalls([], "op-call", undefined, optimism.id)

    expect(fixture.sendCallsByChain.get(optimism.id)).toHaveBeenCalledWith(
      [],
      "op-call",
      undefined
    )
    expect(fixture.sendCallsByChain.has(base.id)).toBe(false)
  })

  test("routes an offer's calls to their chain, active or not", async () => {
    const fixture = createRuntimeFixture()
    const runtime = createSliceWalletProviderRuntime(config, fixture)
    const calls = [{ data: "0x1234", to: secondAccount, value: 0n }] as const

    const onSubmitted = () => undefined
    await runtime.sendCallsOrAuthorizeManagement(
      calls,
      optimism.id,
      undefined,
      onSubmitted
    )

    expect(
      fixture.managementSendsByChain.get(optimism.id)
    ).toHaveBeenCalledWith(calls, undefined, onSubmitted)
    expect(fixture.managementSendsByChain.has(base.id)).toBe(false)
  })

  test("reserves caller-supplied call ids across chain runtimes", async () => {
    const fixture = createRuntimeFixture()
    const runtime = createSliceWalletProviderRuntime(config, fixture)
    runtime.getChainRuntime(base.id)
    let releaseFirst: () => void = () => {
      throw new Error("First call was not started.")
    }
    fixture.sendCallsByChain.get(base.id)?.mockImplementation(
      () =>
        new Promise<{ id: string; userOperationHash: Hex }>((resolve) => {
          releaseFirst = () => resolve({ id: "shared-call", userOperationHash })
        })
    )

    const first = runtime.sendCalls([], "shared-call", undefined, base.id)
    await Promise.resolve()
    await expect(
      runtime.sendCalls([], "shared-call", undefined, optimism.id)
    ).rejects.toMatchObject({ code: 5720 })
    releaseFirst()
    await first
  })

  test("finds an in-memory call after switching away from its chain", async () => {
    const fixture = createRuntimeFixture()
    const runtime = createSliceWalletProviderRuntime(config, fixture)
    runtime.getChainRuntime(optimism.id)
    fixture.callsByChain.get(optimism.id)?.add("op-call")
    runtime.switchChain(optimism.id)
    runtime.switchChain(base.id)

    await runtime.getCallsStatus("op-call")

    expect(fixture.statusChains).toEqual([optimism.id])
  })

  test("keeps the account retryable after a partial permission revocation failure", async () => {
    const fixture = createRuntimeFixture()
    const runtime = createSliceWalletProviderRuntime(config, fixture)
    runtime.getChainRuntime(optimism.id)
    const failure = new Error("onchain revoke failed")
    fixture.revokeGrantByChain
      .get(optimism.id)
      ?.mockImplementation(async () => {
        throw failure
      })
    writeStoredSliceWalletAccount(storage, storedAccount(account))

    try {
      await runtime.revokePermissions()
      throw new Error("Expected permission revocation to fail.")
    } catch (error) {
      expect(error).toBeInstanceOf(AggregateError)
      expect((error as AggregateError).errors).toEqual([failure])
    }
    expect(readStoredSliceWalletAccount(storage)).toEqual(
      storedAccount(account)
    )
  })

  test("disconnect locks the account without revoking persistent grants", async () => {
    const fixture = createRuntimeFixture()
    const runtime = createSliceWalletProviderRuntime(config, fixture)
    runtime.getChainRuntime(optimism.id)
    writeStoredSliceWalletAccount(storage, storedAccount(account))

    await runtime.disconnect()

    expect(readStoredSliceWalletAccount(storage)).toBeNull()
    expect(fixture.lockAccountByChain.get(optimism.id)).toHaveBeenCalledWith(
      account
    )
    expect(fixture.lockAccountByChain.has(base.id)).toBe(false)
    expect(fixture.revokeGrantByChain.get(optimism.id)).not.toHaveBeenCalled()
  })

  test("disconnect creates a signer frame when no chain runtime is active", async () => {
    const fixture = createRuntimeFixture()
    const runtime = createSliceWalletProviderRuntime(config, fixture)
    writeStoredSliceWalletAccount(storage, storedAccount(account))

    await runtime.disconnect()

    expect(fixture.lockAccountByChain.get(base.id)).toHaveBeenCalledWith(
      account
    )
    expect(readStoredSliceWalletAccount(storage)).toBeNull()
  })

  test("clears the stored account after every chain revokes successfully", async () => {
    const fixture = createRuntimeFixture()
    const runtime = createSliceWalletProviderRuntime(config, fixture)
    writeStoredSliceWalletAccount(storage, storedAccount(account))

    expect(await runtime.revokePermissions()).toBe(true)

    expect(readStoredSliceWalletAccount(storage)).toBeNull()
    const baseRevocation = fixture.revokeGrantByChain.get(base.id)
    const optimismRevocation = fixture.revokeGrantByChain.get(optimism.id)
    if (baseRevocation === undefined || optimismRevocation === undefined) {
      throw new Error("Missing chain revocation fixture.")
    }
    expect(baseRevocation).toHaveBeenCalledTimes(1)
    expect(optimismRevocation).toHaveBeenCalledTimes(1)
    expect(fixture.lockAccountByChain.get(base.id)).toHaveBeenCalledWith(
      account
    )
  })

  test("reports when permission revocation had no stored account", async () => {
    const fixture = createRuntimeFixture()
    const runtime = createSliceWalletProviderRuntime(config, fixture)

    expect(await runtime.revokePermissions()).toBe(false)
  })

  test("cancels pending ceremonies on chain changes and teardown", async () => {
    const fixture = createRuntimeFixture()
    const runtime = createSliceWalletProviderRuntime(config, fixture)
    runtime.getChainRuntime(base.id)
    const broker = fixture.brokerByChain.get(base.id)
    if (broker === undefined) throw new Error("Missing runtime broker.")
    const switched = broker.defer({
      kind: "grant",
      reason: "popup_blocked",
      resume: async () => userOperationHash
    })
    runtime.switchChain(optimism.id)
    await expect(switched).rejects.toThrow("cancelled")
    expect(runtime.pendingCeremony).toBeNull()

    const teardown = broker.defer({
      kind: "root_sign",
      reason: "user_activation_expired",
      resume: async () => userOperationHash
    })
    runtime.destroy()
    await expect(teardown).rejects.toThrow("cancelled")
  })

  test("forwards real popup focus and closes it when switching chains", () => {
    const fixture = createRuntimeFixture()
    const runtime = createSliceWalletProviderRuntime(config, fixture)
    runtime.getChainRuntime(base.id)
    const broker = fixture.brokerByChain.get(base.id)
    if (broker?.trackPopup === undefined)
      throw new Error("Missing popup broker.")
    const cancel = mock(() => undefined)
    const focus = mock(() => true)
    const changes: (string | null)[] = []
    const unsubscribe = runtime.subscribeActivePopup((popup) =>
      changes.push(popup?.kind ?? null)
    )
    broker.trackPopup({ kind: "checkout", cancel, focus })
    expect(runtime.activePopup?.kind).toBe("checkout")
    expect(runtime.pendingCeremony).toBeNull()
    expect(runtime.showCeremonyWindow()).toBe(true)
    expect(focus).toHaveBeenCalledTimes(1)
    runtime.switchChain(optimism.id)
    expect(cancel).toHaveBeenCalledTimes(1)
    expect(runtime.activePopup).toBeNull()
    expect(changes).toEqual([null, "checkout", null])
    unsubscribe()
    runtime.destroy()
  })

  test("keeps a switch to B when hydration of A resolves afterward", async () => {
    let resolveHydration = (_wallet: {
      rootAccount: { address: typeof account }
    }) => {}
    const hydration = new Promise<{ rootAccount: { address: typeof account } }>(
      (resolve) => {
        resolveHydration = resolve
      }
    )
    const selection = {
      connected: {
        ...storedAccount(secondAccount),
        accountIndex: 1
      }
    }
    const fixture = createRuntimeFixture((_chainId, creation) =>
      creation === 1
        ? { connect: mock(() => hydration as never) }
        : {
            chooseAccount: mock(async () => selection as never),
            commitAccount: mock(() => {
              writeStoredSliceWalletAccount(storage, selection.connected)
              return { rootAccount: { address: secondAccount } } as never
            })
          }
    )
    const runtime = createSliceWalletProviderRuntime(config, fixture)
    writeStoredSliceWalletAccount(storage, storedAccount(account))

    const staleHydration = runtime.connect()
    const switched = await runtime.switchAccount()
    resolveHydration({ rootAccount: { address: account } })
    await staleHydration

    expect(switched.wallet.rootAccount.address).toBe(secondAccount)
    expect(readStoredSliceWalletAccount(storage)?.accountAddress).toBe(
      secondAccount
    )
    expect(fixture.revokeGrantByChain.get(base.id)).toHaveBeenCalledTimes(1)
    expect(fixture.revokeGrantByChain.get(optimism.id)).toHaveBeenCalledTimes(1)
  })

  test("an old hydration finally cannot clear the current runtime identity", async () => {
    let resolveHydration = (_wallet: {
      rootAccount: { address: typeof account }
    }) => {}
    const hydration = new Promise<{ rootAccount: { address: typeof account } }>(
      (resolve) => {
        resolveHydration = resolve
      }
    )
    const selection = {
      connected: {
        ...storedAccount(secondAccount),
        accountIndex: 1
      }
    }
    const fixture = createRuntimeFixture((_chainId, creation) =>
      creation === 1
        ? { connect: mock(() => hydration as never) }
        : {
            chooseAccount: mock(async () => selection as never),
            commitAccount: mock(() => {
              writeStoredSliceWalletAccount(storage, selection.connected)
              return { rootAccount: { address: secondAccount } } as never
            }),
            connect: mock(
              async () =>
                ({
                  rootAccount: { address: secondAccount }
                }) as never
            )
          }
    )
    const runtime = createSliceWalletProviderRuntime(config, fixture)
    writeStoredSliceWalletAccount(storage, storedAccount(account))

    const staleHydration = runtime.connect()
    await runtime.switchAccount()
    resolveHydration({ rootAccount: { address: account } })
    await staleHydration

    expect((await runtime.connect()).rootAccount.address).toBe(secondAccount)
  })

  test("cancels an open signer frame before switching to B", async () => {
    const selection = {
      connected: {
        ...storedAccount(secondAccount),
        accountIndex: 1
      }
    }
    const fixture = createRuntimeFixture(() => ({
      chooseAccount: mock(async () => selection as never),
      commitAccount: mock(
        () =>
          ({
            rootAccount: { address: secondAccount }
          }) as never
      )
    }))
    const runtime = createSliceWalletProviderRuntime(config, fixture)
    writeStoredSliceWalletAccount(storage, storedAccount(account))
    runtime.getChainRuntime()
    const broker = fixture.brokerByChain.get(base.id)
    if (broker === undefined) throw new Error("Missing runtime broker.")
    const pending = broker.defer({
      kind: "root_sign",
      reason: "popup_blocked",
      resume: async () => userOperationHash
    })

    await runtime.switchAccount()

    await expect(pending).rejects.toThrow("cancelled")
  })

  test("the chooser carries the app's session request and returns its result with B", async () => {
    const session = { pendingId: "switch", status: "granted" } as const
    const selection = {
      connected: {
        ...storedAccount(secondAccount),
        accountIndex: 1,
        extension: session
      }
    }
    const chooseAccount = mock(async () => selection as never)
    const fixture = createRuntimeFixture(() => ({
      chooseAccount,
      commitAccount: mock(() => {
        writeStoredSliceWalletAccount(storage, selection.connected)
        return { rootAccount: { address: secondAccount } } as never
      })
    }))
    const runtime = createSliceWalletProviderRuntime(config, fixture)
    writeStoredSliceWalletAccount(storage, storedAccount(account))
    const extension = { prepare: async () => ({ pendingId: "switch" }) }

    const switched = await runtime.switchAccount(extension)

    expect(chooseAccount).toHaveBeenCalledWith(extension)
    expect(switched.extension).toEqual(session)
    expect(switched.wallet.rootAccount.address).toBe(secondAccount)
  })

  test("keeps A when the account chooser is cancelled", async () => {
    const fixture = createRuntimeFixture(() => ({
      chooseAccount: mock(async () => {
        throw new Error("chooser cancelled")
      }),
      connect: mock(
        async () => ({ rootAccount: { address: account } }) as never
      )
    }))
    const runtime = createSliceWalletProviderRuntime(config, fixture)
    writeStoredSliceWalletAccount(storage, storedAccount(account))

    await expect(runtime.switchAccount()).rejects.toThrow("chooser cancelled")
    expect(readStoredSliceWalletAccount(storage)?.accountAddress).toBe(account)
  })

  test("keeps A when chooser lookup throws before commit", async () => {
    const fixture = createRuntimeFixture(() => ({
      chooseAccount: mock(async () => {
        throw new Error("registry lookup failed")
      }),
      connect: mock(
        async () => ({ rootAccount: { address: account } }) as never
      )
    }))
    const runtime = createSliceWalletProviderRuntime(config, fixture)
    writeStoredSliceWalletAccount(storage, storedAccount(account))

    await expect(runtime.switchAccount()).rejects.toThrow(
      "registry lookup failed"
    )
    expect(readStoredSliceWalletAccount(storage)?.accountAddress).toBe(account)
  })

  test("keeps B active when switching chains after an account switch", async () => {
    const selection = {
      connected: {
        ...storedAccount(secondAccount),
        accountIndex: 1
      }
    }
    const fixture = createRuntimeFixture(() => ({
      chooseAccount: mock(async () => selection as never),
      commitAccount: mock(() => {
        writeStoredSliceWalletAccount(storage, selection.connected)
        return { rootAccount: { address: secondAccount } } as never
      }),
      connect: mock(
        async () =>
          ({
            rootAccount: {
              address:
                readStoredSliceWalletAccount(storage)?.accountAddress ?? account
            }
          }) as never
      )
    }))
    const runtime = createSliceWalletProviderRuntime(config, fixture)
    writeStoredSliceWalletAccount(storage, storedAccount(account))

    await runtime.switchAccount()
    runtime.switchChain(optimism.id)

    expect((await runtime.connect()).rootAccount.address).toBe(secondAccount)
  })
})

describe("hidden root dialog lifecycle", () => {
  const iframeConfig = {
    ...config,
    ceremonyMode: "iframe",
    window: Object.assign(Object.create(null) as Window, {
      crypto: globalThis.crypto,
      isSecureContext: true,
      location: {
        hostname: "dapp.example",
        href: "https://dapp.example",
        origin: "https://dapp.example",
        protocol: "https:"
      },
      navigator: { userAgent: "Mozilla/5.0 Chrome/140.0 Safari/537.36" }
    })
  } satisfies SliceWalletProviderConfig

  const acquireFrame = async () => ({
    destroy: () => undefined,
    request: async () => null
  })

  const connectedCredential = async () => {
    const seed = storedAccount(account)
    const derived = await deriveSliceWalletRegistryAccountAddress({
      client: createPublicClient({
        chain: base,
        transport: custom({
          request: async () => {
            throw new Error("Unexpected RPC")
          }
        })
      }),
      credential: seed
    })
    return { ...seed, accountAddress: derived.address, networkFees: null }
  }

  /** Records what each chain runtime asks of its hidden root dialog. */
  const recordRootSurfaces = () => {
    const events: string[] = []
    let take: SliceWalletRootSurfaceCache["take"] = async () => undefined
    let created = 0
    const createRootSurface = (): SliceWalletRootSurfaceCache => {
      const cache = created++
      return {
        destroy: () => {
          events.push(`destroy:${cache}`)
        },
        take: (input) => {
          events.push(`take:${cache}:${input.account}`)
          return take(input)
        },
        warm: (input, options) => {
          events.push(
            `${options?.idle === true ? "spare" : "warm"}:${cache}:${input.chainId}:${input.account}`
          )
        }
      }
    }
    return {
      createRootSurface,
      events,
      setTake: (next: SliceWalletRootSurfaceCache["take"]) => {
        take = next
      }
    }
  }

  test("keeps a spare after connecting and opens the dialog before root signing", async () => {
    const credential = await connectedCredential()
    const surfaces = recordRootSurfaces()
    const stopped = new Error("stop at the root ceremony")
    surfaces.setTake(async () => {
      throw stopped
    })
    const runtime = createSliceWalletProviderRuntime(iframeConfig, {
      acquireFrame,
      connectAccount: async () => credential,
      createRootSurface: surfaces.createRootSurface
    })
    try {
      await runtime.connect()
      const wallet = credential.accountAddress
      expect(surfaces.events).toEqual([`spare:0:${base.id}:${wallet}`])
      await expect(runtime.signMessage("hello")).rejects.toBe(stopped)
      // The request's dialog starts before signing, and a spare follows it.
      expect(surfaces.events).toEqual([
        `spare:0:${base.id}:${wallet}`,
        `warm:0:${base.id}:${wallet}`,
        `take:0:${wallet}`,
        `spare:0:${base.id}:${wallet}`
      ])
    } finally {
      runtime.destroy()
    }
  })

  test("only the active chain keeps a spare", async () => {
    const credential = await connectedCredential()
    const surfaces = recordRootSurfaces()
    const runtime = createSliceWalletProviderRuntime(iframeConfig, {
      acquireFrame,
      connectAccount: async () => credential,
      createRootSurface: surfaces.createRootSurface
    })
    try {
      await runtime.connect()
      surfaces.events.length = 0
      runtime.switchChain(optimism.id)
      expect(surfaces.events).toEqual(["destroy:0"])
      runtime.switchChain(base.id)
      expect(surfaces.events).toEqual([
        "destroy:0",
        `spare:0:${base.id}:${credential.accountAddress}`
      ])
    } finally {
      runtime.destroy()
    }
  })

  test("an account switch, disconnect or teardown discards the spare", async () => {
    const credential = await connectedCredential()
    const surfaces = recordRootSurfaces()
    const runtime = createSliceWalletProviderRuntime(iframeConfig, {
      acquireFrame,
      connectAccount: async () => credential,
      createRootSurface: surfaces.createRootSurface
    })
    await runtime.connect()
    surfaces.events.length = 0
    await runtime.switchAccount()
    // The switched-to account's runtime keeps its own spare.
    expect(surfaces.events).toEqual([
      "destroy:0",
      `spare:1:${base.id}:${credential.accountAddress}`
    ])
    surfaces.events.length = 0
    await runtime.disconnect()
    expect(surfaces.events).toEqual(["destroy:1"])
    await runtime.connect()
    surfaces.events.length = 0
    runtime.destroy()
    expect(surfaces.events).toEqual(["destroy:2"])
  })

  test("a request that outlives its runtime leaves no spare behind", async () => {
    const credential = await connectedCredential()
    const surfaces = recordRootSurfaces()
    const released = Promise.withResolvers<undefined>()
    const taking = Promise.withResolvers<void>()
    surfaces.setTake(async () => {
      taking.resolve()
      await released.promise
      throw new Error("The dialog was closed.")
    })
    const runtime = createSliceWalletProviderRuntime(iframeConfig, {
      acquireFrame,
      connectAccount: async () => credential,
      createRootSurface: surfaces.createRootSurface
    })
    await runtime.connect()
    const signing = runtime.signMessage("hello")
    void signing.catch(() => undefined)
    await taking.promise
    runtime.destroy()
    surfaces.events.length = 0
    released.resolve(undefined)
    await expect(signing).rejects.toThrow("The dialog was closed.")
    expect(surfaces.events).toEqual([])
  })
})

describe("generic grants at runtime", () => {
  const chain = getSliceWalletChainPolicy(31337).chain
  const rpcUrl = "https://rpc.example/anvil"
  const bundlerUrl = "https://bundler.example/anvil"
  const recipient = "0x0000000000000000000000000000000000008128" as const

  /** A grant this browser stores for its connected account on Anvil. */
  const storeGrant = async (enableNonce: string) => {
    const seed = { ...storedAccount(account), accountAddress: account }
    const derived = await deriveSliceWalletRegistryAccountAddress({
      client: createPublicClient({
        chain,
        transport: custom({
          request: async () => {
            throw new Error("Unexpected RPC")
          }
        })
      }),
      credential: seed
    })
    const credential = {
      ...seed,
      accountAddress: derived.address,
      networkFees: null
    }
    const wallet = derived.address
    const now = Math.floor(Date.now() / 1_000)
    const { permissions, policy } = parseSliceWalletGrantPermissions({
      account: wallet,
      chainId: chain.id,
      now,
      params: [
        {
          expiry: now + 3_600,
          permissions: [
            {
              data: {
                recipient,
                template: "native-transfer"
              },
              type: "slice-call"
            }
          ],
          rateLimit: { count: 1, intervalSec: 3_600 },
          spendingLimits: [{ amount: "unlimited", token: "native" }]
        }
      ]
    })
    const publicKey = `0x04${"44".repeat(64)}` as const
    const signerId = getSliceWalletP256SignerId(publicKey)
    const grantPolicy = { ...policy, validAfter: now - 1 }
    const permissionId = getWalletPermissionId(grantPolicy, signerId)
    const grant = {
      account: wallet,
      chainId: chain.id,
      createdAt: now,
      enableNonce,
      enableSignature: "0x1234",
      expiresAt: now + 3_600,
      permissionId,
      permissions,
      policy: serializeWalletPolicyDescriptor(grantPolicy),
      publicKey,
      signerId
    } satisfies StoredGenericGrant
    expect(writeStoredSliceWalletGrant(storage, grant)).toBe(true)
    // The session the signer frame holds for it.
    const session = {
      account: wallet,
      chainId: chain.id,
      expiresAt: grant.expiresAt,
      grantKind: "generic" as const,
      permissionId,
      policy: grantPolicy,
      publicKey,
      signerId
    }
    return { credential, grant, permissions, policy, session, wallet }
  }

  type StoredGrant = Awaited<ReturnType<typeof storeGrant>>

  /** A runtime on Anvil whose signer frame answers with `frame`. */
  const createGrantRuntime = ({
    credential,
    fetch,
    frame
  }: {
    credential: StoredGrant["credential"]
    fetch: typeof globalThis.fetch
    frame: (
      method: string,
      params?: { policy?: { validAfter: number } }
    ) => Promise<StoredGrant["session"] | null>
  }) =>
    createSliceWalletProviderRuntime(
      {
        ...config,
        chains: [{ bundlerUrl, chain, rpcUrl }],
        defaultChainId: chain.id,
        fetch
      },
      {
        acquireFrame: async () => ({
          destroy: () => undefined,
          request: async ({ method, params }) =>
            frame(method, params as { policy?: { validAfter: number } })
        }),
        connectAccount: async () => credential,
        createRootSurface: () => ({
          destroy: () => undefined,
          take: async () => undefined,
          warm: () => undefined
        })
      }
    )

  test("forgets a grant whose key the account no longer holds and sends the calls with the passkey", async () => {
    // Approved at install nonce 2; an uninstall moved the account to 3.
    const { credential, session, wallet } = await storeGrant("2")

    const frameRequests: string[] = []
    const acquireFrame = async () => ({
      destroy: () => undefined,
      request: async ({ method }: { method: string }) => {
        frameRequests.push(method)
        if (method === "getAccountLockState") return "unlocked"
        if (method === "getSession") return session
        return null
      }
    })
    const keyStateReads: Hex[] = []
    const estimated: { nonce: Hex; sender: Address }[] = []
    const estimateRefused = "stop before the root passkey prompt"
    const multicall = chain.contracts?.multicall3?.address
    if (multicall === undefined)
      throw new Error("Anvil's Multicall3 is missing.")
    const answer = async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = input instanceof Request ? input.url : input.toString()
      const body = JSON.parse(String(init?.body)) as {
        id: number
        method: string
        params?: readonly unknown[]
      }
      const result = (value: unknown) =>
        Response.json({ id: body.id, jsonrpc: "2.0", result: value })
      if (url === bundlerUrl) {
        if (body.method === "eth_estimateUserOperationGas") {
          estimated.push(body.params?.[0] as { nonce: Hex; sender: Address })
          return Response.json({
            error: { code: -32_602, message: estimateRefused },
            id: body.id,
            jsonrpc: "2.0"
          })
        }
        throw new Error(`Unexpected bundler request: ${body.method}`)
      }
      switch (body.method) {
        case "eth_chainId":
          return result(numberToHex(chain.id))
        case "eth_getCode":
          return result("0x01")
        case "eth_maxPriorityFeePerGas":
          return result("0x1")
        case "eth_getBlockByNumber":
          return result({ baseFeePerGas: "0x1", number: "0x10" })
        case "eth_call": {
          const [call] = body.params as [{ data: Hex; to: Address }]
          if (call.to.toLowerCase() === multicall.toLowerCase()) {
            keyStateReads.push(call.data)
            const { args } = decodeFunctionData({
              abi: multicall3Abi,
              data: call.data
            })
            return result(
              encodeFunctionResult({
                abi: multicall3Abi,
                functionName: "aggregate3",
                result: (args[0] as readonly { callData: Hex }[]).map(
                  ({ callData }) => ({
                    returnData:
                      decodeFunctionData({
                        abi: kernelAccountAbi,
                        data: callData
                      }).functionName === "nonce"
                        ? encodeAbiParameters([{ type: "uint256" }], [3n])
                        : encodeAbiParameters([{ type: "bool" }], [false]),
                    success: true
                  })
                )
              })
            )
          }
          // EntryPoint getNonce(sender, key): the key's first operation.
          const { args } = decodeFunctionData({
            abi: iEntryPointAbi,
            data: call.data
          })
          return result(numberToHex((args[1] as bigint) << 64n, { size: 32 }))
        }
      }
      throw new Error(`Unexpected RPC request: ${body.method}`)
    }
    const fetch: typeof globalThis.fetch = Object.assign(answer, {
      preconnect: () => {}
    })
    const events: string[] = []
    const runtime = createSliceWalletProviderRuntime(
      {
        ...config,
        chains: [{ bundlerUrl, chain, rpcUrl }],
        defaultChainId: chain.id,
        fetch
      },
      {
        acquireFrame,
        connectAccount: async () => credential,
        createRootSurface: () => ({
          destroy: () => undefined,
          take: async () => undefined,
          warm: (_input, options) => {
            events.push(options?.idle === true ? "spare" : "root")
          }
        })
      }
    )
    try {
      await runtime.connect()
      events.length = 0
      await expect(
        runtime.sendCalls([{ data: "0x", to: recipient, value: 1n }])
      ).rejects.toThrow(estimateRefused)
    } finally {
      runtime.destroy()
    }

    // The grant's key was read once and found removed; it is forgotten here
    // and in the signer frame.
    expect(keyStateReads).toHaveLength(1)
    expect(readStoredSliceWalletGrant(storage, chain.id, wallet)).toBeNull()
    expect(frameRequests).toContain("clearSession")
    // The calls went to the root: its dialog opened, and its operation, not
    // the grant's, was prepared.
    expect(events[0]).toBe("root")
    expect(estimated).toHaveLength(1)
    expect(estimated[0]?.sender.toLowerCase()).toBe(wallet.toLowerCase())
    expect(
      decodeKernelNonce(BigInt(estimated[0]?.nonce ?? "0x0"))
    ).toMatchObject({ permissionId: undefined, validationType: 0 })
  })

  test("reuses an identical grant only while the signer frame holds its key", async () => {
    const { credential, grant, permissions, policy, session } =
      await storeGrant("0")
    const frameRequests: string[] = []
    let keyHeld = true
    const runtime = createGrantRuntime({
      credential,
      fetch: Object.assign(
        async () => {
          throw new Error("Reusing a grant reads no chain.")
        },
        { preconnect: () => {} }
      ),
      frame: async (method) => {
        frameRequests.push(method)
        return method === "getSession" && keyHeld ? session : null
      }
    })
    try {
      await runtime.connect()
      await expect(
        runtime.createGrant({ permissions, policy }, { reuseMatching: true })
      ).resolves.toEqual({
        account: grant.account,
        chainId: grant.chainId,
        createdAt: grant.createdAt,
        expiresAt: grant.expiresAt,
        // The chain's default: the account pays, up to 0.001 ETH a week.
        feeLimit: {
          amount: numberToHex(1_000_000_000_000_000n),
          period: "week"
        },
        permissionId: grant.permissionId,
        permissions: grant.permissions,
        rateLimit: { count: 1, intervalSec: 3_600 },
        spendingLimits: [{ amount: "unlimited", token: "native" }],
        version: "1"
      })
      expect(frameRequests).toContain("getSession")
      expect(frameRequests).not.toContain("createSession")

      // Once the frame no longer holds the key, the grant is forgotten and
      // the request asks the frame for a new one.
      keyHeld = false
      frameRequests.length = 0
      await expect(
        runtime.createGrant({ permissions, policy }, { reuseMatching: true })
      ).rejects.toThrow(
        "Slice signer frame did not create a permission session."
      )
      expect(frameRequests).toContain("createSession")
      expect(
        readStoredSliceWalletGrant(storage, chain.id, grant.account)
      ).toBeNull()
    } finally {
      runtime.destroy()
    }
  })

  test("asks for a key with a fresh start, never a stored policy's first one", async () => {
    const { credential, permissions, policy } = await storeGrant("0")
    const now = Math.floor(Date.now() / 1_000)
    let asked: number | undefined
    const runtime = createGrantRuntime({
      credential,
      fetch: Object.assign(
        async () => {
          throw new Error("Asking for a key reads no chain.")
        },
        { preconnect: () => {} }
      ),
      frame: async (method, params) => {
        if (method === "createSession") asked = params?.policy?.validAfter
        return null
      }
    })
    try {
      await runtime.connect()
      await expect(
        runtime.createGrant({
          permissions,
          policy: { ...policy, validAfter: now - 3 * 86_400 }
        })
      ).rejects.toThrow(
        "Slice signer frame did not create a permission session."
      )
      expect(asked).toBeGreaterThanOrEqual(now - 300)
      expect(asked).toBeLessThanOrEqual(Math.floor(Date.now() / 1_000) - 300)
    } finally {
      runtime.destroy()
    }
  })

  test("revokes a grant never used by deleting its key, with no operation", async () => {
    // Approved at install nonce 0, which the account still holds: unused.
    const { credential, grant } = await storeGrant("0")
    const frameRequests: string[] = []
    const bundlerRequests: string[] = []
    let frameFails = true
    const multicall = chain.contracts?.multicall3?.address
    if (multicall === undefined)
      throw new Error("Anvil's Multicall3 is missing.")
    const answer = async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = input instanceof Request ? input.url : input.toString()
      const body = JSON.parse(String(init?.body)) as {
        id: number
        method: string
        params?: readonly { data: Hex; to: Address }[]
      }
      const result = (value: Hex) =>
        Response.json({ id: body.id, jsonrpc: "2.0", result: value })
      if (url === bundlerUrl) {
        bundlerRequests.push(body.method)
        throw new Error(`Unexpected bundler request: ${body.method}`)
      }
      if (body.method === "eth_getCode") return result("0x01")
      const call = body.params?.[0]
      if (
        body.method !== "eth_call" ||
        call?.to.toLowerCase() !== multicall.toLowerCase()
      )
        throw new Error(`Unexpected RPC request: ${body.method}`)
      // Install nonce 0, and none of the grant's modules installed.
      const { args } = decodeFunctionData({
        abi: multicall3Abi,
        data: call.data
      })
      return result(
        encodeFunctionResult({
          abi: multicall3Abi,
          functionName: "aggregate3",
          result: (args[0] as readonly { callData: Hex }[]).map(
            ({ callData }) => ({
              returnData:
                decodeFunctionData({ abi: kernelAccountAbi, data: callData })
                  .functionName === "nonce"
                  ? encodeAbiParameters([{ type: "uint256" }], [0n])
                  : encodeAbiParameters([{ type: "bool" }], [false]),
              success: true
            })
          )
        })
      )
    }
    const runtime = createGrantRuntime({
      credential,
      fetch: Object.assign(answer, { preconnect: () => {} }),
      frame: async (method) => {
        frameRequests.push(method)
        if (
          frameFails &&
          (method === "clearSession" || method === "discardSession")
        )
          throw new Error("signer frame unavailable")
        return null
      }
    })
    try {
      await runtime.connect()
      // Deleting its key is the whole revocation: while the frame can't, the
      // grant stays for a retry.
      await expect(runtime.revokeGrant()).rejects.toThrow(
        "Wallet signer frame cleanup failed."
      )
      expect(
        readStoredSliceWalletGrant(storage, chain.id, grant.account)
      ).toEqual(grant)

      frameFails = false
      frameRequests.length = 0
      await expect(runtime.revokeGrant()).resolves.toBeUndefined()
      expect(frameRequests).toEqual(["clearSession", "discardSession"])
      expect(
        readStoredSliceWalletGrant(storage, chain.id, grant.account)
      ).toBeNull()
      expect(bundlerRequests).toEqual([])
    } finally {
      runtime.destroy()
    }
  })
})

describe("store-management offers at runtime", () => {
  const chain = getSliceWalletChainPolicy(31337).chain
  const rpcUrl = "https://rpc.example/anvil"
  const bundlerUrl = "https://bundler.example/anvil"
  const calls = [
    { data: "0x1234", to: "0x0000000000000000000000000000000000008128" }
  ] as const

  test("offers the frame's pending key with that operation alone, and returns its authorization with nothing sent", async () => {
    const seed = { ...storedAccount(account), accountAddress: account }
    const derived = await deriveSliceWalletRegistryAccountAddress({
      client: createPublicClient({
        chain,
        transport: custom({
          request: async () => {
            throw new Error("Unexpected RPC")
          }
        })
      }),
      credential: seed
    })
    const wallet = derived.address
    const policy = createSliceStoreManagementPolicyDescriptor({
      account: wallet,
      chainId: chain.id,
      expiresAt: 1_800_003_600,
      startsAt: 1_800_000_000
    })
    const publicKey = `0x04${"44".repeat(64)}` as const
    const signerId = getSliceWalletP256SignerId(publicKey)
    const management = {
      account: wallet,
      chainId: chain.id,
      coSignerAddress: `0x${"55".repeat(20)}`,
      expiresAt: 1_800_003_600,
      grantKind: "management",
      permissionId: getWalletPermissionId(policy, signerId),
      policy,
      publicKey,
      signerId
    } satisfies SliceWalletFrameSession
    const authorization = {
      accountIndex: 0,
      appOrigin: "https://dapp.example",
      enableNonce: "0",
      enableSignature: `0x${"55".repeat(65)}`,
      executionGrant: {
        expiresAt: management.expiresAt,
        nonce: `0x${"66".repeat(32)}`,
        scopes: ["store_management"],
        signerProof: `0x${"77".repeat(64)}`
      },
      rootCredential: { credentialIdHash, publicKey: rootPublicKey },
      session: management
    } satisfies SliceWalletPermissionAuthorization

    // The chain and bundler as far as preparing a root operation needs.
    const bundlerRequests: string[] = []
    const answer = async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = input instanceof Request ? input.url : input.toString()
      const body = JSON.parse(String(init?.body)) as {
        id: number
        method: string
        params?: readonly { data: Hex; to: Address }[]
      }
      const result = (value: SliceWalletProtocolValue) =>
        Response.json({ id: body.id, jsonrpc: "2.0", result: value })
      if (url === bundlerUrl) {
        bundlerRequests.push(body.method)
        if (body.method === "eth_estimateUserOperationGas")
          return result({
            callGasLimit: "0x10000",
            preVerificationGas: "0x10000",
            verificationGasLimit: "0x10000"
          })
        throw new Error(`Unexpected bundler request: ${body.method}`)
      }
      switch (body.method) {
        case "eth_chainId":
          return result(numberToHex(chain.id))
        case "eth_getCode":
          return result("0x01")
        case "eth_maxPriorityFeePerGas":
          return result("0x1")
        case "eth_getBlockByNumber":
          return result({ baseFeePerGas: "0x1", number: "0x10" })
        case "eth_call": {
          // EntryPoint getNonce(sender, key): the key's first operation.
          const { args } = decodeFunctionData({
            abi: iEntryPointAbi,
            data: body.params?.[0]?.data ?? "0x"
          })
          return result(numberToHex((args[1] as bigint) << 64n, { size: 32 }))
        }
      }
      throw new Error(`Unexpected RPC request: ${body.method}`)
    }

    // Slice ID's side of each root dialog: it enables an offered key, and
    // refuses an operation that offers none.
    const rootRequests: ReturnType<
      typeof parseSliceWalletCeremonyRootSignRequest
    >[] = []
    const take: SliceWalletRootSurfaceCache["take"] = async () => {
      const ports = new MessageChannel()
      const nonce = `0x${"78".repeat(32)}` as const
      ports.port2.addEventListener(
        "message",
        (event: MessageEvent<SliceWalletProtocolValue>) => {
          const request = parseSliceWalletCeremonyRootSignRequest(event.data)
          rootRequests.push(request)
          ports.port2.postMessage(
            request.managementOffer === undefined
              ? {
                  code: "user_rejected",
                  message: "Rejected.",
                  nonce,
                  type: "slice-wallet:ceremony-error",
                  version: 1
                }
              : ({
                  authorization,
                  nonce,
                  type: "slice-wallet:ceremony-authorization",
                  version: 1
                } as SliceWalletProtocolValue)
          )
        }
      )
      ports.port2.start()
      let closed = false
      return {
        nonce,
        port: ports.port1,
        surface: {
          close: () => {
            closed = true
          },
          get closed() {
            return closed
          },
          postMessage: () => undefined,
          reveal: () => undefined,
          source: Object.create(null) as WindowProxy
        }
      }
    }
    const runtime = createSliceWalletProviderRuntime(
      {
        ...config,
        ceremonyMode: "iframe",
        chains: [{ bundlerUrl, chain, rpcUrl }],
        defaultChainId: chain.id,
        fetch: Object.assign(answer, { preconnect: () => {} }),
        window: Object.assign(Object.create(null) as Window, {
          crypto: globalThis.crypto,
          isSecureContext: true,
          location: {
            hostname: "dapp.example",
            href: "https://dapp.example",
            origin: "https://dapp.example",
            protocol: "https:"
          },
          navigator: { userAgent: "Mozilla/5.0 Chrome/140.0 Safari/537.36" }
        })
      },
      {
        acquireFrame: async () => ({
          destroy: () => undefined,
          request: async () => null
        }),
        connectAccount: async () => ({
          ...seed,
          accountAddress: wallet,
          networkFees: null
        }),
        createRootSurface: () => ({
          destroy: () => undefined,
          take,
          warm: () => undefined
        })
      }
    )
    try {
      await runtime.connect()
      // Nothing is sent: nothing is reported as sent.
      const onSubmitted = mock(() => undefined)
      await expect(
        runtime.sendCallsOrAuthorizeManagement(
          calls,
          chain.id,
          management,
          onSubmitted
        )
      ).resolves.toEqual({ authorization })
      expect(onSubmitted).not.toHaveBeenCalled()
      expect(rootRequests).toHaveLength(1)
      expect(rootRequests[0]?.managementOffer).toEqual({
        signerId: management.signerId
      })
      expect(bundlerRequests).not.toContain("eth_sendUserOperation")

      // The offer went with that operation alone: the same calls sent again
      // without it offer nothing.
      await expect(
        runtime.sendCallsOrAuthorizeManagement(calls, chain.id)
      ).rejects.toMatchObject({ code: 4001 })
      expect(rootRequests).toHaveLength(2)
      expect(rootRequests[1]?.managementOffer).toBeUndefined()
      expect(rootRequests[1]?.request).toMatchObject({
        purpose: "user_operation",
        userOperation: {
          callData:
            rootRequests[0]?.request.purpose === "user_operation"
              ? rootRequests[0].request.userOperation.callData
              : "0x"
        }
      })
      expect(bundlerRequests).not.toContain("eth_sendUserOperation")
    } finally {
      runtime.destroy()
    }
  })
})
