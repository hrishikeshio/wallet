import { beforeEach, describe, expect, mock, test } from "bun:test"
import {
  type Address,
  createPublicClient,
  custom,
  decodeFunctionData,
  encodeAbiParameters,
  encodeFunctionResult,
  type Hex,
  keccak256,
  multicall3Abi,
  numberToHex,
  RpcRequestError
} from "viem"
import {
  entryPoint09Address,
  getUserOperationHash
} from "viem/account-abstraction"
import { base, optimism } from "viem/chains"
import { readSliceWalletDeviceState } from "../deviceApproval"
import {
  buildRecoveryPermissionInitConfig,
  createSliceWalletRecoveryKeyGuardians,
  deserializeWalletPolicyDescriptor,
  getSliceWalletChainPolicy,
  getSliceWalletP256SignerId,
  getWalletPermissionId,
  serializeWalletPolicyDescriptor
} from "../protocol/index"
import {
  decodeKernelNonce,
  kernelAccountAbi,
  kernelEntryPointNonceAbi
} from "../protocol/kernel"
import { createDeviceChain } from "../test/deviceChain"
import type {
  SliceWalletCeremonyBroker,
  SliceWalletGenericPermission,
  SliceWalletRegistryCredential,
  SliceWalletRootSurfaceCache
} from "../types"
import type {
  SliceWalletProviderConfig,
  StoredGenericGrant,
  StoredGenericGrantInstallation,
  StoredGenericGrantInstallationUserOperation,
  StoredGenericGrantRotation
} from "../types/providerInternal"
import {
  assertSliceWalletDeployedCredentialIdentity,
  assertSliceWalletRegistryAccountIdentity,
  deriveSliceWalletRegistryAccountAddress
} from "./accountIdentity"
import {
  parseSliceWalletGrantPermissions,
  toSliceWalletGenericPermissions
} from "./protocol"
import {
  broadcastSliceWalletGenericGrantInstallation,
  createSliceWalletProviderRuntime,
  executeSliceWalletGenericGrantReplacement,
  getSliceWalletGenericGrantInstallationAction,
  getSliceWalletPendingGrantPermissions,
  isSliceWalletDefiniteBundlerRejection,
  resumeSliceWalletGenericGrantReplacement,
  submitSliceWalletGenericGrantInstallation
} from "./runtime"
import {
  deserializeStoredGenericGrantInstallationUserOperation,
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
const installationEntryPoint = entryPoint09Address.toLowerCase() as Address
const installationUserOperation = {
  callData: "0x1234",
  callGasLimit: "0x1",
  maxFeePerGas: "0x2",
  maxPriorityFeePerGas: "0x1",
  nonce: "0x1",
  paymaster: secondAccount,
  paymasterData: "0xabcd",
  paymasterPostOpGasLimit: "0x1",
  paymasterVerificationGasLimit: "0x1",
  preVerificationGas: "0x1",
  sender: account,
  signature: "0x5678",
  verificationGasLimit: "0x1"
} satisfies StoredGenericGrantInstallationUserOperation
const userOperationHash = getUserOperationHash({
  chainId: base.id,
  entryPointAddress: installationEntryPoint,
  entryPointVersion: "0.9",
  userOperation: deserializeStoredGenericGrantInstallationUserOperation(
    installationUserOperation
  )
})
const credentialIdHash = `0x${"22".repeat(32)}` as const
const rootPublicKey = `0x04${"33".repeat(64)}` as const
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
        valueLimit: 1n
      }
    ],
    chainId: base.id,
    grantKind: "generic",
    rateLimit: { count: 1, intervalSec: 3600 },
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
          maximumValue: "0x1",
          recipient: secondAccount,
          template: "native-transfer"
        },
        policies: [
          {
            data: { count: 1, intervalSec: 3600 },
            type: "rate-limit"
          }
        ],
        type: "slice-call"
      }
    ],
    policy: serializeWalletPolicyDescriptor(policy),
    publicKey,
    signerId
  }
}

const createRotation = (
  phase: Exclude<
    StoredGenericGrantRotation["phase"],
    "submitted" | "transport-pending"
  > = "prepared"
): StoredGenericGrantRotation => ({
  phase,
  predecessor: createRotationGrant(`0x04${"55".repeat(64)}`),
  rebroadcastAttempts: 0,
  replacement: createRotationGrant(`0x04${"66".repeat(64)}`),
  version: 1
})

const createInstallation = (
  userOperation: StoredGenericGrantInstallationUserOperation
): StoredGenericGrantInstallation => ({
  callDataHash: keccak256(userOperation.callData),
  entryPoint: installationEntryPoint,
  nonce: userOperation.nonce,
  sender: account,
  userOperation,
  userOperationHash: getUserOperationHash({
    chainId: base.id,
    entryPointAddress: installationEntryPoint,
    entryPointVersion: "0.9",
    userOperation:
      deserializeStoredGenericGrantInstallationUserOperation(userOperation)
  })
})

const installation = createInstallation(installationUserOperation)

type SubmittedRotation = Extract<
  StoredGenericGrantRotation,
  { phase: "submitted" | "transport-pending" }
>

const createSubmittedRotation = (
  phase: "submitted" | "transport-pending" = "submitted"
): SubmittedRotation => ({
  ...createRotation(),
  phase,
  installation
})

const updateRotationPhase = (
  rotation: StoredGenericGrantRotation,
  phase: StoredGenericGrantRotation["phase"],
  nextInstallation:
    | StoredGenericGrantRotation["installation"]
    | null
    | undefined = rotation.installation
): StoredGenericGrantRotation => {
  const { installation: _installation, ...rest } = rotation
  const base = {
    predecessor: rest.predecessor,
    rebroadcastAttempts: phase === "prepared" ? 0 : rest.rebroadcastAttempts,
    replacement: rest.replacement,
    version: 1 as const
  }
  if (phase === "prepared") return { ...base, phase }
  if (phase === "submitted" || phase === "transport-pending") {
    if (nextInstallation === null || nextInstallation === undefined) {
      throw new Error("Test transport phase requires installation identity.")
    }
    return { ...base, installation: nextInstallation, phase }
  }
  return {
    ...base,
    ...(nextInstallation === null || nextInstallation === undefined
      ? {}
      : { installation: nextInstallation }),
    phase
  }
}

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

const createTerminalBundlerRejection = (message: string) =>
  new RpcRequestError({
    body: {
      id: 1,
      jsonrpc: "2.0",
      method: "eth_sendUserOperation",
      params: []
    },
    error: { code: -32500, message },
    url: "https://bundler.example/base"
  })

const createBundlerRpcError = (
  code: number,
  message: string,
  url = "https://bundler.example/base"
) =>
  new RpcRequestError({
    body: {
      id: 1,
      jsonrpc: "2.0",
      method: "eth_sendUserOperation",
      params: []
    },
    error: { code, message },
    url
  })

const recoverFromDefiniteReplayRejection = async (
  freshInstallation: StoredGenericGrantInstallation
) => {
  let journal = persistRotation(createSubmittedRotation())
  if (journal.installation === undefined) {
    throw new Error("Missing persisted replay fixture.")
  }
  const originalInstallation = journal.installation
  const rejection = createTerminalBundlerRejection(
    "persisted operation is no longer valid"
  )
  await expect(
    broadcastSliceWalletGenericGrantInstallation({
      installation: originalInstallation,
      isDefiniteTransportRejection: isSliceWalletDefiniteBundlerRejection,
      resetRejected: () => {
        journal = persistRotation(
          updateRotationPhase(journal, "prepared", null)
        )
        return journal
      },
      transport: async () => {
        throw rejection
      }
    })
  ).rejects.toBe(rejection)
  const resetJournal = readStoredSliceWalletGrantRotation(
    storage,
    base.id,
    account,
    1_800_000_001
  )
  if (resetJournal === null) {
    throw new Error("Rejected replay reset was not persisted.")
  }
  journal = resetJournal
  expect(resetJournal.phase).toBe("prepared")
  expect(resetJournal.installation).toBeUndefined()

  let prepareCount = 0
  let transportCount = 0
  const submitted = await submitSliceWalletGenericGrantInstallation({
    initialRotation: journal,
    isDefiniteTransportRejection: isSliceWalletDefiniteBundlerRejection,
    prepare: async () => {
      prepareCount += 1
      return "prepared"
    },
    setPhase: async (rotation, phase, nextInstallation) => {
      journal = persistRotation(
        updateRotationPhase(rotation, phase, nextInstallation)
      )
      return journal
    },
    sign: async () => freshInstallation,
    transport: async (candidate) => {
      transportCount += 1
      expect(candidate).toEqual(freshInstallation)
      return candidate.userOperationHash
    }
  })
  return {
    journal,
    originalInstallation,
    prepareCount,
    submitted: submitted.rotation,
    transportCount
  }
}

describe("generic grant replacement ordering", () => {
  test("keeps ambiguous JSON-RPC submission failures reconcilable", () => {
    expect(
      isSliceWalletDefiniteBundlerRejection(
        createBundlerRpcError(-32603, "Internal error")
      )
    ).toBe(false)
    expect(
      isSliceWalletDefiniteBundlerRejection(
        createBundlerRpcError(-32500, "User operation is already known")
      )
    ).toBe(false)
    expect(
      isSliceWalletDefiniteBundlerRejection(
        createBundlerRpcError(-32500, "AA24 signature error")
      )
    ).toBe(true)
    expect(
      isSliceWalletDefiniteBundlerRejection(
        createBundlerRpcError(
          -32500,
          "AA24 signature error",
          "https://mempool.example/rpc"
        )
      )
    ).toBe(true)
  })

  test("installs and verifies before disabling, then commits last", async () => {
    const events: string[] = []

    const result = await executeSliceWalletGenericGrantReplacement({
      authorize: async () => {
        events.push("authorize")
        return "authorization"
      },
      commit: async (authorization) => {
        events.push(`commit:${authorization}`)
        return "complete"
      },
      disablePredecessor: async () => {
        events.push("disable")
      },
      discardPending: async () => {
        events.push("discard")
      },
      installReplacement: async () => {
        events.push("install")
      },
      persistPrepared: async (authorization) => {
        events.push(`persist:${authorization}`)
      },
      verifyReplacement: async () => {
        events.push("verify")
      }
    })

    expect(result).toBe("complete")
    expect(events).toEqual([
      "authorize",
      "persist:authorization",
      "install",
      "verify",
      "disable",
      "commit:authorization"
    ])
  })

  test("keeps both validations and the replacement key retryable when predecessor disablement fails", async () => {
    const events: string[] = []
    const failure = new Error("predecessor disablement failed")

    await expect(
      executeSliceWalletGenericGrantReplacement({
        authorize: async () => {
          events.push("authorize")
          return "authorization"
        },
        commit: async () => {
          events.push("commit")
        },
        disablePredecessor: async () => {
          events.push("disable")
          throw failure
        },
        discardPending: async () => {
          events.push("discard")
        },
        installReplacement: async () => {
          events.push("install")
        },
        persistPrepared: async () => {
          events.push("persist")
        },
        verifyReplacement: async () => {
          events.push("verify")
        }
      })
    ).rejects.toBe(failure)
    expect(events).toEqual([
      "authorize",
      "persist",
      "install",
      "verify",
      "disable"
    ])
  })

  test("discards a replacement when its journal is rejected before submission", async () => {
    const events: string[] = []
    const failure = new Error("rotation storage rejected")

    await expect(
      executeSliceWalletGenericGrantReplacement({
        authorize: async () => {
          events.push("authorize")
          return "authorization"
        },
        commit: async () => {
          events.push("commit")
        },
        disablePredecessor: async () => {
          events.push("disable")
        },
        discardPending: async () => {
          events.push("discard")
        },
        installReplacement: async () => {
          events.push("install")
        },
        persistPrepared: async () => {
          events.push("persist")
          throw failure
        },
        verifyReplacement: async () => {
          events.push("verify")
        }
      })
    ).rejects.toBe(failure)
    expect(events).toEqual(["authorize", "persist", "discard"])
  })

  test("retries once after root passkey signing is cancelled before transport", async () => {
    const cancellation = new Error("passkey cancelled")
    let journal = createRotation()
    let prepareCount = 0
    let signCount = 0
    let transportCount = 0
    const submit = () =>
      submitSliceWalletGenericGrantInstallation({
        initialRotation: journal,
        isDefiniteTransportRejection: () => false,
        prepare: async () => {
          prepareCount += 1
          return "prepared"
        },
        setPhase: async (rotation, phase, nextInstallation) => {
          journal = updateRotationPhase(rotation, phase, nextInstallation)
          return journal
        },
        sign: async () => {
          signCount += 1
          if (signCount === 1) throw cancellation
          return installation
        },
        transport: async () => {
          transportCount += 1
          return userOperationHash
        }
      })

    await expect(submit()).rejects.toBe(cancellation)
    expect(journal.phase).toBe("prepared")
    expect({ prepareCount, signCount, transportCount }).toEqual({
      prepareCount: 1,
      signCount: 1,
      transportCount: 0
    })

    await expect(submit()).resolves.toMatchObject({
      rotation: { phase: "submitted" }
    })
    expect({ prepareCount, signCount, transportCount }).toEqual({
      prepareCount: 2,
      signCount: 2,
      transportCount: 1
    })
  })

  test("retries once after preparation or estimation fails before signing", async () => {
    const estimationFailure = new Error("gas estimation failed")
    let journal = createRotation()
    let prepareCount = 0
    let signCount = 0
    let transportCount = 0
    const submit = () =>
      submitSliceWalletGenericGrantInstallation({
        initialRotation: journal,
        isDefiniteTransportRejection: () => false,
        prepare: async () => {
          prepareCount += 1
          if (prepareCount === 1) throw estimationFailure
          return "prepared"
        },
        setPhase: async (rotation, phase, nextInstallation) => {
          journal = updateRotationPhase(rotation, phase, nextInstallation)
          return journal
        },
        sign: async () => {
          signCount += 1
          return installation
        },
        transport: async () => {
          transportCount += 1
          return userOperationHash
        }
      })

    await expect(submit()).rejects.toBe(estimationFailure)
    expect(journal.phase).toBe("prepared")
    expect({ prepareCount, signCount, transportCount }).toEqual({
      prepareCount: 1,
      signCount: 0,
      transportCount: 0
    })

    await expect(submit()).resolves.toMatchObject({
      rotation: { phase: "submitted" }
    })
    expect({ prepareCount, signCount, transportCount }).toEqual({
      prepareCount: 2,
      signCount: 1,
      transportCount: 1
    })
  })

  test("retries once after the pre-transport journal write is rejected", async () => {
    const persistenceRejection = new Error("journal write rejected")
    let journal = createRotation()
    let journalWriteCount = 0
    let transportCount = 0
    const submit = () =>
      submitSliceWalletGenericGrantInstallation({
        initialRotation: journal,
        isDefiniteTransportRejection: () => false,
        prepare: async () => "prepared",
        setPhase: async (rotation, phase, nextInstallation) => {
          journalWriteCount += 1
          if (journalWriteCount === 1) throw persistenceRejection
          journal = updateRotationPhase(rotation, phase, nextInstallation)
          return journal
        },
        sign: async () => installation,
        transport: async () => {
          transportCount += 1
          return userOperationHash
        }
      })

    await expect(submit()).rejects.toBe(persistenceRejection)
    expect(journal.phase).toBe("prepared")
    expect(transportCount).toBe(0)

    await expect(submit()).resolves.toMatchObject({
      rotation: { phase: "submitted" }
    })
    expect(journalWriteCount).toBe(4)
    expect(transportCount).toBe(1)
  })

  test("restores prepared state after a definite bundler rejection", async () => {
    const rejection = new Error("bundler rejected operation")
    let journal = createRotation()
    let transportCount = 0
    const submit = () =>
      submitSliceWalletGenericGrantInstallation({
        initialRotation: journal,
        isDefiniteTransportRejection: (error) => error === rejection,
        prepare: async () => "prepared",
        setPhase: async (rotation, phase, nextInstallation) => {
          journal = updateRotationPhase(rotation, phase, nextInstallation)
          return journal
        },
        sign: async () => installation,
        transport: async () => {
          transportCount += 1
          if (transportCount === 1) throw rejection
          return userOperationHash
        }
      })

    await expect(submit()).rejects.toBe(rejection)
    expect(journal).toMatchObject({ phase: "prepared" })
    expect(journal.installation).toBeUndefined()
    expect(transportCount).toBe(1)

    await expect(submit()).resolves.toMatchObject({
      rotation: { phase: "submitted" }
    })
    expect(transportCount).toBe(2)
  })

  test("records the hash before transport and never duplicates an ambiguous submission", async () => {
    const events: string[] = []
    const responseLoss = new Error("response lost")
    let journal = createRotation()
    let transportCount = 0

    await expect(
      submitSliceWalletGenericGrantInstallation({
        initialRotation: journal,
        isDefiniteTransportRejection: () => false,
        prepare: async () => {
          events.push("prepare")
          return "prepared"
        },
        setPhase: async (rotation, phase, nextInstallation) => {
          journal = updateRotationPhase(rotation, phase, nextInstallation)
          events.push(`phase:${phase}`)
          return journal
        },
        sign: async () => {
          events.push("sign")
          return installation
        },
        transport: async () => {
          transportCount += 1
          events.push("transport")
          throw responseLoss
        }
      })
    ).rejects.toBe(responseLoss)

    expect(events).toEqual([
      "prepare",
      "sign",
      "phase:transport-pending",
      "transport"
    ])
    expect(journal).toMatchObject({
      installation: { userOperationHash },
      phase: "transport-pending"
    })
    expect(
      getSliceWalletGenericGrantInstallationAction({
        currentNonce: null,
        installed: false,
        receipt: null,
        rotation: journal
      })
    ).toBe("wait")
    expect(transportCount).toBe(1)

    const finalized = await resumeSliceWalletGenericGrantReplacement({
      clearJournal: async () => {
        events.push("clear")
      },
      disablePredecessor: async () => {
        events.push("disable")
      },
      ensureFrameCommitted: async () => {
        events.push("frame")
      },
      ensureInstalled: async (rotation) => {
        expect(
          getSliceWalletGenericGrantInstallationAction({
            currentNonce: null,
            installed: true,
            receipt: null,
            rotation
          })
        ).toBe("installed")
        return updateRotationPhase(rotation, "installed")
      },
      initialRotation: journal,
      persistActiveGrant: async () => {
        events.push("active")
      },
      setPhase: async (rotation, phase) => {
        journal = updateRotationPhase(rotation, phase)
        events.push(`phase:${phase}`)
        return journal
      },
      verifyFinalized: async () => {
        events.push("verify")
      }
    })
    expect(finalized.phase).toBe("active-grant-committed")
    expect(transportCount).toBe(1)
    expect(events.slice(4)).toEqual([
      "disable",
      "phase:predecessor-disabled",
      "frame",
      "phase:frame-committed",
      "active",
      "phase:active-grant-committed",
      "verify",
      "clear"
    ])
  })

  test("reloads a transport-pending journal and broadcasts its exact stored operation", async () => {
    const crashed = createSubmittedRotation("transport-pending")
    expect(writeStoredSliceWalletGrantRotation(storage, crashed)).toBe(true)

    const reloaded = readStoredSliceWalletGrantRotation(
      storage,
      base.id,
      account,
      1_800_000_001
    )
    if (reloaded?.installation === undefined) {
      throw new Error("Missing replayable installation fixture.")
    }
    expect(
      getSliceWalletGenericGrantInstallationAction({
        currentNonce: 1n,
        installed: false,
        receipt: null,
        rotation: reloaded
      })
    ).toBe("rebroadcast")

    let transported: StoredGenericGrantRotation["installation"] | undefined
    await broadcastSliceWalletGenericGrantInstallation({
      installation: reloaded.installation,
      isDefiniteTransportRejection: () => false,
      resetRejected: () => reloaded,
      transport: async (candidate) => {
        transported = candidate
        return candidate.userOperationHash
      }
    })
    expect(transported).toEqual(reloaded.installation)
    expect(
      getUserOperationHash({
        chainId: base.id,
        entryPointAddress: reloaded.installation.entryPoint,
        entryPointVersion: "0.9",
        userOperation: deserializeStoredGenericGrantInstallationUserOperation(
          reloaded.installation.userOperation
        )
      })
    ).toBe(reloaded.installation.userOperationHash)

    const submitted = updateRotationPhase(reloaded, "submitted")
    expect(writeStoredSliceWalletGrantRotation(storage, submitted)).toBe(true)
    expect(
      readStoredSliceWalletGrantRotation(
        storage,
        base.id,
        account,
        1_800_000_001
      )
    ).toMatchObject({
      installation: { userOperationHash },
      phase: "submitted"
    })
  })

  test("re-broadcasts an accepted-then-dropped operation without preparing a variant", async () => {
    let dropped = createRotation()
    let prepareCount = 0
    const transportedOperations: string[] = []
    await submitSliceWalletGenericGrantInstallation({
      initialRotation: dropped,
      isDefiniteTransportRejection: () => false,
      prepare: async () => {
        prepareCount += 1
        return "prepared"
      },
      setPhase: async (rotation, phase, nextInstallation) => {
        dropped = updateRotationPhase(rotation, phase, nextInstallation)
        return dropped
      },
      sign: async () => installation,
      transport: async (candidate) => {
        transportedOperations.push(JSON.stringify(candidate.userOperation))
        return candidate.userOperationHash
      }
    })
    expect(
      getSliceWalletGenericGrantInstallationAction({
        currentNonce: 1n,
        installed: false,
        receipt: null,
        rotation: dropped
      })
    ).toBe("rebroadcast")
    if (dropped.installation === undefined) {
      throw new Error("Missing dropped installation fixture.")
    }
    await broadcastSliceWalletGenericGrantInstallation({
      installation: dropped.installation,
      isDefiniteTransportRejection: () => false,
      resetRejected: () => dropped,
      transport: async (candidate) => {
        transportedOperations.push(JSON.stringify(candidate.userOperation))
        return candidate.userOperationHash
      }
    })

    expect(prepareCount).toBe(1)
    expect(transportedOperations).toHaveLength(2)
    expect(new Set(transportedOperations).size).toBe(1)
    expect(dropped.installation.userOperationHash).toBe(userOperationHash)
  })

  test("replaces a terminally rejected persisted paymaster envelope", async () => {
    const freshInstallation = createInstallation({
      ...installationUserOperation,
      paymasterData: "0xdcba"
    })
    const result = await recoverFromDefiniteReplayRejection(freshInstallation)

    expect(result.originalInstallation.userOperation.paymasterData).toBe(
      "0xabcd"
    )
    expect(result.journal).toMatchObject({
      installation: {
        userOperation: { paymasterData: "0xdcba" },
        userOperationHash: freshInstallation.userOperationHash
      },
      phase: "submitted"
    })
    expect(result.submitted).toEqual(result.journal)
    expect(result.prepareCount).toBe(1)
    expect(result.transportCount).toBe(1)
  })

  test("replaces a terminally rejected stale gas envelope", async () => {
    const freshInstallation = createInstallation({
      ...installationUserOperation,
      callGasLimit: "0x2",
      maxFeePerGas: "0x3"
    })
    const result = await recoverFromDefiniteReplayRejection(freshInstallation)

    expect(result.originalInstallation.userOperation).toMatchObject({
      callGasLimit: "0x1",
      maxFeePerGas: "0x2"
    })
    expect(result.journal).toMatchObject({
      installation: {
        userOperation: {
          callGasLimit: "0x2",
          maxFeePerGas: "0x3"
        },
        userOperationHash: freshInstallation.userOperationHash
      },
      phase: "submitted"
    })
    expect(result.prepareCount).toBe(1)
    expect(result.transportCount).toBe(1)
  })

  test("retains and replays the exact envelope after an ambiguous transport failure", async () => {
    const ambiguousFailure = new Error("response timed out")
    const journal = persistRotation(createSubmittedRotation())
    if (journal.installation === undefined) {
      throw new Error("Missing ambiguous replay fixture.")
    }
    let resetCount = 0
    await expect(
      broadcastSliceWalletGenericGrantInstallation({
        installation: journal.installation,
        isDefiniteTransportRejection: isSliceWalletDefiniteBundlerRejection,
        resetRejected: () => {
          resetCount += 1
          return updateRotationPhase(journal, "prepared", null)
        },
        transport: async () => {
          throw ambiguousFailure
        }
      })
    ).rejects.toBe(ambiguousFailure)

    const retained = readStoredSliceWalletGrantRotation(
      storage,
      base.id,
      account,
      1_800_000_001
    )
    expect(resetCount).toBe(0)
    expect(retained).toEqual(journal)
    if (retained?.installation === undefined) {
      throw new Error("Ambiguous replay envelope was not retained.")
    }
    let replayedHash: Hex | undefined
    await broadcastSliceWalletGenericGrantInstallation({
      installation: retained.installation,
      isDefiniteTransportRejection: isSliceWalletDefiniteBundlerRejection,
      resetRejected: () => updateRotationPhase(retained, "prepared", null),
      transport: async (candidate) => {
        replayedHash = candidate.userOperationHash
        return candidate.userOperationHash
      }
    })
    expect(replayedHash).toBe(journal.installation.userOperationHash)
  })

  test("eventually resets repeated ambiguous rebroadcast rejections", async () => {
    const rejection = createBundlerRpcError(
      -32602,
      "invalid user operation signature"
    )
    let journal = persistRotation(createSubmittedRotation("transport-pending"))
    let resetCount = 0

    for (let attempt = 1; attempt <= 3; attempt += 1) {
      expect(
        getSliceWalletGenericGrantInstallationAction({
          currentNonce: 1n,
          installed: false,
          receipt: null,
          rotation: journal
        })
      ).toBe("rebroadcast")
      journal = persistRotation({
        ...journal,
        rebroadcastAttempts: attempt
      })
      const replayInstallation = journal.installation
      if (replayInstallation === undefined) {
        throw new Error("Missing bounded replay fixture.")
      }
      await expect(
        broadcastSliceWalletGenericGrantInstallation({
          installation: replayInstallation,
          isDefiniteTransportRejection: isSliceWalletDefiniteBundlerRejection,
          ...(attempt === 3
            ? {
                resetAmbiguous: () => {
                  resetCount += 1
                  journal = persistRotation(
                    updateRotationPhase(journal, "prepared", null)
                  )
                  return journal
                }
              }
            : {}),
          resetRejected: () => {
            return updateRotationPhase(journal, "prepared", null)
          },
          transport: async () => {
            throw rejection
          }
        })
      ).rejects.toBe(rejection)
    }

    expect(resetCount).toBe(1)
    expect(journal).toMatchObject({
      phase: "prepared",
      rebroadcastAttempts: 0
    })
    expect(journal.installation).toBeUndefined()
  })

  test("reports a pending replacement in the dapp's original permission order", () => {
    const rotation = createRotation()
    const requestedOrder = [
      {
        data: {
          maximumAmount: "0x2" as const,
          recipient: account,
          template: "erc20-transfer" as const,
          token: secondAccount
        },
        policies: rotation.replacement.permissions[0]?.policies ?? [],
        type: "slice-call" as const
      },
      ...rotation.replacement.permissions
    ] satisfies readonly SliceWalletGenericPermission[]
    const parsed = parseSliceWalletGrantPermissions({
      account: rotation.replacement.account,
      chainId: rotation.replacement.chainId,
      now: rotation.replacement.createdAt,
      params: [
        {
          expiry: rotation.replacement.expiresAt,
          permissions: requestedOrder
        }
      ]
    })
    const withRequestedPolicy = (grant: StoredGenericGrant) => ({
      ...grant,
      permissionId: getWalletPermissionId(parsed.policy, grant.signerId),
      permissions: parsed.permissions,
      policy: serializeWalletPolicyDescriptor(parsed.policy)
    })
    const requestedRotation = {
      ...rotation,
      predecessor: withRequestedPolicy(rotation.predecessor),
      replacement: withRequestedPolicy(rotation.replacement)
    }
    const persistedRotation = persistRotation(requestedRotation)
    const replacement = persistedRotation.replacement
    const pending = {
      account: replacement.account,
      chainId: replacement.chainId,
      expiresAt: replacement.expiresAt,
      grantKind: "generic" as const,
      permissionId: replacement.permissionId,
      policy: deserializeWalletPolicyDescriptor(replacement.policy),
      publicKey: replacement.publicKey,
      signerId: replacement.signerId
    }

    expect(toSliceWalletGenericPermissions(pending.policy)).not.toEqual(
      requestedOrder
    )
    expect(
      getSliceWalletPendingGrantPermissions({
        pending,
        rotation: persistedRotation
      })
    ).toEqual(requestedOrder)
  })

  test("preserves the replay envelope when a definite-rejection reset cannot persist", async () => {
    const rejection = createTerminalBundlerRejection("paymaster expired")
    const persistenceFailure = new Error("journal storage unavailable")
    const journal = persistRotation(createSubmittedRotation())
    if (journal.installation === undefined) {
      throw new Error("Missing reset-failure replay fixture.")
    }

    try {
      await broadcastSliceWalletGenericGrantInstallation({
        installation: journal.installation,
        isDefiniteTransportRejection: isSliceWalletDefiniteBundlerRejection,
        resetRejected: () => {
          throw persistenceFailure
        },
        transport: async () => {
          throw rejection
        }
      })
      throw new Error("Expected replay reset to fail.")
    } catch (error) {
      expect(error).toBeInstanceOf(AggregateError)
      expect((error as AggregateError).errors).toEqual([
        rejection,
        persistenceFailure
      ])
    }
    expect(
      readStoredSliceWalletGrantRotation(
        storage,
        base.id,
        account,
        1_800_000_001
      )
    ).toEqual(journal)
  })

  test("resets to prepared only after the recorded full nonce advances", () => {
    const pending = createSubmittedRotation("transport-pending")
    expect(
      getSliceWalletGenericGrantInstallationAction({
        currentNonce: 0n,
        installed: false,
        receipt: null,
        rotation: pending
      })
    ).toBe("wait")
    expect(
      getSliceWalletGenericGrantInstallationAction({
        currentNonce: 2n,
        installed: false,
        receipt: null,
        rotation: pending
      })
    ).toBe("retry")

    const prepared = updateRotationPhase(pending, "prepared", null)
    expect(prepared).toEqual({
      phase: "prepared",
      predecessor: pending.predecessor,
      rebroadcastAttempts: 0,
      replacement: pending.replacement,
      version: 1
    })
  })

  test("retries only after a reverted installation is definitive", async () => {
    const events: string[] = []
    const receiptFailure = new Error("installation reverted")
    const submitted = createSubmittedRotation()
    let attempt = 0
    expect(
      getSliceWalletGenericGrantInstallationAction({
        currentNonce: null,
        installed: false,
        receipt: { blockNumber: 10n, success: false },
        rotation: submitted
      })
    ).toBe("retry")
    const run = () =>
      resumeSliceWalletGenericGrantReplacement({
        clearJournal: async () => {
          events.push("clear")
        },
        disablePredecessor: async () => {
          events.push("disable")
        },
        ensureFrameCommitted: async () => {
          events.push("frame")
        },
        ensureInstalled: async (rotation) => {
          attempt += 1
          events.push(`install:${attempt}`)
          if (attempt === 1) throw receiptFailure
          return updateRotationPhase(rotation, "installed")
        },
        initialRotation: submitted,
        persistActiveGrant: async () => {
          events.push("active")
        },
        setPhase: async (rotation, phase) => {
          events.push(`phase:${phase}`)
          return updateRotationPhase(rotation, phase)
        },
        verifyFinalized: async () => {
          events.push("verify")
        }
      })

    await expect(run()).rejects.toBe(receiptFailure)
    expect(events).toEqual(["install:1"])
    await expect(run()).resolves.toMatchObject({
      phase: "active-grant-committed"
    })
    expect(events).toEqual([
      "install:1",
      "install:2",
      "disable",
      "phase:predecessor-disabled",
      "frame",
      "phase:frame-committed",
      "active",
      "phase:active-grant-committed",
      "verify",
      "clear"
    ])
  })

  test("retries a mined successful installation that is no longer enabled", () => {
    const submitted = createSubmittedRotation()
    expect(
      getSliceWalletGenericGrantInstallationAction({
        currentNonce: null,
        installed: false,
        receipt: { blockNumber: 10n, success: true },
        rotation: submitted
      })
    ).toBe("retry")
  })

  test("resumes finalization after active storage fails post-disablement", async () => {
    const events: string[] = []
    const storageFailure = new Error("active storage unavailable")
    let journal = createRotation("installed")
    let activeAttempts = 0
    const run = () =>
      resumeSliceWalletGenericGrantReplacement({
        clearJournal: async () => {
          events.push("clear")
        },
        disablePredecessor: async () => {
          events.push("disable")
        },
        ensureFrameCommitted: async () => {
          events.push("frame")
        },
        ensureInstalled: async (rotation) => rotation,
        initialRotation: journal,
        persistActiveGrant: async () => {
          activeAttempts += 1
          events.push(`active:${activeAttempts}`)
          if (activeAttempts === 1) throw storageFailure
        },
        setPhase: async (rotation, phase) => {
          journal = updateRotationPhase(rotation, phase)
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
  const alternateRootPublicKey = `0x04${"44".repeat(64)}` as const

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

    const held = createDeviceChain({
      account: credential.accountAddress,
      state: { deployed: true, root: credential.publicKey }
    })
    const state = await readSliceWalletDeviceState({
      account: credential.accountAddress,
      client: held.client,
      credential
    })
    expect(() =>
      assertSliceWalletDeployedCredentialIdentity({ credential, state })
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

    const recoveryGuardians = createSliceWalletRecoveryKeyGuardians(
      "0x0000000000000000000000000000000000000011"
    )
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
          recoveryGuardians: createSliceWalletRecoveryKeyGuardians(
            "0x0000000000000000000000000000000000000012"
          )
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

  test("rejects a deployed account whose passkey is neither its root nor a held device", async () => {
    const credential = await createCredential()
    const held = createDeviceChain({
      account: credential.accountAddress,
      state: { deployed: true, root: alternateRootPublicKey }
    })
    const state = await readSliceWalletDeviceState({
      account: credential.accountAddress,
      client: held.client,
      credential
    })
    expect(() =>
      assertSliceWalletDeployedCredentialIdentity({ credential, state })
    ).toThrow("does not match local metadata")
  })

  test.each(["device", "existing_account"] as const)(
    "accepts a %s passkey only while the chain holds its exact root or device key",
    async (registrationKind) => {
      const original = await createCredential()
      const credential = {
        ...original,
        publicKey: alternateRootPublicKey,
        registrationKind
      }
      const held = createDeviceChain({
        account: original.accountAddress,
        state: { deployed: true, root: alternateRootPublicKey }
      })
      await expect(
        assertSliceWalletRegistryAccountIdentity({
          client: held.client,
          credential
        })
      ).resolves.toMatchObject({ address: original.accountAddress })
      expect(held.requests).toEqual(["eth_call"])
      held.state = {
        deployed: true,
        root: rootPublicKey,
        permission: { publicKey: alternateRootPublicKey }
      }
      await expect(
        assertSliceWalletRegistryAccountIdentity({
          client: held.client,
          credential
        })
      ).resolves.toMatchObject({ address: original.accountAddress })
      for (const permission of [
        null,
        { publicKey: rootPublicKey },
        { publicKey: alternateRootPublicKey, policies: [] },
        { publicKey: alternateRootPublicKey, signer: secondAccount }
      ]) {
        held.state = { deployed: true, root: rootPublicKey, permission }
        await expect(
          assertSliceWalletRegistryAccountIdentity({
            client: held.client,
            credential
          })
        ).rejects.toThrow("does not match local metadata")
      }
      held.state = { deployed: false, root: rootPublicKey }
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
      ).rejects.toThrow("EntryPoint did not answer")
    }
  )

  test.each(["initial", "existing_account", "device", "sub_account"] as const)(
    "hydrates a former %s main passkey as a chain-held device during a registry outage",
    async (registrationKind) => {
      const original = await createCredential()
      const credential =
        registrationKind === "initial" || registrationKind === "sub_account"
          ? { ...original, registrationKind }
          : { ...original, publicKey: alternateRootPublicKey, registrationKind }
      const held = createDeviceChain({
        account: original.accountAddress,
        state: {
          deployed: true,
          root:
            registrationKind === "initial" || registrationKind === "sub_account"
              ? alternateRootPublicKey
              : rootPublicKey,
          permission: { publicKey: credential.publicKey }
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
      held.state.permission = null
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
    const credential = { ...seed, accountAddress: derived.address, name: null }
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
      name: "Personal - Groceries"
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
    return { ...seed, accountAddress: derived.address }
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

describe("a generic grant whose key the account no longer holds", () => {
  const chain = getSliceWalletChainPolicy(31337).chain
  const rpcUrl = "https://rpc.example/anvil"
  const bundlerUrl = "https://bundler.example/anvil"
  const recipient = "0x0000000000000000000000000000000000008128" as const

  test("forgets the grant and sends the calls with the passkey instead", async () => {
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
    const credential = { ...seed, accountAddress: derived.address }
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
                maximumValue: "0x1",
                recipient,
                template: "native-transfer"
              },
              policies: [
                { data: { count: 1, intervalSec: 3_600 }, type: "rate-limit" }
              ],
              type: "slice-call"
            }
          ]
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
      // Approved at install nonce 2; an uninstall moved the account to 3.
      enableNonce: "2",
      enableSignature: "0x1234",
      expiresAt: now + 3_600,
      permissionId,
      permissions,
      policy: serializeWalletPolicyDescriptor(grantPolicy),
      publicKey,
      signerId
    } satisfies StoredGenericGrant
    expect(writeStoredSliceWalletGrant(storage, grant)).toBe(true)

    const frameRequests: string[] = []
    const acquireFrame = async () => ({
      destroy: () => undefined,
      request: async ({ method }: { method: string }) => {
        frameRequests.push(method)
        if (method === "getAccountLockState") return "unlocked"
        if (method === "getSession")
          return {
            account: wallet,
            chainId: chain.id,
            expiresAt: grant.expiresAt,
            grantKind: "generic" as const,
            permissionId,
            policy: grantPolicy,
            publicKey,
            signerId
          }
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
            abi: kernelEntryPointNonceAbi,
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
})
