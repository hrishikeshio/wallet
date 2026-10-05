import { describe, expect, it, mock } from "bun:test"
import {
  decodeAbiParameters,
  decodeFunctionData,
  encodeAbiParameters,
  encodeEventTopics,
  type Hex,
  http,
  keccak256,
  parseTransaction,
  toFunctionSelector,
  zeroAddress
} from "viem"
import { entryPoint09Abi, entryPoint09Address } from "viem/account-abstraction"
import { privateKeyToAccount } from "viem/accounts"
import { base, mainnet } from "viem/chains"
import {
  createRecoveryCallPolicy,
  predictSliceWalletKernelAccountAddress
} from "../protocol/index"
import { sliceWalletKernelV4Ep09R1DeploymentProfileId } from "../protocol/kernel"
import {
  buildRecoveryRotationCalls,
  type buildRecoveryUserOperation
} from "../recovery"
import { encodeSliceWalletRecoveryCode } from "../recoveryCode"
import { getSliceWalletCredentialIdHash } from "../registry"
import { parseSliceWalletUncompressedPublicKey } from "../rootValidator"
import { parseJsonRpcPayload } from "../rpc/readPayload"
import type {
  CreateSliceWalletRecoveryRuntimeParameters,
  SliceWalletRecoveryRegistration,
  SliceWalletRecoverySession
} from "../types/recoveryRuntime"
import {
  assertSliceWalletRecoveryProposalCallData,
  executeSliceWalletRecoveryRotation,
  invalidateSliceWalletRecoveredRootAuthorizations
} from "./execution"
import {
  createSliceWalletRecoveryRuntime,
  restoreSliceWalletPendingRecovery,
  sliceWalletRecoveryStorageKeys
} from "./runtime"
import {
  parseSliceWalletRecoverySession,
  saveSliceWalletRecoverySession,
  sliceWalletRecoverySessionStorageKey
} from "./session"
import { unlockSliceWalletRecoveryKey } from "./unlock"

const recoveryPrivateKey = `0x${"33".repeat(32)}` as const
const recoverySignerAddress = privateKeyToAccount(recoveryPrivateKey).address
const credential = {
  credentialIdHash: getSliceWalletCredentialIdHash("AQIDBAUGBwgJCgsMDQ4PEA"),
  publicKey: `0x04${"22".repeat(64)}`
} as const
const recoveryAccount = await predictSliceWalletKernelAccountAddress({
  chainId: base.id,
  credential,
  recoverySignerAddress
})
const fixedRecoveryCode = encodeSliceWalletRecoveryCode({
  account: recoveryAccount,
  accountIndex: 0,
  chainId: base.id,
  credentialIdHash: credential.credentialIdHash,
  credentialPublicKey: credential.publicKey,
  recoveryPrivateKey
})
const testRecoveryGas = {
  callGasLimit: 1n,
  maxFeePerGas: 1n,
  maxPriorityFeePerGas: 1n,
  preVerificationGas: 1n,
  verificationGasLimit: 1n
}
/** A stand-in for the host's sign-out call (ERC-8128's `advanceEpoch`). */
const invalidationCall = {
  data: "0xabcdef01",
  to: "0x8128812881288128812881288128812881288128",
  value: 0n
} as const
const replacement = {
  id: "replacement-passkey",
  publicKey: `0x04${"55".repeat(64)}`
} as const
const replacementCredential = {
  credentialId: replacement.id,
  credentialIdHash: getSliceWalletCredentialIdHash(replacement.id),
  credentialPublicKey: replacement.publicKey
}

/** The session after the recovery key's proposal for `account` executed. */
const executedCheckpoint = (account: Hex): SliceWalletRecoverySession => ({
  accounts: [
    {
      account,
      accountIndex: 0,
      phase: "rotation_executed",
      proposal: {
        callData: "0x1234",
        nonce: "2",
        permissionId: "0x12345678",
        submissionHash: `0x${"66".repeat(32)}`
      },
      temporaryCredential: replacementCredential
    }
  ],
  chainId: base.id,
  credentialIdHash: credential.credentialIdHash,
  credentialPublicKey: credential.publicKey,
  idCredential: null,
  recoverySignerAddress
})

const createStorage = () => {
  const values = new Map<string, string>()
  return {
    clear: () => values.clear(),
    getItem: (key: string) => values.get(key) ?? null,
    get length() {
      return values.size
    },
    key: (index: number) => [...values.keys()][index] ?? null,
    removeItem: (key: string) => {
      values.delete(key)
    },
    setItem: (key: string, value: string) => {
      values.set(key, value)
    }
  } satisfies Storage
}

type RpcRequest = {
  id: number
  jsonrpc: "2.0"
  method: string
  params?: readonly unknown[]
}

/**
 * Serves `rpcUrl` from `answer`: the chain id always, every other method
 * from the test (null when it has no answer).
 */
const withRpc = async (
  {
    answer = () => null,
    chainId = base.id
  }: {
    answer?: (request: RpcRequest) => unknown
    chainId?: number
  },
  action: (rpcUrl: string) => Promise<void>
) => {
  const rpcUrl = "https://recovery-rpc.test/"
  const realFetch = globalThis.fetch
  const respond = (request: RpcRequest) => ({
    id: request.id,
    jsonrpc: "2.0",
    result:
      request.method === "eth_chainId"
        ? `0x${chainId.toString(16)}`
        : answer(request)
  })
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    if (String(input) !== rpcUrl || typeof init?.body !== "string") {
      return realFetch(input, init)
    }
    const body = JSON.parse(init.body) as RpcRequest | RpcRequest[]
    return Response.json(
      Array.isArray(body) ? body.map(respond) : respond(body)
    )
  }) as typeof fetch
  try {
    await action(rpcUrl)
  } finally {
    globalThis.fetch = realFetch
  }
}

const runtimeOptions = (
  rpcUrl: string,
  overrides: Partial<CreateSliceWalletRecoveryRuntimeParameters> = {}
) =>
  ({
    authorizations: {
      chainId: base.id,
      invalidationCall,
      readEpoch: async () => 1
    },
    connect: () => ({
      batchFetch: async () => [],
      chain: base,
      transport: http(rpcUrl)
    }),
    createReplacementCredential: async () => replacement,
    rpId: "localhost",
    storage: createStorage(),
    ...overrides
  }) satisfies Omit<CreateSliceWalletRecoveryRuntimeParameters, "source">

describe("recovery execution", () => {
  it("keeps proposal and execution rotation calls within the guardian policy", async () => {
    const replacementCredential = {
      credentialIdHash: `0x${"44".repeat(32)}` as const,
      publicKey: `0x04${"55".repeat(64)}` as const
    }
    const encodedBatches: Array<
      readonly { data: `0x${string}`; to: `0x${string}`; value: bigint }[]
    > = []
    const encodeCalls = async (
      calls: readonly {
        data: `0x${string}`
        to: `0x${string}`
        value: bigint
      }[]
    ) => {
      encodedBatches.push(calls)
      return "0x1234" as const
    }
    const proposalCalls = buildRecoveryRotationCalls(replacementCredential)
    const proposedCallData = await encodeCalls(proposalCalls)
    const executionCalls = buildRecoveryRotationCalls(replacementCredential)
    await assertSliceWalletRecoveryProposalCallData({
      encodeCalls,
      proposedCallData,
      rotationCalls: executionCalls
    })
    expect(proposalCalls).toHaveLength(2)
    expect(executionCalls).toEqual(proposalCalls)
    expect(encodedBatches).toHaveLength(2)
    expect(encodedBatches.every((calls) => calls.length === 2)).toBe(true)

    const policy = createRecoveryCallPolicy()
    if (policy.kind !== "call") {
      throw new Error("Recovery call policy must be a call policy.")
    }
    const [permissions] = decodeAbiParameters(
      [
        {
          components: [
            { name: "callType", type: "bytes1" },
            { name: "target", type: "address" },
            { name: "selector", type: "bytes4" },
            { name: "valueLimit", type: "uint256" },
            {
              components: [
                { name: "condition", type: "uint8" },
                { name: "offset", type: "uint64" },
                { name: "params", type: "bytes32[]" }
              ],
              name: "rules",
              type: "tuple[]"
            }
          ],
          name: "permissions",
          type: "tuple[]"
        }
      ],
      policy.data
    )
    for (const call of proposalCalls) {
      expect(
        permissions.some(
          (permission) =>
            permission.target.toLowerCase() === call.to.toLowerCase() &&
            permission.selector === call.data.slice(0, 10)
        )
      ).toBe(true)
    }
  })

  it("refuses a proposal that installs another credential", async () => {
    await expect(
      assertSliceWalletRecoveryProposalCallData({
        encodeCalls: async () => "0x1234",
        proposedCallData: "0x5678",
        rotationCalls: buildRecoveryRotationCalls({
          credentialIdHash: `0x${"44".repeat(32)}`,
          publicKey: `0x04${"55".repeat(64)}`
        })
      })
    ).rejects.toThrow("does not match the proposal")
  })

  it("restores a session proposal", () => {
    expect(
      restoreSliceWalletPendingRecovery({
        account: recoveryAccount,
        accountIndex: 0,
        session: executedCheckpoint(recoveryAccount)
      })
    ).toEqual({
      account: recoveryAccount,
      callData: "0x1234",
      credentialId: replacement.id,
      credentialPublicKey: replacement.publicKey,
      nonce: "2",
      permissionId: "0x12345678",
      submissionHash: `0x${"66".repeat(32)}`
    })
  })

  it("executes only the proposed root rotation", async () => {
    const recoveryPermissionAccount = {} as never
    const rotationCalls = buildRecoveryRotationCalls({
      credentialIdHash: `0x${"44".repeat(32)}`,
      publicKey: `0x04${"55".repeat(64)}`
    })
    const builtOperations: Parameters<typeof buildRecoveryUserOperation>[0][] =
      []
    let submitted = 0
    await executeSliceWalletRecoveryRotation(
      {
        chainId: base.id,
        gas: testRecoveryGas,
        recoveryAccount: recoveryPermissionAccount,
        rotationCalls,
        rotationPending: true,
        submit: async () => {
          submitted += 1
          return `0x${"88".repeat(32)}`
        }
      },
      {
        buildUserOperation: async (input) => {
          builtOperations.push(input)
          return {} as never
        }
      }
    )
    expect(submitted).toBe(1)
    expect(builtOperations).toHaveLength(1)
    expect(builtOperations[0]?.account).toBe(recoveryPermissionAccount)
    expect(builtOperations[0]?.calls).toEqual(rotationCalls)
  })

  it("does not submit another rotation for an executed proposal", async () => {
    let submitted = 0
    await executeSliceWalletRecoveryRotation(
      {
        chainId: base.id,
        gas: testRecoveryGas,
        recoveryAccount: {} as never,
        rotationCalls: buildRecoveryRotationCalls({
          credentialIdHash: `0x${"44".repeat(32)}`,
          publicKey: `0x04${"55".repeat(64)}`
        }),
        rotationPending: false,
        submit: async () => {
          submitted += 1
          return `0x${"77".repeat(32)}`
        }
      },
      {
        buildUserOperation: async () => {
          throw new Error("An executed rotation must not be rebuilt.")
        }
      }
    )
    expect(submitted).toBe(0)
  })

  it("invalidates authorizations only when separately requested", async () => {
    const epochs = [8, 9]
    const rootAccount = {} as never
    const builtOperations: Parameters<typeof buildRecoveryUserOperation>[0][] =
      []
    let submitted = 0

    const invalidatedAtEpoch =
      await invalidateSliceWalletRecoveredRootAuthorizations(
        {
          chainId: base.id,
          gas: testRecoveryGas,
          invalidationCall,
          readAuthorizationEpoch: async () => epochs.shift() ?? 9,
          rootAccount,
          submit: async () => {
            submitted += 1
            return `0x${"66".repeat(32)}`
          }
        },
        {
          buildUserOperation: async (
            input: Parameters<typeof buildRecoveryUserOperation>[0]
          ) => {
            builtOperations.push(input)
            return {} as never
          }
        }
      )

    expect(invalidatedAtEpoch).toBe(9)
    expect(submitted).toBe(1)
    expect(builtOperations).toHaveLength(1)
    expect(builtOperations[0]?.account).toBe(rootAccount)
    expect(builtOperations[0]?.calls).toEqual([invalidationCall])
  })

  it("requires its invalidation to advance the immediately preceding epoch", async () => {
    const epochs = [8, 8]
    let submitted = 0
    await expect(
      invalidateSliceWalletRecoveredRootAuthorizations(
        {
          chainId: base.id,
          gas: testRecoveryGas,
          invalidationCall,
          readAuthorizationEpoch: async () => epochs.shift() ?? 8,
          rootAccount: {} as never,
          submit: async () => {
            submitted += 1
            return `0x${"88".repeat(32)}`
          }
        },
        { buildUserOperation: async () => ({}) as never }
      )
    ).rejects.toThrow("authorization epoch advance was not observed")
    expect(submitted).toBe(1)
  })

  it("maps a chain-local registry read failure to retry guidance", async () => {
    await expect(
      invalidateSliceWalletRecoveredRootAuthorizations(
        {
          chainId: base.id,
          gas: testRecoveryGas,
          invalidationCall,
          readAuthorizationEpoch: async () => {
            throw new Error("registry unavailable")
          },
          rootAccount: {} as never,
          submit: async () => {
            throw new Error("No operation should be submitted.")
          }
        },
        {
          buildUserOperation: async () => {
            throw new Error("No operation should be built.")
          }
        }
      )
    ).rejects.toThrow("Authorization invalidation could not be confirmed")
  })
})

describe("recovery runtime", () => {
  it("rejects malformed and disallowed recovery keys before using RPC", async () => {
    const options = runtimeOptions("https://rpc.invalid")
    await expect(
      createSliceWalletRecoveryRuntime({
        ...options,
        source: {
          allowedChainIds: [base.id],
          kind: "code",
          recoveryCode: `${fixedRecoveryCode.slice(0, -1)}Z`
        }
      })
    ).rejects.toThrow("checksum")
    await expect(
      createSliceWalletRecoveryRuntime({
        ...options,
        source: {
          allowedChainIds: [],
          kind: "code",
          recoveryCode: fixedRecoveryCode
        }
      })
    ).rejects.toThrow("not enabled")
    await expect(
      unlockSliceWalletRecoveryKey({
        ...options,
        allowedChainIds: [],
        recoveryCode: fixedRecoveryCode
      })
    ).rejects.toThrow("not enabled")
  })

  it("rejects the wrong RPC chain", async () => {
    await withRpc({ chainId: 1 }, async (rpcUrl) => {
      await expect(
        createSliceWalletRecoveryRuntime({
          ...runtimeOptions(rpcUrl),
          source: {
            allowedChainIds: [base.id],
            kind: "code",
            recoveryCode: fixedRecoveryCode
          }
        })
      ).rejects.toThrow("RPC chain")
    })
  })

  it("unlocks a recovery key into its accounts, then activates one", async () => {
    await withRpc({}, async (rpcUrl) => {
      // Every derived account is empty: no code, no balance.
      const batchFetch = mock(
        async (requests: readonly { id: number; method: string }[]) =>
          requests.map(({ id, method }) => ({
            id,
            jsonrpc: "2.0" as const,
            result: method === "eth_getCode" ? "0x" : "0x0"
          }))
      )
      const unlocked = await unlockSliceWalletRecoveryKey({
        ...runtimeOptions(rpcUrl, {
          connect: () => ({ batchFetch, chain: base, transport: http(rpcUrl) })
        }),
        allowedChainIds: [base.id],
        recoveryCode: fixedRecoveryCode
      })
      expect(unlocked.chainId).toBe(base.id)
      expect(unlocked.defaultAccount.accountIndex).toBe(0)
      expect(unlocked.signer).toBe("key")
      expect(unlocked.accounts.map(({ account }) => account)).toEqual([
        recoveryAccount
      ])
      expect(batchFetch).toHaveBeenCalledTimes(1)
      const runtime = await unlocked.activate()
      expect(runtime.account).toBe(recoveryAccount)
      expect(runtime.accountIndex).toBe(0)
    })
  })

  it("rejects undeployed passkey-only siblings before building an unusable recovery operation", async () => {
    const account = await predictSliceWalletKernelAccountAddress({
      chainId: base.id,
      credential,
      recoverySignerAddress: null
    })
    const code = encodeSliceWalletRecoveryCode({
      account,
      accountIndex: 0,
      chainId: base.id,
      credentialIdHash: credential.credentialIdHash,
      credentialPublicKey: credential.publicKey,
      recoveryPrivateKey
    })
    await withRpc({}, async (rpcUrl) => {
      await expect(
        createSliceWalletRecoveryRuntime({
          ...runtimeOptions(rpcUrl),
          source: {
            accountIndex: 1,
            allowedChainIds: [base.id],
            kind: "code",
            recoveryCode: code
          }
        })
      ).rejects.toThrow("has not installed recovery")
    })
  })

  it("checks the key's balance before it creates a passkey for a proposal", async () => {
    const createReplacementCredential = mock(async () => replacement)
    await withRpc(
      {
        answer: ({ method }) =>
          method === "eth_getBlockByNumber"
            ? {
                baseFeePerGas: "0x1",
                hash: `0x${"11".repeat(32)}`,
                number: "0x1",
                timestamp: "0x1",
                transactions: []
              }
            : method === "eth_maxPriorityFeePerGas"
              ? "0x1"
              : method === "eth_call"
                ? encodeAbiParameters([{ type: "uint256" }], [0n])
                : method === "eth_getBalance"
                  ? "0x0"
                  : null
      },
      async (rpcUrl) => {
        const runtime = await createSliceWalletRecoveryRuntime({
          ...runtimeOptions(rpcUrl, { createReplacementCredential }),
          source: {
            allowedChainIds: [base.id],
            kind: "code",
            recoveryCode: fixedRecoveryCode
          }
        })
        await expect(runtime.propose()).rejects.toThrow(
          `Fund ${recoverySignerAddress} with at least`
        )
        expect(createReplacementCredential).not.toHaveBeenCalled()
      }
    )
  })

  it("proposes with only the requests Slice's RPC accepts, and resumes after a reload", async () => {
    const refused: string[] = []
    const sent = new Map<Hex, Hex>()
    const storage = createStorage()
    let sessionAtReceipt: SliceWalletRecoverySession | null = null
    // The timelock's status for the proposal: none until it is executed.
    let proposalStatus = 0
    const receipt = (hash: Hex) => {
      const raw = sent.get(hash)
      if (raw === undefined) return null
      const transaction = parseTransaction(raw)
      const call = decodeFunctionData({
        abi: entryPoint09Abi,
        data: transaction.data ?? "0x"
      })
      if (call.functionName === "handleOps")
        sessionAtReceipt ??= parseSliceWalletRecoverySession(
          storage.getItem(sliceWalletRecoverySessionStorageKey)
        )
      const operation =
        call.functionName === "handleOps"
          ? [
              {
                address: entryPoint09Address,
                blockHash: `0x${"01".repeat(32)}`,
                blockNumber: "0x2",
                data: encodeAbiParameters(
                  [
                    { type: "uint256" },
                    { type: "bool" },
                    { type: "uint256" },
                    { type: "uint256" }
                  ],
                  [0n, true, 1n, 1n]
                ),
                logIndex: "0x0",
                removed: false,
                topics: encodeEventTopics({
                  abi: entryPoint09Abi,
                  args: {
                    paymaster: zeroAddress,
                    sender: recoveryAccount,
                    userOpHash: `0x${"0e".repeat(32)}`
                  },
                  eventName: "UserOperationEvent"
                }),
                transactionHash: hash,
                transactionIndex: "0x0"
              }
            ]
          : []
      return {
        blockHash: `0x${"01".repeat(32)}`,
        blockNumber: "0x2",
        contractAddress: null,
        cumulativeGasUsed: "0x1",
        effectiveGasPrice: "0x1",
        from: recoverySignerAddress,
        gasUsed: "0x1",
        logs: operation,
        logsBloom: `0x${"00".repeat(256)}`,
        status: "0x1",
        to: entryPoint09Address,
        transactionHash: hash,
        transactionIndex: "0x0",
        type: "0x2"
      }
    }
    await withRpc(
      {
        answer: (request) => {
          // Every request must pass the policy of Slice ID's RPC.
          if (parseJsonRpcPayload(request as never) === null)
            refused.push(request.method)
          const { method, params } = request
          if (method === "eth_getBlockByNumber")
            return {
              baseFeePerGas: "0x1",
              gasLimit: "0x1c9c380",
              gasUsed: "0x0",
              hash: `0x${"11".repeat(32)}`,
              number: "0x1",
              timestamp: "0x1",
              transactions: []
            }
          if (method === "eth_maxPriorityFeePerGas") return "0x1"
          if (method === "eth_getBalance") return "0x56bc75e2d63100000"
          if (method === "eth_getCode") return "0x"
          if (method === "eth_getTransactionCount") return "0x0"
          if (method === "eth_estimateGas") return "0x186a0"
          if (method === "eth_blockNumber") return "0x2"
          if (method === "eth_call")
            return (params as [{ data: Hex }])[0].data.startsWith(
              toFunctionSelector(
                "getProposal(address,bytes,uint256,bytes32,address)"
              )
            )
              ? encodeAbiParameters(
                  [{ type: "uint8" }, { type: "uint256" }, { type: "uint256" }],
                  [proposalStatus, 0n, 0n]
                )
              : encodeAbiParameters([{ type: "uint256" }], [0n])
          if (method === "eth_sendRawTransaction") {
            const raw = (params as [Hex])[0]
            const hash = keccak256(raw)
            sent.set(hash, raw)
            return hash
          }
          if (method === "eth_getTransactionReceipt")
            return receipt((params as [Hex])[0])
          refused.push(method)
          return null
        }
      },
      async (rpcUrl) => {
        const options = {
          ...runtimeOptions(rpcUrl, {
            // As Slice ID connects: no `eth_fillTransaction` probe.
            connect: () => ({
              batchFetch: async () => [],
              chain: base,
              transport: http(rpcUrl, {
                batch: true,
                methods: { exclude: ["eth_fillTransaction"] }
              })
            }),
            storage
          }),
          source: {
            allowedChainIds: [base.id],
            kind: "code",
            recoveryCode: fixedRecoveryCode
          }
        } satisfies CreateSliceWalletRecoveryRuntimeParameters
        const runtime = await createSliceWalletRecoveryRuntime(options)
        const pending = await runtime.propose()
        expect(pending.credentialId).toBe(replacement.id)
        // A deposit for the account, then the proposal itself.
        const sentFunctions = () =>
          [...sent.values()].map(
            (raw) =>
              decodeFunctionData({
                abi: entryPoint09Abi,
                data: parseTransaction(raw).data ?? "0x"
              }).functionName
          )
        expect(sentFunctions()).toEqual(["depositTo", "handleOps"])
        expect(refused).toEqual([])

        // The session is the proposal's only record, written once it was
        // sent: a reload while it lands resumes the wait.
        const { submissionHash, ...proposal } = pending
        expect(sessionAtReceipt).toEqual(
          parseSliceWalletRecoverySession(
            storage.getItem(sliceWalletRecoverySessionStorageKey)
          )
        )
        expect(sessionAtReceipt?.accounts).toEqual([
          {
            account: runtime.account,
            accountIndex: 0,
            phase: "rotation_proposed",
            proposal: {
              callData: proposal.callData,
              nonce: proposal.nonce,
              permissionId: proposal.permissionId,
              submissionHash
            },
            temporaryCredential: replacementCredential
          }
        ])
        expect(storage.length).toBe(1)

        // After a reload, an executed proposal is recorded without sending it
        // again.
        proposalStatus = 2
        expect(
          restoreSliceWalletPendingRecovery({
            account: runtime.account,
            accountIndex: 0,
            session: parseSliceWalletRecoverySession(
              storage.getItem(sliceWalletRecoverySessionStorageKey)
            )
          })
        ).toEqual(pending)
        const reloaded = await createSliceWalletRecoveryRuntime(options)
        await reloaded.execute()
        expect(sentFunctions()).toEqual(["depositTo", "handleOps"])
        expect(
          parseSliceWalletRecoverySession(
            storage.getItem(sliceWalletRecoverySessionStorageKey)
          )?.accounts[0]?.phase
        ).toBe("rotation_executed")
        expect(
          JSON.parse(
            storage.getItem(
              sliceWalletRecoveryStorageKeys.recoveredRoot(runtime.account)
            ) ?? "null"
          )
        ).toEqual({
          account: runtime.account,
          credentialId: replacement.id,
          credentialPublicKey: replacement.publicKey
        })
      }
    )
  })

  it("registers the recovered root in place only once it is the account's root", async () => {
    const recoveredKey = parseSliceWalletUncompressedPublicKey(
      replacement.publicKey
    )
    let rootKey = { x: 0n, y: 0n }
    await withRpc(
      {
        answer: ({ method, params }) => {
          if (method !== "eth_call") return null
          const [call] = params as [{ data: Hex; to: string }]
          // The root validator's stored key; nothing else is read here.
          expect(call.to.toLowerCase()).not.toBe(
            entryPoint09Address.toLowerCase()
          )
          return encodeAbiParameters(
            [{ type: "uint256" }, { type: "uint256" }],
            [rootKey.x, rootKey.y]
          )
        }
      },
      async (rpcUrl) => {
        const storage = createStorage()
        const runtime = await createSliceWalletRecoveryRuntime({
          ...runtimeOptions(rpcUrl, { storage }),
          source: {
            allowedChainIds: [base.id],
            kind: "code",
            recoveryCode: fixedRecoveryCode
          }
        })
        const register = mock<SliceWalletRecoveryRegistration>(async () => {})
        await expect(runtime.completeInPlace(register)).rejects.toThrow(
          "Execute recovery before finishing it."
        )
        await expect(runtime.handoffToId()).rejects.toThrow(
          "no Slice ID origin"
        )
        storage.setItem(
          sliceWalletRecoveryStorageKeys.recoveredRoot(runtime.account),
          JSON.stringify({
            account: runtime.account,
            credentialId: replacement.id,
            credentialPublicKey: replacement.publicKey
          })
        )
        // The session that recorded the proposal is the recovery's record.
        await expect(runtime.completeInPlace(register)).rejects.toThrow(
          "checkpoint does not match"
        )
        saveSliceWalletRecoverySession(
          storage,
          executedCheckpoint(runtime.account)
        )
        // The rotation has not landed: the old root is still installed.
        await expect(runtime.completeInPlace(register)).rejects.toThrow(
          "not yet the account's root"
        )
        expect(register).not.toHaveBeenCalled()
        rootKey = recoveredKey
        await runtime.completeInPlace(register)
        expect(register).toHaveBeenCalledTimes(1)
        expect(register.mock.calls[0]?.[0]).toMatchObject({
          account: runtime.account,
          accountIndex: 0,
          chainId: base.id,
          credential: replacement,
          factoryVersion: sliceWalletKernelV4Ep09R1DeploymentProfileId,
          recoverySignerAddress: recoverySignerAddress
        })
        const session = parseSliceWalletRecoverySession(
          storage.getItem(sliceWalletRecoverySessionStorageKey)
        )
        expect(session?.accounts[0]).toMatchObject({
          phase: "verified",
          proposal: null,
          verifiedRootPublicKey: replacement.publicKey
        })
        expect(
          storage.getItem(
            sliceWalletRecoveryStorageKeys.recoveredRoot(runtime.account)
          )
        ).toBeNull()
        // Nothing this browser keeps carries the recovery key.
        const stored = Array.from({ length: storage.length }, (_, index) =>
          storage.getItem(storage.key(index) ?? "")
        ).join("\n")
        expect(stored).not.toContain(recoveryPrivateKey.slice(2))
      }
    )
  })

  it("reads the epoch on the authorization chain and signs out only when recovering there", async () => {
    const ethereumRpcUrl = "https://ethereum-rpc.test/"
    const realFetch = globalThis.fetch
    // The authorization chain answers on its own RPC.
    globalThis.fetch = (async (
      input: RequestInfo | URL,
      init?: RequestInit
    ) => {
      if (String(input) !== ethereumRpcUrl || typeof init?.body !== "string")
        return realFetch(input, init)
      const request = JSON.parse(init.body) as RpcRequest
      return Response.json({
        id: request.id,
        jsonrpc: "2.0",
        result: request.method === "eth_chainId" ? "0x1" : null
      })
    }) as typeof fetch
    try {
      await withRpc(
        {
          answer: ({ method }) =>
            method === "eth_call"
              ? encodeAbiParameters(
                  [{ type: "uint256" }, { type: "uint256" }],
                  [0n, 0n]
                )
              : null
        },
        async (rpcUrl) => {
          const storage = createStorage()
          const readChains: number[] = []
          const runtime = await createSliceWalletRecoveryRuntime({
            ...runtimeOptions(rpcUrl, {
              authorizations: {
                chainId: mainnet.id,
                invalidationCall,
                readEpoch: async (client) => {
                  readChains.push(await client.getChainId())
                  return 4
                }
              },
              connect: (chainId) => ({
                batchFetch: async () => [],
                chain: chainId === mainnet.id ? mainnet : base,
                transport: http(
                  chainId === mainnet.id ? ethereumRpcUrl : rpcUrl
                )
              }),
              storage
            }),
            source: {
              allowedChainIds: [base.id],
              kind: "code",
              recoveryCode: fixedRecoveryCode
            }
          })
          saveSliceWalletRecoverySession(
            storage,
            executedCheckpoint(runtime.account)
          )
          storage.setItem(
            sliceWalletRecoveryStorageKeys.recoveredRoot(runtime.account),
            JSON.stringify({
              account: runtime.account,
              credentialId: replacement.id,
              credentialPublicKey: replacement.publicKey
            })
          )
          // A Base recovery doesn't make the passkey Ethereum's root: nothing
          // is sent, and the reason is said in words.
          const refused = await runtime.invalidateAuthorizations().then(
            () => null,
            (error: Error) => error
          )
          expect(refused?.name).toBe("SliceWalletRecoveryNotice")
          expect(refused?.message).toBe(
            "Signing every app out needs this account recovered on Ethereum, where its sign-ins are recorded. This recovery runs on Base."
          )
          // A sign-out recorded earlier is confirmed against Ethereum's head.
          storage.setItem(
            sliceWalletRecoveryStorageKeys.recoveredRoot(runtime.account),
            JSON.stringify({
              account: runtime.account,
              credentialId: replacement.id,
              credentialPublicKey: replacement.publicKey,
              invalidatedEpoch: 5
            })
          )
          await expect(runtime.completeInPlace(async () => {})).rejects.toThrow(
            "invalidation is not yet confirmed"
          )
          expect(readChains).toEqual([mainnet.id])
        }
      )
    } finally {
      globalThis.fetch = realFetch
    }
  })
})
