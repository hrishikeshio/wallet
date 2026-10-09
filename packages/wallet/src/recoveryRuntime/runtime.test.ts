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
  createSliceWalletRecoveryKeyGuardians,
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
const guardianAddress = privateKeyToAccount(recoveryPrivateKey).address
const recoveryGuardians = createSliceWalletRecoveryKeyGuardians(guardianAddress)
const credential = {
  credentialIdHash: getSliceWalletCredentialIdHash("AQIDBAUGBwgJCgsMDQ4PEA"),
  publicKey: `0x04${"22".repeat(64)}`
} as const
const recoveryAccount = await predictSliceWalletKernelAccountAddress({
  chainId: base.id,
  credential,
  recoveryGuardians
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
      proposals: [mainnet.id, base.id].map((chainId) => ({
        callData: "0x1234",
        chainId,
        nonce: "2",
        permissionId: "0x12345678",
        submissionHash: `0x${"66".repeat(32)}`
      })),
      temporaryCredential: replacementCredential
    }
  ],
  // Ethereum, where sign-ins are recorded, then Base for the wallet.
  chainIds: [mainnet.id, base.id],
  credentialIdHash: credential.credentialIdHash,
  credentialPublicKey: credential.publicKey,
  guardianAddress,
  idCredential: null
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

const rpcUrls: Readonly<Record<number, string>> = {
  [mainnet.id]: "https://ethereum-rpc.test/",
  [base.id]: "https://base-rpc.test/"
}

/**
 * Serves Ethereum's and Base's RPC: each its own chain id always, every
 * other method from the test (null when it has no answer).
 */
const withChains = async (
  answer: (request: RpcRequest, chainId: number) => unknown,
  action: () => Promise<void>,
  chainIdOf: (chainId: number) => number = (chainId) => chainId
) => {
  const realFetch = globalThis.fetch
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const chainId = Number(
      Object.entries(rpcUrls).find(([, url]) => url === String(input))?.[0]
    )
    if (Number.isNaN(chainId) || typeof init?.body !== "string") {
      return realFetch(input, init)
    }
    const respond = (request: RpcRequest) => ({
      id: request.id,
      jsonrpc: "2.0",
      result:
        request.method === "eth_chainId"
          ? `0x${chainIdOf(chainId).toString(16)}`
          : answer(request, chainId)
    })
    const body = JSON.parse(init.body) as RpcRequest | RpcRequest[]
    return Response.json(
      Array.isArray(body) ? body.map(respond) : respond(body)
    )
  }) as typeof fetch
  try {
    await action()
  } finally {
    globalThis.fetch = realFetch
  }
}

const network = (chainId: number) => ({
  batchFetch: async () => [],
  chain: chainId === mainnet.id ? mainnet : base,
  transport: http(rpcUrls[chainId])
})

const runtimeOptions = (
  overrides: Partial<CreateSliceWalletRecoveryRuntimeParameters> = {}
) =>
  ({
    authorizations: {
      chainId: mainnet.id,
      invalidationCall,
      readEpoch: async () => 1
    },
    connect: network,
    createReplacementCredential: async () => replacement,
    rpId: "localhost",
    storage: createStorage(),
    walletChainId: base.id,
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
      credentialId: replacement.id,
      credentialPublicKey: replacement.publicKey,
      proposals: executedCheckpoint(recoveryAccount).accounts[0]?.proposals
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

/** The latest block: Ethereum's clock at 1000, Base's at 1004. */
const block = (chainId: number) => ({
  baseFeePerGas: "0x1",
  gasLimit: "0x1c9c380",
  gasUsed: "0x0",
  hash: `0x${"11".repeat(32)}`,
  number: "0x1",
  timestamp: chainId === mainnet.id ? "0x3e8" : "0x3ec",
  transactions: []
})

const getProposalSelector = toFunctionSelector(
  "getProposal(address,bytes,uint256,bytes32,address)"
)

/** A receipt whose user operation succeeded, for a sent transaction. */
const receiptFor = (hash: Hex, raw: Hex) => {
  const transaction = parseTransaction(raw)
  const call = decodeFunctionData({
    abi: entryPoint09Abi,
    data: transaction.data ?? "0x"
  })
  return {
    blockHash: `0x${"01".repeat(32)}`,
    blockNumber: "0x2",
    contractAddress: null,
    cumulativeGasUsed: "0x1",
    effectiveGasPrice: "0x1",
    from: guardianAddress,
    gasUsed: "0x1",
    logs:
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
        : [],
    logsBloom: `0x${"00".repeat(256)}`,
    status: "0x1",
    to: entryPoint09Address,
    transactionHash: hash,
    transactionIndex: "0x0",
    type: "0x2"
  }
}

describe("recovery runtime", () => {
  it("rejects malformed and disallowed recovery keys before using RPC", async () => {
    const options = runtimeOptions()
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

  it("rejects an RPC that serves another chain than the one it stands for", async () => {
    await withChains(
      () => null,
      async () => {
        await expect(
          createSliceWalletRecoveryRuntime({
            ...runtimeOptions(),
            source: {
              allowedChainIds: [base.id],
              kind: "code",
              recoveryCode: fixedRecoveryCode
            }
          })
        ).rejects.toThrow("The RPC for Ethereum does not serve chain 1.")
      },
      // The Ethereum RPC is Base's.
      () => base.id
    )
  })

  it("unlocks a recovery key into its accounts, then activates one on both chains", async () => {
    await withChains(
      () => null,
      async () => {
        // Every derived account is empty: no code, no balance.
        const batchFetch = mock(
          async (requests: readonly { id: number; method: string }[]) =>
            requests.map(({ id, method }) => ({
              id,
              jsonrpc: "2.0" as const,
              result: method === "eth_getCode" ? "0x" : "0x0"
            }))
        )
        const connected: number[] = []
        const unlocked = await unlockSliceWalletRecoveryKey({
          ...runtimeOptions({
            connect: (chainId) => {
              connected.push(chainId)
              return { ...network(chainId), batchFetch }
            }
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
        // Sign-ins move with Ethereum; the wallet with Base.
        expect(runtime.chainIds).toEqual([mainnet.id, base.id])
        expect(runtime.authorizationChainId).toBe(mainnet.id)
        expect(runtime.walletChainId).toBe(base.id)
        expect(connected).toEqual([base.id, mainnet.id, base.id])
      }
    )
  })

  it("refuses to propose for an account without recovery on every chain", async () => {
    const account = await predictSliceWalletKernelAccountAddress({
      chainId: base.id,
      credential,
      recoveryGuardians: null
    })
    const code = encodeSliceWalletRecoveryCode({
      account,
      accountIndex: 0,
      chainId: base.id,
      credentialIdHash: credential.credentialIdHash,
      credentialPublicKey: credential.publicKey,
      recoveryPrivateKey
    })
    const createReplacementCredential = mock(async () => replacement)
    await withChains(
      ({ method }) => (method === "eth_getCode" ? "0x" : null),
      async () => {
        // Created without recovery and never deployed on either chain.
        const runtime = await createSliceWalletRecoveryRuntime({
          ...runtimeOptions({ createReplacementCredential }),
          source: {
            accountIndex: 1,
            allowedChainIds: [base.id],
            kind: "code",
            recoveryCode: code
          }
        })
        const refusal = await runtime.propose().then(
          () => null,
          (error: Error) => error
        )
        expect(refusal?.name).toBe("SliceWalletRecoveryNotice")
        expect(refusal?.message).toBe(
          "Recovery isn’t set up on Ethereum and Base for this account, so it can’t be recovered with this key or wallet."
        )
        expect(createReplacementCredential).not.toHaveBeenCalled()
      }
    )
  })

  it("checks the key's balance on every chain before it creates a passkey", async () => {
    const createReplacementCredential = mock(async () => replacement)
    await withChains(
      ({ method }, chainId) =>
        method === "eth_getBlockByNumber"
          ? block(chainId)
          : method === "eth_maxPriorityFeePerGas"
            ? "0x1"
            : method === "eth_call"
              ? encodeAbiParameters([{ type: "uint256" }], [0n])
              : method === "eth_getCode"
                ? "0x"
                : method === "eth_getBalance"
                  ? // Funded on Base only: Ethereum's proposal can't be paid.
                    chainId === base.id
                    ? "0x56bc75e2d63100000"
                    : "0x0"
                  : null,
      async () => {
        const runtime = await createSliceWalletRecoveryRuntime({
          ...runtimeOptions({ createReplacementCredential }),
          source: {
            allowedChainIds: [base.id],
            kind: "code",
            recoveryCode: fixedRecoveryCode
          }
        })
        await expect(runtime.propose()).rejects.toThrow(
          new RegExp(
            `^Fund ${guardianAddress} with at least [\\d.]+ ETH on Ethereum\\.$`
          )
        )
        expect(createReplacementCredential).not.toHaveBeenCalled()
      }
    )
  })

  it("proposes on Ethereum and Base, resumes a chain it missed, and executes both together", async () => {
    const refused: string[] = []
    const sent: { chainId: number; hash: Hex; raw: Hex }[] = []
    const storage = createStorage()
    // Each chain's timelock status for the proposal: none until sent.
    const proposalStatus: Record<number, number> = {
      [mainnet.id]: 0,
      [base.id]: 0
    }
    const proposalValidAfter: Record<number, bigint> = {
      [mainnet.id]: 0n,
      [base.id]: 0n
    }
    let failBase = true
    const createReplacementCredential = mock(async () => replacement)
    await withChains(
      (request, chainId) => {
        // Every request must pass the policy of Slice ID's RPC.
        if (parseJsonRpcPayload(request as never) === null)
          refused.push(request.method)
        const { method, params } = request
        if (method === "eth_getBlockByNumber") return block(chainId)
        if (method === "eth_maxPriorityFeePerGas") return "0x1"
        if (method === "eth_getBalance") return "0x56bc75e2d63100000"
        if (method === "eth_getCode") return "0x"
        if (method === "eth_getTransactionCount") return "0x0"
        if (method === "eth_estimateGas") return "0x186a0"
        if (method === "eth_blockNumber") return "0x2"
        if (method === "eth_call")
          return (params as [{ data: Hex }])[0].data.startsWith(
            getProposalSelector
          )
            ? encodeAbiParameters(
                [{ type: "uint8" }, { type: "uint256" }, { type: "uint256" }],
                [
                  proposalStatus[chainId] ?? 0,
                  proposalValidAfter[chainId] ?? 0n,
                  0n
                ]
              )
            : encodeAbiParameters([{ type: "uint256" }], [0n])
        if (method === "eth_sendRawTransaction") {
          const raw = (params as [Hex])[0]
          const isProposal =
            decodeFunctionData({
              abi: entryPoint09Abi,
              data: parseTransaction(raw).data ?? "0x"
            }).functionName === "handleOps"
          // Base's first proposal never reaches the chain.
          if (chainId === base.id && isProposal && failBase) {
            failBase = false
            throw new Error("Base is unreachable")
          }
          const hash = keccak256(raw)
          sent.push({ chainId, hash, raw })
          return hash
        }
        if (method === "eth_getTransactionReceipt") {
          const hash = (params as [Hex])[0]
          const found = sent.find((transaction) => transaction.hash === hash)
          return found === undefined ? null : receiptFor(hash, found.raw)
        }
        refused.push(method)
        return null
      },
      async () => {
        const options = {
          ...runtimeOptions({
            // As Slice ID connects: no `eth_fillTransaction` probe.
            connect: (chainId) => ({
              ...network(chainId),
              transport: http(rpcUrls[chainId], {
                batch: true,
                methods: { exclude: ["eth_fillTransaction"] }
              })
            }),
            createReplacementCredential,
            storage
          }),
          source: {
            allowedChainIds: [base.id],
            kind: "code",
            recoveryCode: fixedRecoveryCode
          }
        } satisfies CreateSliceWalletRecoveryRuntimeParameters
        const sentOn = () =>
          sent.map(
            ({ chainId, raw }) =>
              `${chainId}:${
                decodeFunctionData({
                  abi: entryPoint09Abi,
                  data: parseTransaction(raw).data ?? "0x"
                }).functionName
              }`
          )
        const runtime = await createSliceWalletRecoveryRuntime(options)
        // Ethereum's proposal lands; Base's never leaves.
        await expect(runtime.propose()).rejects.toThrow()
        expect(sentOn()).toEqual([
          "1:depositTo",
          "1:handleOps",
          "8453:depositTo"
        ])
        proposalStatus[mainnet.id] = 1
        proposalValidAfter[mainnet.id] = 1_100n
        const halfway = await runtime.getStatus()
        expect(
          halfway.chains.map(({ chainId, chainName, proposal }) => [
            chainId,
            chainName,
            proposal?.status ?? null
          ])
        ).toEqual([
          [mainnet.id, "Ethereum", "pending"],
          [base.id, "Base", null]
        ])
        expect(halfway.chains[0]?.authorization).toBe(true)
        // Not yet waiting: Base still needs its proposal.
        expect(halfway.proposal?.status).toBe("none")

        // Starting again resumes Base with the same passkey.
        const pending = await runtime.propose()
        expect(createReplacementCredential).toHaveBeenCalledTimes(1)
        expect(sentOn()).toEqual([
          "1:depositTo",
          "1:handleOps",
          "8453:depositTo",
          "8453:depositTo",
          "8453:handleOps"
        ])
        expect(refused).toEqual([])
        expect(pending.credentialId).toBe(replacement.id)
        expect(pending.proposals.map(({ chainId }) => chainId)).toEqual([
          mainnet.id,
          base.id
        ])
        const session = parseSliceWalletRecoverySession(
          storage.getItem(sliceWalletRecoverySessionStorageKey)
        )
        expect(session?.chainIds).toEqual([mainnet.id, base.id])
        expect(session?.accounts).toEqual([
          {
            account: runtime.account,
            accountIndex: 0,
            phase: "rotation_proposed",
            proposals: pending.proposals,
            temporaryCredential: replacementCredential
          }
        ])

        // One waiting period: until Base's later proposal, on Base's clock.
        proposalStatus[base.id] = 1
        proposalValidAfter[base.id] = 1_200n
        const waiting = await runtime.getStatus()
        expect(waiting.proposal).toEqual({
          status: "pending",
          validAfter: 1_200n,
          validUntil: 0n
        })
        // Executing waits for both: nothing is sent while Base still waits.
        await expect(runtime.execute()).rejects.toThrow(
          "The recovery proposal on Ethereum is not executable yet or has expired."
        )
        expect(sent).toHaveLength(5)

        // Executed on both after a reload: recorded without sending again.
        proposalStatus[mainnet.id] = 2
        proposalStatus[base.id] = 2
        const reloaded = await createSliceWalletRecoveryRuntime(options)
        await reloaded.execute()
        expect(sent).toHaveLength(5)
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

  it("registers the recovered root in place, on Ethereum, only once it is the root on both chains", async () => {
    const recoveredKey = parseSliceWalletUncompressedPublicKey(
      replacement.publicKey
    )
    const rootKey: Record<number, { x: bigint; y: bigint }> = {
      [mainnet.id]: { x: 0n, y: 0n },
      [base.id]: { x: 0n, y: 0n }
    }
    await withChains(
      ({ method, params }, chainId) => {
        if (method === "eth_getCode") return "0x60016000"
        if (method !== "eth_call") return null
        const [call] = params as [{ data: Hex; to: string }]
        // The root validator's stored key; nothing else is read here.
        expect(call.to.toLowerCase()).not.toBe(
          entryPoint09Address.toLowerCase()
        )
        const key = rootKey[chainId] ?? { x: 0n, y: 0n }
        return encodeAbiParameters(
          [{ type: "uint256" }, { type: "uint256" }],
          [key.x, key.y]
        )
      },
      async () => {
        const storage = createStorage()
        const runtime = await createSliceWalletRecoveryRuntime({
          ...runtimeOptions({ storage }),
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
          "no Slice ID handoff"
        )
        storage.setItem(
          sliceWalletRecoveryStorageKeys.recoveredRoot(runtime.account),
          JSON.stringify({
            account: runtime.account,
            credentialId: replacement.id,
            credentialPublicKey: replacement.publicKey
          })
        )
        // The session that recorded the proposals is the recovery's record.
        await expect(runtime.completeInPlace(register)).rejects.toThrow(
          "checkpoint does not match"
        )
        saveSliceWalletRecoverySession(
          storage,
          executedCheckpoint(runtime.account)
        )
        // Base rotated, Ethereum not: sign-ins would stay with the old root.
        rootKey[base.id] = recoveredKey
        await expect(runtime.completeInPlace(register)).rejects.toThrow(
          "not yet the account's root"
        )
        expect(register).not.toHaveBeenCalled()
        rootKey[mainnet.id] = recoveredKey
        await runtime.completeInPlace(register)
        expect(register).toHaveBeenCalledTimes(1)
        expect(register.mock.calls[0]?.[0]).toMatchObject({
          account: runtime.account,
          accountIndex: 0,
          chainId: mainnet.id,
          credential: replacement,
          factoryVersion: sliceWalletKernelV4Ep09R1DeploymentProfileId,
          recoveryGuardians
        })
        const session = parseSliceWalletRecoverySession(
          storage.getItem(sliceWalletRecoverySessionStorageKey)
        )
        expect(session?.accounts[0]).toMatchObject({
          phase: "verified",
          proposals: [],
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

  it("signs every app out on Ethereum and confirms it against Ethereum's head", async () => {
    await withChains(
      ({ method }, chainId) =>
        method === "eth_getBlockByNumber"
          ? block(chainId)
          : method === "eth_maxPriorityFeePerGas"
            ? "0x1"
            : method === "eth_call"
              ? encodeAbiParameters([{ type: "uint256" }], [0n])
              : method === "eth_getBalance"
                ? "0x0"
                : null,
      async () => {
        const storage = createStorage()
        const readChains: number[] = []
        const runtime = await createSliceWalletRecoveryRuntime({
          ...runtimeOptions({
            authorizations: {
              chainId: mainnet.id,
              invalidationCall,
              readEpoch: async (client) => {
                readChains.push(await client.getChainId())
                return 4
              }
            },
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
        // The sign-out is paid on Ethereum, before the passkey is asked.
        await expect(runtime.invalidateAuthorizations()).rejects.toThrow(
          / ETH on Ethereum\.$/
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
  })
})
