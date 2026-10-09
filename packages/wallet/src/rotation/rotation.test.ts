import { describe, expect, test } from "bun:test"
import {
  type Address,
  createPublicClient,
  custom,
  decodeAbiParameters,
  decodeFunctionData,
  encodeAbiParameters,
  encodeEventTopics,
  encodeFunctionData,
  encodeFunctionResult,
  getAbiItem,
  type Hex,
  keccak256,
  numberToHex,
  pad,
  toHex
} from "viem"
import {
  entryPoint09Abi,
  entryPoint09Address,
  toPackedUserOperation
} from "viem/account-abstraction"
import { encodeSliceWalletWebAuthnAssertion } from "../p256"
import {
  getKernelChainAgnosticUserOperationHash,
  getKernelPermissionNonceKey,
  getKernelReplayableRootNonceKey,
  kernelEntryPoint,
  kernelEntryPointNonceAbi,
  splitKernelNonce
} from "../protocol/kernel"
import type {
  SliceWalletAccountCreation,
  SliceWalletReplayableUserOperation,
  SliceWalletRotationGas,
  SliceWalletRotationLog,
  SliceWalletRotationPayer
} from "../types/rotation"
import { prepareSliceWalletRotation, signSliceWalletRotation } from "./change"
import { SliceWalletRotationUnfundedError } from "./errors"
import {
  appendSliceWalletRotationEntry,
  assertSliceWalletRotationLog,
  getSliceWalletRotationNextNonce,
  mergeSliceWalletRotationLogs,
  planSliceWalletRotationChain
} from "./log"
import {
  adaptSliceWalletReplayableSignature,
  combineSliceWalletRotationGas,
  createSliceWalletRotationEntry,
  getSliceWalletReplayableEntryPointHash,
  getSliceWalletReplayableOperationHash,
  getSliceWalletRotationGroup,
  getSliceWalletRotationOperation,
  groupSliceWalletRotationChains,
  prepareSliceWalletReplayableOperationGroups,
  toSliceWalletReplayableViemUserOperation
} from "./operation"
import { reconstructSliceWalletRotationLog } from "./reconstruct"
import { syncSliceWalletRotationLog } from "./sync"

const account = "0x1111111111111111111111111111111111111111" as Address
const creation: SliceWalletAccountCreation = {
  account,
  factory: "0x3D6D678742e276b6388fD06c1B8Ecd19e2d64C2d",
  factoryData: "0x1234"
}
const emptyLog: SliceWalletRotationLog = { account, creation, entries: [] }
const recoveryPermissionId = "0xabcdef01"

/** Fees scale with `scale`; limits grow a little with it. */
const gas = (scale: bigint): SliceWalletRotationGas => ({
  callGasLimit: 700_000n + scale,
  maxFeePerGas: 1_000_000n * scale,
  maxPriorityFeePerGas: 1_000n * scale,
  preVerificationGas: 150_000n + scale,
  verificationGasLimit: 3_000_000n
})

/** A signature that is one per (group, hash): enough for these tests. */
const fakeSign = async ({ group, hash }: { group: string; hash: Hex }) =>
  keccak256(`${hash}${toHex(group).slice(2)}` as Hex)

const sign = (
  log: SliceWalletRotationLog,
  callData: Hex,
  authority: { kind: "root" } | { kind: "permission"; permissionId: Hex } = {
    kind: "root"
  },
  chainIds: readonly number[] = [1, 10, 8453, 42_161]
) =>
  prepareSliceWalletRotation({
    account,
    authority,
    callData,
    chainIds,
    estimateGas: async (chainId) => gas(chainId === 1 ? 100n : 1n),
    log
  }).then((groups) => signSliceWalletRotation({ groups, log, sign: fakeSign }))

describe("rotation groups", () => {
  test("Ethereum signs apart; every rollup shares one operation", () => {
    expect(
      groupSliceWalletRotationChains([1, 10, 8453, 42_161, 7_777_777])
    ).toEqual([
      { chainIds: [1], group: "l1" },
      { chainIds: [10, 8453, 42_161, 7_777_777], group: "rollup" }
    ])
    expect(getSliceWalletRotationGroup(11_155_111)).toBe("l1")
  })

  test("a group's gas is the highest each chain needs", () => {
    expect(
      combineSliceWalletRotationGas([
        gas(1n),
        { ...gas(2n), verificationGasLimit: 1n }
      ])
    ).toEqual({ ...gas(2n), verificationGasLimit: 3_000_000n })
  })

  test("one hash per group, the same for every chain of it", () => {
    const nonce = getKernelReplayableRootNonceKey() << 64n
    const groups = prepareSliceWalletReplayableOperationGroups({
      account,
      callData: "0xe9ae5c53",
      chainGas: [
        { chainId: 1, gas: gas(100n) },
        { chainId: 10, gas: gas(1n) },
        { chainId: 8453, gas: gas(3n) },
        { chainId: 42_161, gas: gas(2n) }
      ],
      nonce
    })
    expect(groups.map(({ chainIds }) => chainIds)).toEqual([
      [1],
      [10, 8453, 42_161]
    ])
    const rollup = groups[1]
    expect(rollup?.userOperation).toMatchObject(gas(3n))
    expect(rollup?.hash).toBe(
      getKernelChainAgnosticUserOperationHash({
        entryPointAddress: kernelEntryPoint.address,
        userOperation: toSliceWalletReplayableViemUserOperation(
          rollup?.userOperation as SliceWalletReplayableUserOperation
        )
      })
    )
    expect(groups[0]?.hash).not.toBe(rollup?.hash)
  })

  test("refuses chain-bound, enable-mode, deploying or sponsored operations", () => {
    const base = {
      ...gas(1n),
      callData: "0x" as Hex,
      nonce: getKernelReplayableRootNonceKey() << 64n,
      sender: account,
      signature: "0x" as Hex
    }
    expect(() => getSliceWalletReplayableOperationHash(base)).not.toThrow()
    expect(() =>
      getSliceWalletReplayableOperationHash({ ...base, nonce: 0n })
    ).toThrow()
    expect(() =>
      getSliceWalletReplayableOperationHash({
        ...base,
        nonce:
          getKernelPermissionNonceKey({
            enable: true,
            permissionId: recoveryPermissionId,
            replayable: true
          }) << 64n
      })
    ).toThrow()
    expect(() =>
      getSliceWalletReplayableOperationHash({
        ...base,
        factory: creation.factory
      } as SliceWalletReplayableUserOperation)
    ).toThrow()
    expect(() =>
      getSliceWalletReplayableOperationHash({
        ...base,
        paymaster: creation.factory
      } as SliceWalletReplayableUserOperation)
    ).toThrow()
  })
})

describe("passkey signatures across chains", () => {
  const assertion = encodeSliceWalletWebAuthnAssertion({
    authenticatorData: "0x0102",
    clientDataJSON: '{"type":"webauthn.get"}',
    r: 1n,
    responseTypeLocation: 1n,
    s: 2n,
    usePrecompiled: true
  })
  const precompile = (signature: Hex) =>
    decodeAbiParameters(
      [
        { type: "bytes" },
        { type: "string" },
        { type: "uint256" },
        { type: "uint256" },
        { type: "uint256" },
        { type: "bool" }
      ],
      signature
    )[5]

  test("re-encodes a root assertion for each chain's verifier", () => {
    expect(
      precompile(
        adaptSliceWalletReplayableSignature({
          chainId: 31_337,
          signature: assertion
        })
      )
    ).toBe(false)
    expect(
      precompile(
        adaptSliceWalletReplayableSignature({
          chainId: 8453,
          signature: assertion
        })
      )
    ).toBe(true)
  })

  test("re-encodes a permission's WebAuthn signer part only", () => {
    const envelope = encodeAbiParameters(
      [{ type: "bytes[]" }],
      [["0x", assertion]]
    )
    const [parts] = decodeAbiParameters(
      [{ type: "bytes[]" }],
      adaptSliceWalletReplayableSignature({
        chainId: 31_337,
        signature: envelope
      })
    )
    expect(parts[0]).toBe("0x")
    expect(precompile(parts[1] as Hex)).toBe(false)
    const ecdsa = encodeAbiParameters(
      [{ type: "bytes[]" }],
      [["0x", "0x", pad("0x1b", { size: 65 })]]
    )
    expect(
      adaptSliceWalletReplayableSignature({ chainId: 31_337, signature: ecdsa })
    ).toBe(ecdsa)
  })
})

describe("rotation log", () => {
  test("each key's sequence runs from 0 in log order", async () => {
    const first = await sign(emptyLog, "0x01")
    const second = await sign(first, "0x02", {
      kind: "permission",
      permissionId: recoveryPermissionId
    })
    const third = await sign(second, "0x03")
    const keys = third.entries.map(({ nonce }) => splitKernelNonce(nonce))
    expect(keys).toEqual([
      { key: getKernelReplayableRootNonceKey(), sequence: 0n },
      {
        key: getKernelPermissionNonceKey({
          permissionId: recoveryPermissionId,
          replayable: true
        }),
        sequence: 0n
      },
      { key: getKernelReplayableRootNonceKey(), sequence: 1n }
    ])
    expect(third.entries[0]?.operations.map(({ group }) => group)).toEqual([
      "l1",
      "rollup"
    ])
    expect(
      getSliceWalletRotationNextNonce({
        authority: { kind: "root" },
        entries: third.entries
      })
    ).toBe((getKernelReplayableRootNonceKey() << 64n) | 2n)
  })

  test("refuses gaps, mixed operations and foreign senders", async () => {
    const log = await sign(emptyLog, "0x01")
    const entry = log.entries[0]
    if (entry === undefined) throw new Error("missing entry")
    expect(() =>
      assertSliceWalletRotationLog({
        ...log,
        entries: [{ ...entry, nonce: entry.nonce + 1n }]
      })
    ).toThrow(/skips/)
    expect(() =>
      appendSliceWalletRotationEntry(log, {
        ...entry,
        nonce: entry.nonce + 1n,
        operations: entry.operations.map((operation) => ({
          ...operation,
          userOperation: {
            ...operation.userOperation,
            nonce: entry.nonce + 1n,
            sender: creation.factory
          }
        }))
      })
    ).toThrow(/inconsistent/)
    expect(() =>
      createSliceWalletRotationEntry({ groups: [], signatures: new Map() })
    ).toThrow()
  })

  test("merges copies when one is the other's prefix, keeping every group", async () => {
    const one = await sign(emptyLog, "0x01")
    const two = await sign(one, "0x02")
    const rollupOnly: SliceWalletRotationLog = {
      ...two,
      entries: two.entries.map((entry) => ({
        ...entry,
        operations: entry.operations.filter(({ group }) => group === "rollup")
      }))
    }
    const l1Only: SliceWalletRotationLog = {
      ...one,
      entries: one.entries.map((entry) => ({
        ...entry,
        operations: entry.operations.filter(({ group }) => group === "l1")
      }))
    }
    const merged = mergeSliceWalletRotationLogs(l1Only, rollupOnly)
    expect(merged.entries).toHaveLength(2)
    expect(
      merged.entries[0]?.operations.map(({ group }) => group).sort()
    ).toEqual(["l1", "rollup"])
    const other = await sign(emptyLog, "0x99")
    expect(() => mergeSliceWalletRotationLogs(two, other)).toThrow(/disagree/)
  })

  test("plans each chain from its EntryPoint nonces", async () => {
    const log = await sign(
      await sign(await sign(emptyLog, "0x01"), "0x02", {
        kind: "permission",
        permissionId: recoveryPermissionId
      }),
      "0x03"
    )
    const rootKey = getKernelReplayableRootNonceKey()
    const permissionKey = getKernelPermissionNonceKey({
      permissionId: recoveryPermissionId,
      replayable: true
    })
    const state = (root: bigint, permission: bigint, deployed = true) => ({
      chainId: 10,
      deployed,
      nonces: new Map([
        [rootKey, (rootKey << 64n) | root],
        [permissionKey, (permissionKey << 64n) | permission]
      ])
    })
    const plan = (root: bigint, permission: bigint, deployed?: boolean) =>
      planSliceWalletRotationChain({
        entries: log.entries,
        state: state(root, permission, deployed)
      })
    expect(plan(2n, 1n)).toEqual({ chainId: 10, status: "synced" })
    expect(plan(1n, 1n)).toEqual({
      chainId: 10,
      deploy: false,
      next: 2,
      status: "behind"
    })
    expect(plan(0n, 0n, false)).toEqual({
      chainId: 10,
      deploy: true,
      next: 0,
      status: "behind"
    })
    // The permission entry applied before the root entry it follows.
    expect(plan(0n, 1n).status).toBe("diverged")
    // A replayable root nonce used outside the log.
    expect(plan(3n, 1n).status).toBe("diverged")
  })
})

/**
 * An in-memory chain: EntryPoint nonces per key, the account's code, and a
 * transaction log the reconstruction reads back.
 */
const createChain = (chainId: number) => {
  const nonces = new Map<bigint, bigint>()
  const transactions = new Map<Hex, Hex>()
  const events: {
    blockNumber: bigint
    data: Hex
    topics: Hex[]
    transactionHash: Hex
  }[] = []
  let deployed = false
  let block = 1n
  const include = (operation: SliceWalletReplayableUserOperation) => {
    const { key, sequence } = splitKernelNonce(operation.nonce)
    const next = nonces.get(key) ?? 0n
    if (sequence !== next) throw new Error("AA25 invalid account nonce")
    nonces.set(key, next + 1n)
    const viem = toSliceWalletReplayableViemUserOperation(operation)
    const transactionHash = keccak256(
      toHex(`${chainId}:${operation.nonce}:${block}`)
    )
    transactions.set(
      transactionHash,
      encodeFunctionData({
        abi: entryPoint09Abi,
        args: [[toPackedUserOperation(viem)], account],
        functionName: "handleOps"
      })
    )
    const event = getAbiItem({
      abi: entryPoint09Abi,
      name: "UserOperationEvent"
    })
    events.push({
      blockNumber: block,
      data: encodeAbiParameters(
        [
          { type: "uint256" },
          { type: "bool" },
          { type: "uint256" },
          { type: "uint256" }
        ],
        [operation.nonce, true, 1n, 1n]
      ),
      topics: encodeEventTopics({
        abi: [event],
        args: {
          paymaster: "0x0000000000000000000000000000000000000000",
          sender: account,
          userOpHash: getSliceWalletReplayableEntryPointHash({
            chainId,
            userOperation: operation
          })
        },
        eventName: "UserOperationEvent"
      }) as Hex[],
      transactionHash
    })
    block += 1n
    return transactionHash
  }
  const client = createPublicClient({
    transport: custom({
      async request({ method, params }) {
        if (method === "eth_chainId") return numberToHex(chainId)
        if (method === "eth_getCode") return deployed ? "0x01" : "0x"
        if (method === "eth_call") {
          const { args } = decodeFunctionData({
            abi: kernelEntryPointNonceAbi,
            data: params[0].data
          })
          const key = args[1]
          return encodeFunctionResult({
            abi: kernelEntryPointNonceAbi,
            functionName: "getNonce",
            result: (key << 64n) | (nonces.get(key) ?? 0n)
          })
        }
        if (method === "eth_getLogs") {
          const filter = params[0].topics as (Hex | null)[]
          return events
            .filter(({ topics }) =>
              filter.every(
                (topic, index) =>
                  topic === null ||
                  topics[index]?.toLowerCase() === topic.toLowerCase()
              )
            )
            .map((event, logIndex) => ({
              address: entryPoint09Address,
              blockHash: pad(numberToHex(event.blockNumber), { size: 32 }),
              blockNumber: numberToHex(event.blockNumber),
              data: event.data,
              logIndex: numberToHex(logIndex),
              removed: false,
              topics: event.topics,
              transactionHash: event.transactionHash,
              transactionIndex: "0x0"
            }))
        }
        if (method === "eth_getTransactionByHash") {
          const input = transactions.get(params[0])
          return input === undefined
            ? null
            : {
                blockHash: pad("0x01", { size: 32 }),
                blockNumber: "0x1",
                from: account,
                gas: "0x1",
                gasPrice: "0x1",
                hash: params[0],
                input,
                nonce: "0x0",
                r: pad("0x01", { size: 32 }),
                s: pad("0x01", { size: 32 }),
                to: entryPoint09Address,
                transactionIndex: "0x0",
                type: "0x0",
                v: "0x1b",
                value: "0x0"
              }
        }
        throw new Error(`Unexpected chain request: ${method}`)
      }
    })
  })
  const payer: SliceWalletRotationPayer = {
    deploy: async () => {
      deployed = true
    },
    submit: async (operation) => ({
      success: true,
      transactionHash: include(operation)
    })
  }
  return {
    chainId,
    client,
    include,
    payer,
    setDeployed: () => {
      deployed = true
    }
  }
}

describe("syncing the log", () => {
  test("deploys where missing and applies every entry in order, everywhere", async () => {
    const log = await sign(
      await sign(await sign(emptyLog, "0x01"), "0x02", {
        kind: "permission",
        permissionId: recoveryPermissionId
      }),
      "0x03"
    )
    const chains = [createChain(1), createChain(10), createChain(8453)]
    // Base already took the first entry.
    chains[2]?.setDeployed()
    const first = log.entries[0]
    if (first === undefined) throw new Error("missing entry")
    chains[2]?.include(
      getSliceWalletRotationOperation({
        chainId: 8453,
        entry: first
      }) as SliceWalletReplayableUserOperation
    )
    const applied: string[] = []
    const outcomes = await syncSliceWalletRotationLog({
      log,
      onApplied: ({ chainId, position }) =>
        applied.push(`${chainId}:${position}`),
      targets: chains.map(({ chainId, client, payer }) => ({
        chainId,
        client,
        payer
      }))
    })
    expect(outcomes).toEqual([
      { applied: 3, chainId: 1, status: "synced" },
      { applied: 3, chainId: 10, status: "synced" },
      { applied: 3, chainId: 8453, status: "synced" }
    ])
    expect(applied.filter((item) => item.startsWith("8453:"))).toEqual([
      "8453:1",
      "8453:2"
    ])
  })

  test("reports a chain it can't pay, deploy or follow", async () => {
    const log = await sign(emptyLog, "0x01")
    const unpaid = createChain(10)
    const undeployable = createChain(8453)
    const unfunded = createChain(42_161)
    unfunded.setDeployed()
    const hijacked = createChain(7_777_777)
    hijacked.setDeployed()
    const entry = log.entries[0]
    if (entry === undefined) throw new Error("missing entry")
    const outcomes = await syncSliceWalletRotationLog({
      log,
      targets: [
        { chainId: 10, client: unpaid.client, payer: null },
        {
          chainId: 8453,
          client: undeployable.client,
          payer: { submit: undeployable.payer.submit }
        },
        {
          chainId: 42_161,
          client: unfunded.client,
          payer: {
            submit: async () => {
              throw new SliceWalletRotationUnfundedError({
                chainId: 42_161,
                message: "Needs ETH.",
                shortfall: 1n
              })
            }
          }
        },
        {
          chainId: 7_777_777,
          client: hijacked.client,
          payer: {
            // The old root takes the replayable nonce first.
            submit: async (operation) => {
              hijacked.include({ ...operation, callData: "0xdead" })
              return hijacked.payer.submit(operation)
            }
          }
        }
      ]
    })
    expect(outcomes.map(({ status }) => status)).toEqual([
      "unpaid",
      "undeployed",
      "unfunded",
      "diverged"
    ])
  })
})

describe("a lost confirmation", () => {
  test("counts an entry the chain mined though the payer gave up on it", async () => {
    const log = await sign(emptyLog, "0x01")
    const chain = createChain(8453)
    chain.setDeployed()
    const [outcome] = await syncSliceWalletRotationLog({
      log,
      targets: [
        {
          chainId: 8453,
          client: chain.client,
          payer: {
            submit: async (operation) => {
              chain.include(operation)
              throw new Error("Timed out waiting for the receipt.")
            }
          }
        }
      ]
    })
    expect(outcome).toEqual({ applied: 1, chainId: 8453, status: "synced" })
  })
})

describe("rebuilding the log from chain data", () => {
  test("joins each chain's handleOps history into the log", async () => {
    const log = await sign(
      await sign(await sign(emptyLog, "0x01"), "0x02", {
        kind: "permission",
        permissionId: recoveryPermissionId
      }),
      "0x03"
    )
    const ethereum = createChain(1)
    const base = createChain(8453)
    const optimism = createChain(10)
    // Ethereum applied the first two entries, Base all three, Optimism none.
    for (const [chain, count] of [
      [ethereum, 2],
      [base, 3]
    ] as const) {
      chain.setDeployed()
      for (const entry of log.entries.slice(0, count))
        chain.include(
          getSliceWalletRotationOperation({
            chainId: chain.chainId,
            entry
          }) as SliceWalletReplayableUserOperation
        )
    }
    const rebuilt = await reconstructSliceWalletRotationLog({
      account,
      chains: [ethereum, base, optimism].map(({ chainId, client }) => ({
        chainId,
        client
      })),
      creation
    })
    expect(rebuilt.diverged).toEqual([])
    expect(rebuilt.log.entries).toHaveLength(3)
    expect(
      rebuilt.log.entries.map(({ operations }) =>
        operations.map(({ group }) => group).sort()
      )
    ).toEqual([["l1", "rollup"], ["l1", "rollup"], ["rollup"]])
    for (const [position, entry] of rebuilt.log.entries.entries()) {
      const original = log.entries[position]
      for (const { group, userOperation } of entry.operations)
        expect(userOperation).toEqual(
          original?.operations.find((candidate) => candidate.group === group)
            ?.userOperation as SliceWalletReplayableUserOperation
        )
    }
    // Replaying the rebuilt log brings Optimism up without a signature.
    const outcomes = await syncSliceWalletRotationLog({
      log: rebuilt.log,
      targets: [optimism].map(({ chainId, client, payer }) => ({
        chainId,
        client,
        payer
      }))
    })
    expect(outcomes).toEqual([{ applied: 3, chainId: 10, status: "synced" }])
  })
})
