import { describe, expect, test } from "bun:test"
import {
  type Address,
  createPublicClient,
  createWalletClient,
  custom,
  decodeAbiParameters,
  decodeFunctionData,
  encodeAbiParameters,
  encodeEventTopics,
  encodeFunctionData,
  encodeFunctionResult,
  erc20Abi,
  getAbiItem,
  type Hex,
  keccak256,
  numberToHex,
  pad,
  slice,
  toHex,
  zeroAddress
} from "viem"
import {
  entryPoint09Abi,
  entryPoint09Address,
  getUserOperationHash,
  toPackedUserOperation
} from "viem/account-abstraction"
import { privateKeyToAccount } from "viem/accounts"
import { base } from "viem/chains"
import { getSliceWalletDevicePermissionId } from "../deviceValidator"
import { decodeKernelCalls, encodeKernelCalls } from "../kernel/execution"
import { encodeSliceWalletWebAuthnAssertion } from "../p256"
import { encodeSliceWalletWebAuthnSignerData } from "../permissionSigners"
import { buildSliceWalletChangeRecordCall } from "../protocol/accountChangeLog"
import { sliceWalletKernelAddresses } from "../protocol/constants"
import {
  encodeKernelInstallPackagesCall,
  encodeKernelPermissionUninstallCalls,
  getKernelChainAgnosticUserOperationHash,
  getKernelPermissionInstalls,
  getKernelPermissionNonceKey,
  getKernelReplayableRootNonceKey,
  kernelAccountAbi,
  kernelEntryPoint,
  kernelEntryPointNonceAbi,
  kernelValidationInfoAbi,
  splitKernelNonce
} from "../protocol/kernel"
import type { SliceKernelPermissionData } from "../protocol/types/kernel"
import {
  buildRecoveryProposalCall,
  buildRecoveryRotationCalls,
  sliceWalletRecoveryOperationGas
} from "../recovery"
import { isSliceWalletRecoveryDiscoveryLogFilter } from "../rpc/recoveryRpc"
import type {
  SliceWalletAccountCreation,
  SliceWalletReplayableUserOperation,
  SliceWalletRotationGas,
  SliceWalletRotationLog,
  SliceWalletRotationPayer
} from "../types/rotation"
import { prepareSliceWalletRotation, signSliceWalletRotation } from "./change"
import { createSliceWalletRotationCheckpoints } from "./checkpoint"
import { getSliceWalletAccountCreation } from "./creation"
import {
  SliceWalletRotationHistoryError,
  SliceWalletRotationRelayRequiredError,
  SliceWalletRotationUnfundedError
} from "./errors"
import {
  appendSliceWalletRotationEntry,
  assertSliceWalletRotationLog,
  getSliceWalletRotationEntryBurns,
  getSliceWalletRotationNextNonce,
  mergeSliceWalletRotationLogs,
  planSliceWalletRotationChain
} from "./log"
import {
  adaptSliceWalletReplayableSignature,
  buildSliceWalletRotationNonceBurnCall,
  combineSliceWalletRotationGas,
  createSliceWalletRotationEntry,
  getSliceWalletReplayableOperationHash,
  getSliceWalletRotationGroup,
  getSliceWalletRotationNonceKey,
  getSliceWalletRotationOperation,
  groupSliceWalletRotationChains,
  prepareSliceWalletReplayableOperationGroups,
  toSliceWalletReplayableViemUserOperation
} from "./operation"
import {
  createSliceWalletBundlerRotationPayer,
  createSliceWalletEoaRotationPayer,
  SliceWalletRotationPayerRefusalError
} from "./payers"
import {
  readSliceWalletChainRotations,
  reconstructSliceWalletRotationLog
} from "./reconstruct"
import { syncSliceWalletRotationLog } from "./sync"
import { changeRecordVariants } from "./test/changeRecordVariants"

const recoveryPermissionId = "0xabcdef01"
const userOperationEventTopic = encodeEventTopics({
  abi: entryPoint09Abi,
  eventName: "UserOperationEvent"
})[0]
/**
 * The account, created with recovery: its guardians' permission, whose key
 * can change the account from the start.
 */
const creation: SliceWalletAccountCreation = getSliceWalletAccountCreation({
  chainId: 8453,
  credential: {
    credentialIdHash: pad("0x01", { size: 32 }),
    publicKey: `0x04${"11".repeat(64)}`
  },
  index: 0n,
  initConfig: [
    {
      internalData: `${recoveryPermissionId}e9ae5c53`,
      module: sliceWalletKernelAddresses.weightedEcdsaSigner,
      moduleData: "0x",
      moduleType: 6n
    }
  ]
})
const account: Address = creation.account
const emptyLog: SliceWalletRotationLog = { account, creation, entries: [] }
type Call = { data: Hex; to: Address; value: bigint }
type Authority = { kind: "root" } | { kind: "permission"; permissionId: Hex }
/**
 * A change's calls, as the root may sign any: one call, told apart by its
 * bytes.
 */
const mark = (data: Hex): Call[] => [
  { data, to: "0x3333333333333333333333333333333333333333", value: 0n }
]
/** A rotation of the root to the `marker`th passkey. */
const rotation = (marker: number): Call[] =>
  buildRecoveryRotationCalls({
    credentialIdHash: pad(toHex(marker), { size: 32 }),
    publicKey: `0x04${toHex(marker, { size: 1 }).slice(2).repeat(64)}`
  })
/**
 * What a recovery permission signs replayably: its execution, that rotation
 * alone, with no record. A permission's other replayable operation (an
 * app's or agent's) isn't the account's change.
 */
const permissionChange = (marker: number) => encodeKernelCalls(rotation(marker))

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

const everyChain = [1, 10, 8453, 42_161]

/** A change the root or a device signs: its calls, then its record. */
const sign = (
  log: SliceWalletRotationLog,
  calls: readonly Call[],
  authority: Authority = { kind: "root" }
) =>
  prepareSliceWalletRotation({
    account,
    authority,
    calls,
    chainIds: everyChain,
    estimateGas: async (chainId) => gas(chainId === 1 ? 100n : 1n),
    log
  }).then((groups) => signSliceWalletRotation({ groups, log, sign: fakeSign }))

/**
 * Any other replayable operation, its callData as it is: a recovery's (the
 * guardians' proposal or execution, which carry no record), an app's, or
 * one the SDK never builds.
 */
const signOperation = (
  log: SliceWalletRotationLog,
  callData: Hex,
  authority: Authority = { kind: "root" }
) =>
  signSliceWalletRotation({
    groups: prepareSliceWalletReplayableOperationGroups({
      account,
      callData,
      chainGas: everyChain.map((chainId) => ({
        chainId,
        gas: gas(chainId === 1 ? 100n : 1n)
      })),
      nonce: getSliceWalletRotationNextNonce({
        authority,
        entries: log.entries
      })
    }),
    log,
    sign: fakeSign
  })

/** Each entry's callData, whatever case a single call's address came in. */
const callDataOf = (log: SliceWalletRotationLog) =>
  log.entries.map(({ callData }) => callData.toLowerCase())

describe("rotation groups", () => {
  test("Ethereum signs apart; every rollup shares one operation", () => {
    expect(
      groupSliceWalletRotationChains([1, 10, 8453, 42_161, 7_777_777])
    ).toEqual([
      { chainIds: [1], group: "l1" },
      { chainIds: [10, 8453, 42_161, 7_777_777], group: "rollup" }
    ])
    expect(getSliceWalletRotationGroup(31_337)).toBe("development")
  })

  test("never prepares one change for development and production chains", () => {
    expect(() =>
      prepareSliceWalletReplayableOperationGroups({
        account,
        callData: "0xe9ae5c53",
        chainGas: [
          { chainId: 31_337, gas: gas(1n) },
          { chainId: 8453, gas: gas(1n) }
        ],
        nonce: getKernelReplayableRootNonceKey() << 64n
      })
    ).toThrow(/development and production/)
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
    const first = await sign(emptyLog, mark("0x01"))
    const second = await signOperation(first, permissionChange(2), {
      kind: "permission",
      permissionId: recoveryPermissionId
    })
    const third = await sign(second, mark("0x03"))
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
    const log = await sign(emptyLog, mark("0x01"))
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
    const one = await sign(emptyLog, mark("0x01"))
    const two = await sign(one, mark("0x02"))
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
    const other = await sign(emptyLog, mark("0x99"))
    expect(() => mergeSliceWalletRotationLogs(two, other)).toThrow(/disagree/)
  })

  test("plans each chain from its EntryPoint nonces", async () => {
    const log = await sign(
      await signOperation(
        await sign(emptyLog, mark("0x01")),
        permissionChange(2),
        { kind: "permission", permissionId: recoveryPermissionId }
      ),
      mark("0x03")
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
    address: Address
    blockNumber: bigint
    data: Hex
    topics: Hex[]
    transactionHash: Hex
  }[] = []
  let deployed = false
  let block = 1n
  /** How far behind the head the chain's finalized block is. */
  let finalizedLag = 0n
  /** Where each read of the account's operations started. */
  const operationLogsFrom: bigint[] = []
  /** Permissions Kernel holds, by id: until a block, when later removed. */
  const validations = new Map<
    string,
    { policies: readonly Address[]; signer: Address; until?: bigint }
  >()
  /** An RPC's faults, for the fail-closed tests. */
  const faults = {
    dropOperationLogs: false,
    failOperationLogs: false,
    /** Transactions that reverted. */
    reverted: false,
    /** The calldata served holds another operation than the event's. */
    tamperCallData: false,
    /** Transactions served as sent to another contract. */
    wrongTarget: false
  }
  const include = (
    operation: SliceWalletReplayableUserOperation,
    {
      paymaster,
      success = true
    }: {
      /** A sponsored operation: its paymaster, in its bytes and its hash. */
      paymaster?: Address
      /** False when its calls reverted: its nonce is used, nothing ran. */
      success?: boolean
    } = {}
  ) => {
    const { key, sequence } = splitKernelNonce(operation.nonce)
    const next = nonces.get(key) ?? 0n
    if (sequence !== next) throw new Error("AA25 invalid account nonce")
    nonces.set(key, next + 1n)
    // Executes the operation's burns, as EntryPoint.incrementNonce would.
    for (const burned of success
      ? getSliceWalletRotationEntryBurns({
          callData: operation.callData,
          nonce: operation.nonce,
          operations: []
        })
      : [])
      nonces.set(burned, (nonces.get(burned) ?? 0n) + 1n)
    const viem = {
      ...toSliceWalletReplayableViemUserOperation(operation),
      ...(paymaster === undefined
        ? {}
        : {
            paymaster,
            paymasterData: "0x" as Hex,
            paymasterPostOpGasLimit: 0n,
            paymasterVerificationGasLimit: 100_000n
          })
    }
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
      address: entryPoint09Address,
      blockNumber: block,
      data: encodeAbiParameters(
        [
          { type: "uint256" },
          { type: "bool" },
          { type: "uint256" },
          { type: "uint256" }
        ],
        [operation.nonce, success, 1n, 1n]
      ),
      topics: encodeEventTopics({
        abi: [event],
        args: {
          paymaster: "0x0000000000000000000000000000000000000000",
          sender: account,
          userOpHash: getUserOperationHash({
            chainId,
            entryPointAddress: entryPoint09Address,
            entryPointVersion: "0.9",
            userOperation: viem
          })
        },
        eventName: "UserOperationEvent"
      }) as Hex[],
      transactionHash
    })
    block += 1n
    return transactionHash
  }
  const setDeployed = () => {
    if (deployed) return
    deployed = true
    // KernelFactory's direct deployment, as the EOA payer sends it.
    events.push({
      address: sliceWalletKernelAddresses.factory,
      blockNumber: block,
      data: "0x",
      topics: [
        keccak256(toHex("KernelDeployed(address)")),
        pad(account, { size: 32 })
      ],
      transactionHash: keccak256(toHex(`${chainId}:deploy`))
    })
    block += 1n
  }
  const client = createPublicClient({
    transport: custom({
      async request({ method, params }) {
        if (method === "eth_chainId") return numberToHex(chainId)
        if (method === "eth_getCode") return deployed ? "0x01" : "0x"
        if (method === "eth_call") {
          if (params[0].to.toLowerCase() === account.toLowerCase()) {
            // Kernel's record of a permission, as of the block asked for.
            const { args: validation } = decodeFunctionData({
              abi: kernelValidationInfoAbi,
              data: params[0].data
            })
            const permissionId = slice(validation[0], 1, 5).toLowerCase()
            const installed = validations.get(permissionId)
            const at = params[1] === "latest" ? block : BigInt(params[1])
            const live =
              installed !== undefined &&
              (installed.until === undefined || at <= installed.until)
            return encodeFunctionResult({
              abi: kernelValidationInfoAbi,
              functionName: "validationInfo",
              result: {
                installed: live,
                nonce: 1,
                policies: live ? [...(installed?.policies ?? [])] : [],
                scopedExecutionHook: zeroAddress,
                signer: live ? (installed?.signer ?? zeroAddress) : zeroAddress
              }
            })
          }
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
        if (method === "eth_blockNumber") return numberToHex(block)
        if (method === "eth_getBlockByNumber") {
          // Only "finalized" is asked for: `finalizedLag` blocks behind the
          // last complete one (`block` is the one being built).
          const number =
            params[0] === "finalized" ? block - 1n - finalizedLag : block
          return {
            baseFeePerGas: "0x1",
            difficulty: "0x0",
            extraData: "0x",
            gasLimit: "0x1c9c380",
            gasUsed: "0x0",
            hash: pad(numberToHex(number), { size: 32 }),
            logsBloom: `0x${"00".repeat(256)}`,
            miner: zeroAddress,
            nonce: "0x0000000000000000",
            number: numberToHex(number),
            parentHash: pad("0x0", { size: 32 }),
            timestamp: numberToHex(number),
            transactions: []
          }
        }
        if (method === "eth_getLogs") {
          const filter = params[0].topics as (Hex | null)[]
          const from = params[0].fromBlock
          const to = params[0].toBlock
          if (filter[0] === userOperationEventTopic && from !== "earliest")
            operationLogsFrom.push(BigInt(from))
          // The relay's bound, as Slice's RPC enforces it.
          if (!isSliceWalletRecoveryDiscoveryLogFilter(params[0]))
            throw new Error("A log query outside the relay's bounds.")
          const operationLogs =
            params[0].address.toLowerCase() ===
              entryPoint09Address.toLowerCase() && filter[1] === null
          if (operationLogs && faults.failOperationLogs)
            throw new Error("The node timed out.")
          if (operationLogs && faults.dropOperationLogs) return []
          return events
            .filter(
              ({ address, blockNumber, topics }) =>
                address.toLowerCase() === params[0].address.toLowerCase() &&
                (from === "earliest" || blockNumber >= BigInt(from)) &&
                (to === "latest" || blockNumber <= BigInt(to)) &&
                filter.every(
                  (topic, index) =>
                    topic === null ||
                    topics[index]?.toLowerCase() === topic.toLowerCase()
                )
            )
            .map((event, logIndex) => ({
              address: event.address,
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
        if (method === "eth_getTransactionReceipt") {
          const hash = params[0] as Hex
          if (!transactions.has(hash)) return null
          return {
            blockHash: pad("0x01", { size: 32 }),
            blockNumber: "0x1",
            contractAddress: null,
            cumulativeGasUsed: "0x1",
            effectiveGasPrice: "0x1",
            from: account,
            gasUsed: "0x1",
            logs: events
              .filter(({ transactionHash }) => transactionHash === hash)
              .map((event, logIndex) => ({
                address: event.address,
                blockHash: pad("0x01", { size: 32 }),
                blockNumber: numberToHex(event.blockNumber),
                data: event.data,
                logIndex: numberToHex(logIndex),
                removed: false,
                topics: event.topics,
                transactionHash: event.transactionHash,
                transactionIndex: "0x0"
              })),
            logsBloom: `0x${"00".repeat(256)}`,
            status: faults.reverted ? "0x0" : "0x1",
            to: entryPoint09Address,
            transactionHash: hash,
            transactionIndex: "0x0",
            type: "0x0"
          }
        }
        if (method === "eth_getTransactionByHash") {
          const served = transactions.get(params[0])
          const input =
            served === undefined || !faults.tamperCallData
              ? served
              : (() => {
                  const { args } = decodeFunctionData({
                    abi: entryPoint09Abi,
                    data: served
                  })
                  const [ops, beneficiary] = args as unknown as [
                    { callData: Hex }[],
                    Address
                  ]
                  return encodeFunctionData({
                    abi: entryPoint09Abi,
                    args: [
                      ops.map((op) => ({ ...op, callData: "0xdead" })) as never,
                      beneficiary
                    ],
                    functionName: "handleOps"
                  })
                })()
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
                to: faults.wrongTarget
                  ? "0x3333333333333333333333333333333333333333"
                  : entryPoint09Address,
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
  let submitted = 0
  const payer: SliceWalletRotationPayer = {
    deploy: async () => {
      setDeployed()
    },
    submit: async (operation) => {
      submitted += 1
      return { success: true, transactionHash: include(operation) }
    }
  }
  return {
    /** The nonce moves with no operation anyone can read. */
    bumpNonce: (key: bigint) => nonces.set(key, (nonces.get(key) ?? 0n) + 1n),
    /** The last block reorganized away: its operation and its nonce gone. */
    dropLast: () => {
      const last = events.findLast(
        ({ topics }) => topics[0] === userOperationEventTopic
      )
      if (last === undefined) return
      events.splice(events.indexOf(last), 1)
      transactions.delete(last.transactionHash)
      const [nonce] = decodeAbiParameters([{ type: "uint256" }], last.data)
      const { key } = splitKernelNonce(nonce)
      nonces.set(key, (nonces.get(key) ?? 1n) - 1n)
    },
    operationLogsFrom,
    setFinalizedLag: (lag: bigint) => {
      finalizedLag = lag
    },
    chainId,
    client,
    /** Code with no deployment log: another factory, or a pruned node. */
    deployWithoutLog: () => {
      deployed = true
    },
    faults,
    include,
    payer,
    /** How many operations the chain's payer sent. */
    sentCount: () => submitted,
    /** Kernel holds a permission, until `until` when it was later removed. */
    setValidation: (
      permissionId: Hex,
      validation: {
        policies: readonly Address[]
        signer: Address
        until?: bigint
      }
    ) => validations.set(permissionId.toLowerCase(), validation),
    setDeployed: () => setDeployed()
  }
}

describe("syncing the log", () => {
  test("deploys where missing and applies every entry in order, everywhere", async () => {
    const log = await sign(
      await signOperation(
        await sign(emptyLog, mark("0x01")),
        permissionChange(2),
        { kind: "permission", permissionId: recoveryPermissionId }
      ),
      mark("0x03")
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
    const outcomes = await syncSliceWalletRotationLog({
      log,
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
    // Base ran only the two entries it lacked.
    expect(chains[2]?.sentCount()).toBe(2)
  })

  test("reports a chain it can't pay, deploy or follow", async () => {
    const log = await sign(emptyLog, mark("0x01"))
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
    const log = await sign(emptyLog, mark("0x01"))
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
  test("reads a history again right after a send, past any cached head", async () => {
    const log = await sign(
      await sign(await sign(emptyLog, mark("0x01")), mark("0x02")),
      mark("0x03")
    )
    const chain = createChain(8453)
    chain.setDeployed()
    const read = () =>
      reconstructSliceWalletRotationLog({
        account,
        chains: [{ chainId: chain.chainId, client: chain.client }],
        creation
      })
    chain.include(operationFor(8453, log.entries[0]))
    expect((await read()).log.entries).toHaveLength(1)
    // Mined a moment later, blocks past the head read before: the same
    // client, well within its cache time.
    chain.include(operationFor(8453, log.entries[1]))
    chain.include(operationFor(8453, log.entries[2]))
    const again = await read()
    expect(again.unreadable).toEqual([])
    expect(again.log.entries).toHaveLength(3)
  })

  test("joins each chain's handleOps history into the log", async () => {
    const log = await sign(
      await signOperation(
        await sign(emptyLog, mark("0x01")),
        permissionChange(2),
        { kind: "permission", permissionId: recoveryPermissionId }
      ),
      mark("0x03")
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
    expect(rebuilt.chains.map(({ status }) => status)).toEqual([
      "behind",
      "behind",
      "behind"
    ])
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

const root = { kind: "root" } as const
const recovery = {
  kind: "permission",
  permissionId: recoveryPermissionId
} as const

const targetsOf = (chains: readonly ReturnType<typeof createChain>[]) =>
  chains.map(({ chainId, client, payer }) => ({ chainId, client, payer }))

const operationFor = (
  chainId: number,
  entry: SliceWalletRotationLog["entries"][number] | undefined
) => {
  if (entry === undefined) throw new Error("missing entry")
  return getSliceWalletRotationOperation({
    chainId,
    entry
  }) as SliceWalletReplayableUserOperation
}

/**
 * A device passkey's permission (sudo, a WebAuthn signer): the call that
 * installs it, the key it then signs changes on, and the calls that remove
 * it.
 */
const devicePermission = (marker: Hex) => {
  const credentialIdHash = pad(marker, { size: 32 })
  const permission: SliceKernelPermissionData = {
    id: getSliceWalletDevicePermissionId(credentialIdHash),
    policies: [
      {
        address: sliceWalletKernelAddresses.sudoPolicy,
        data: "0x",
        kind: "sudo"
      }
    ],
    signer: {
      address: sliceWalletKernelAddresses.webAuthnSigner,
      data: encodeSliceWalletWebAuthnSignerData({
        credentialIdHash,
        publicKey: `0x04${marker.slice(2).repeat(64)}`
      })
    }
  }
  return {
    authority: { kind: "permission", permissionId: permission.id } as const,
    install: {
      data: encodeKernelInstallPackagesCall(
        getKernelPermissionInstalls(permission)
      ),
      to: account,
      value: 0n
    },
    uninstall: encodeKernelPermissionUninstallCalls(account, permission)
  }
}

describe("a forged or stale log", () => {
  test("never carries an attacker's branch to another chain", async () => {
    const first = await sign(emptyLog, mark("0x01"))
    const user = await sign(first, mark("0x02"))
    // The stolen root signs another change in the user's second entry's place.
    const attacker = await sign(first, mark("0xbad0"))
    const anchor = createChain(8453)
    const forked = createChain(10)
    const lagging = createChain(42_161)
    for (const chain of [anchor, forked]) chain.setDeployed()
    for (const entry of user.entries) anchor.include(operationFor(8453, entry))
    for (const entry of attacker.entries)
      forked.include(operationFor(10, entry))
    lagging.setDeployed()
    lagging.include(operationFor(42_161, first.entries[0]))

    // The user's key holds authority on Base: its history is the log.
    const anchored = await reconstructSliceWalletRotationLog({
      account,
      anchorChainIds: [8453],
      chains: targetsOf([anchor, forked, lagging]),
      creation
    })
    expect(callDataOf(anchored.log)).toEqual(callDataOf(user))
    expect(anchored.chains).toEqual([
      { chainId: 8453, status: "behind" },
      { chainId: 10, status: "forked" },
      { chainId: 42_161, status: "behind" }
    ])
    const outcomes = await syncSliceWalletRotationLog({
      histories: anchored.histories,
      log: anchored.log,
      targets: targetsOf([anchor, forked, lagging])
    })
    expect(outcomes.map(({ status }) => status)).toEqual([
      "synced",
      "diverged",
      "synced"
    ])
    const rebuilt = await reconstructSliceWalletRotationLog({
      account,
      chains: targetsOf([lagging]),
      creation
    })
    expect(callDataOf(rebuilt.log)).toEqual(callDataOf(user))

    // Without an anchor, a lone history can't be told from a forger's (flows
    // always anchor on chains where the acting key holds authority); where
    // histories contradict each other, only what they agree on is replayed.
    const agreed = await reconstructSliceWalletRotationLog({
      account,
      chains: targetsOf([forked, createChain(1)]),
      creation
    })
    expect(callDataOf(agreed.log)).toEqual(callDataOf(attacker))
    const contested = await reconstructSliceWalletRotationLog({
      account,
      chains: targetsOf([anchor, forked]),
      creation
    })
    expect(callDataOf(contested.log)).toEqual(callDataOf(first))
  })

  test("refuses anchors that disagree", async () => {
    const first = await sign(emptyLog, mark("0x01"))
    const user = await sign(first, mark("0x02"))
    const attacker = await sign(first, mark("0xbad0"))
    const base = createChain(8453)
    const optimism = createChain(10)
    for (const [chain, log] of [
      [base, user],
      [optimism, attacker]
    ] as const) {
      chain.setDeployed()
      for (const entry of log.entries)
        chain.include(operationFor(chain.chainId, entry))
    }
    expect(
      reconstructSliceWalletRotationLog({
        account,
        anchorChainIds: [8453, 10],
        chains: targetsOf([base, optimism]),
        creation
      })
    ).rejects.toThrow(/disagrees/)
  })

  test("sends nothing where the chain ran more than a stale log holds", async () => {
    const first = await sign(emptyLog, mark("0x01"))
    const current = await sign(first, mark("0x02"))
    const chain = createChain(8453)
    chain.setDeployed()
    for (const entry of current.entries)
      chain.include(operationFor(8453, entry))
    let submitted = 0
    const [outcome] = await syncSliceWalletRotationLog({
      log: await sign(first, mark("0x03")),
      targets: [
        {
          chainId: 8453,
          client: chain.client,
          payer: {
            submit: async (operation) => {
              submitted += 1
              return chain.payer.submit(operation)
            }
          }
        }
      ]
    })
    expect(outcome?.status).toBe("diverged")
    expect(submitted).toBe(0)
  })

  test("drops a stale journal and keeps one that continues the log", async () => {
    const first = await sign(emptyLog, mark("0x01"))
    const second = await sign(first, mark("0x02"))
    const chain = createChain(8453)
    chain.setDeployed()
    chain.include(operationFor(8453, first.entries[0]))
    const continued = await reconstructSliceWalletRotationLog({
      account,
      chains: targetsOf([chain]),
      creation,
      journal: second.entries
    })
    expect(continued.log.entries).toHaveLength(2)
    // The device's own l1 operation joins the entry Base ran.
    expect(
      continued.log.entries[0]?.operations.map(({ group }) => group).sort()
    ).toEqual(["l1", "rollup"])
    const stale = await reconstructSliceWalletRotationLog({
      account,
      chains: targetsOf([chain]),
      creation,
      journal: (await sign(emptyLog, mark("0x99"))).entries
    })
    expect(callDataOf(stale.log)).toEqual(callDataOf(first))
  })

  test("refuses an operation of another account before any payer runs", async () => {
    const log = await sign(emptyLog, mark("0x01"))
    const entry = log.entries[0]
    if (entry === undefined) throw new Error("missing entry")
    const forged: SliceWalletRotationLog = {
      ...log,
      entries: [
        {
          ...entry,
          operations: entry.operations.map((operation) => ({
            ...operation,
            userOperation: {
              ...operation.userOperation,
              sender: "0x2222222222222222222222222222222222222222"
            }
          }))
        }
      ]
    }
    const chain = createChain(8453)
    expect(
      syncSliceWalletRotationLog({
        log: forged,
        targets: targetsOf([chain])
      })
    ).rejects.toThrow(/inconsistent/)
  })
})

describe("cancelling a recovery everywhere", () => {
  const proposal = (log: SliceWalletRotationLog) =>
    signOperation(log, permissionChange(11), recovery)
  const cancel = (log: SliceWalletRotationLog, withProposal: boolean) =>
    sign(
      log,
      [
        ...(withProposal ? mark("0xcafe") : []),
        buildSliceWalletRotationNonceBurnCall(recovery)
      ],
      root
    )

  test("a burn moves the recovery key's sequence and the log accounts for it", async () => {
    const proposed = await proposal(emptyLog)
    const cancelled = await cancel(proposed, true)
    expect(
      getSliceWalletRotationEntryBurns(cancelled.entries[1] as never)
    ).toEqual([
      getKernelPermissionNonceKey({
        permissionId: recoveryPermissionId,
        replayable: true
      })
    ])
    // The next recovery proposal takes the sequence after the burn.
    expect(
      splitKernelNonce(
        getSliceWalletRotationNextNonce({
          authority: recovery,
          entries: cancelled.entries
        })
      ).sequence
    ).toBe(2n)
    const later = await proposal(cancelled)
    expect(splitKernelNonce(later.entries[2]?.nonce ?? 0n).sequence).toBe(2n)
  })

  test("a signed proposal can't start a recovery on a chain it never reached", async () => {
    const proposed = await proposal(emptyLog)
    const cancelled = await cancel(proposed, true)
    const signedProposal = operationFor(10, proposed.entries[0])
    // Base ran the proposal; Optimism never saw it.
    const base = createChain(8453)
    const optimism = createChain(10)
    for (const chain of [base, optimism]) chain.setDeployed()
    base.include(operationFor(8453, proposed.entries[0]))
    const outcomes = await syncSliceWalletRotationLog({
      log: cancelled,
      targets: targetsOf([base, optimism])
    })
    expect(outcomes.map(({ status }) => status)).toEqual(["synced", "synced"])
    // Replaying the signed proposal now finds its nonce used on both.
    expect(() => optimism.include(signedProposal)).toThrow(/AA25/)
    expect(() => base.include(operationFor(8453, proposed.entries[0]))).toThrow(
      /AA25/
    )
  })

  test("a proposal never sent anywhere dies with the burn", async () => {
    const proposed = await proposal(emptyLog)
    // The owner cancels knowing of no proposal: the burn alone.
    const cancelled = await cancel(emptyLog, false)
    const chain = createChain(42_161)
    chain.setDeployed()
    const [outcome] = await syncSliceWalletRotationLog({
      log: cancelled,
      targets: targetsOf([chain])
    })
    expect(outcome?.status).toBe("synced")
    expect(() =>
      chain.include(operationFor(42_161, proposed.entries[0]))
    ).toThrow(/AA25/)
  })

  test("a chain whose burn didn't run is reported, not trusted", async () => {
    const cancelled = await cancel(emptyLog, false)
    const entry = cancelled.entries[0]
    if (entry === undefined) throw new Error("missing entry")
    const rootKey = getKernelReplayableRootNonceKey()
    const recoveryKey = getKernelPermissionNonceKey({
      permissionId: recoveryPermissionId,
      replayable: true
    })
    // The cancel's nonce is used, but its calls (the burn) reverted.
    expect(
      planSliceWalletRotationChain({
        entries: cancelled.entries,
        state: {
          chainId: 10,
          deployed: true,
          nonces: new Map([
            [rootKey, (rootKey << 64n) | 1n],
            [recoveryKey, recoveryKey << 64n]
          ])
        }
      }).status
    ).toBe("diverged")
  })
})

describe("a payer's key", () => {
  const signerKey =
    "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"
  const recorded: string[] = []
  const walletClient = createWalletClient({
    account: privateKeyToAccount(signerKey),
    chain: base,
    transport: custom({
      async request({ method }) {
        recorded.push(method)
        throw new Error(`The payer reached the network: ${method}.`)
      }
    })
  })
  const payer = createSliceWalletEoaRotationPayer({
    account,
    chainId: 8453,
    client: createPublicClient({
      chain: base,
      transport: custom({
        async request({ method }) {
          recorded.push(method)
          throw new Error(`The payer reached the network: ${method}.`)
        }
      })
    }),
    walletClient
  })
  const refuses = async (run: () => Promise<unknown>) => {
    recorded.length = 0
    await expect(run()).rejects.toThrow(SliceWalletRotationPayerRefusalError)
    expect(recorded).toEqual([])
  }

  test("deploys only Slice's KernelFactory deploy of its own account", async () => {
    const other = getSliceWalletAccountCreation({
      chainId: 8453,
      credential: {
        credentialIdHash: pad("0x02", { size: 32 }),
        publicKey: `0x04${"22".repeat(64)}`
      },
      index: 0n
    })
    const approve = encodeFunctionData({
      abi: erc20Abi,
      args: [account, 1n],
      functionName: "approve"
    })
    const usdc = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" as Address
    // A forged factory.
    await refuses(
      () => payer.deploy?.({ ...creation, factory: usdc }) as Promise<void>
    )
    // Another selector at the factory.
    await refuses(
      () =>
        payer.deploy?.({ ...creation, factoryData: approve }) as Promise<void>
    )
    // Another account's deployment, or this account named with it.
    await refuses(() => payer.deploy?.(other) as Promise<void>)
    await refuses(() => payer.deploy?.({ ...other, account }) as Promise<void>)
    // Trailing bytes after the deploy call.
    await refuses(
      () =>
        payer.deploy?.({
          ...creation,
          factoryData: `${creation.factoryData}00`
        }) as Promise<void>
    )
  })

  test("submits only its own account's replayable operation within the envelope", async () => {
    const log = await sign(emptyLog, mark("0x01"))
    const operation = operationFor(8453, log.entries[0])
    await refuses(() =>
      payer.submit({
        ...operation,
        sender: "0x2222222222222222222222222222222222222222"
      })
    )
    await refuses(() => payer.submit({ ...operation, nonce: 0n }))
    await refuses(() =>
      payer.submit({ ...operation, maxFeePerGas: 10n ** 18n })
    )
  })
})

describe("a history read in part", () => {
  const counting = (chain: ReturnType<typeof createChain>) => {
    let submitted = 0
    return {
      count: () => submitted,
      target: {
        chainId: chain.chainId,
        client: chain.client,
        payer: {
          deploy: async () => {
            submitted += 1
          },
          submit: async (operation: SliceWalletReplayableUserOperation) => {
            submitted += 1
            return chain.payer.submit(operation)
          }
        }
      }
    }
  }

  test("an RPC that drops a window fails closed: no anchor, no send", async () => {
    const log = await sign(await sign(emptyLog, mark("0x01")), mark("0x02"))
    const chain = createChain(8453)
    chain.setDeployed()
    for (const entry of log.entries) chain.include(operationFor(8453, entry))
    chain.faults.dropOperationLogs = true
    await expect(
      reconstructSliceWalletRotationLog({
        account,
        anchorChainIds: [8453],
        chains: targetsOf([chain]),
        creation
      })
    ).rejects.toThrow(SliceWalletRotationHistoryError)
    const asOther = await reconstructSliceWalletRotationLog({
      account,
      chains: targetsOf([chain]),
      creation
    })
    expect(asOther.unreadable.map(({ chainId }) => chainId)).toEqual([8453])
    const { count, target } = counting(chain)
    const [outcome] = await syncSliceWalletRotationLog({
      log: await sign(log, mark("0x03")),
      targets: [target]
    })
    expect(outcome?.status).toBe("failed")
    expect(count()).toBe(0)
  })

  test("a window that fails to read fails the chain, never a partial history", async () => {
    const log = await sign(emptyLog, mark("0x01"))
    const chain = createChain(10)
    chain.setDeployed()
    chain.include(operationFor(10, log.entries[0]))
    chain.faults.failOperationLogs = true
    const { count, target } = counting(chain)
    const [outcome] = await syncSliceWalletRotationLog({
      log: await sign(log, mark("0x02")),
      targets: [target]
    })
    expect(outcome?.status).toBe("failed")
    expect(count()).toBe(0)
  })

  test("code with no deployment to read from fails closed", async () => {
    const log = await sign(emptyLog, mark("0x01"))
    const chain = createChain(42_161)
    chain.deployWithoutLog()
    await expect(
      readSliceWalletChainRotations({ account, client: chain.client })
    ).rejects.toThrow(/no deployment/)
    const { count, target } = counting(chain)
    const [outcome] = await syncSliceWalletRotationLog({
      log,
      targets: [target]
    })
    expect(outcome?.status).toBe("failed")
    expect(count()).toBe(0)
  })

  test("a nonce ahead of what was read fails closed, on any key a chain shows", async () => {
    const log = await sign(emptyLog, mark("0x01"))
    const chain = createChain(1)
    chain.setDeployed()
    chain.include(operationFor(1, log.entries[0]))
    // An operation on the root's key that no log query returns.
    chain.bumpNonce(getKernelReplayableRootNonceKey())
    await expect(
      readSliceWalletChainRotations({ account, client: chain.client })
    ).rejects.toThrow(/counts 2 operations on a rotation key where 1 were read/)
    // Undeployed, but a recovery key's nonce moved: still refused.
    const empty = createChain(10)
    empty.bumpNonce(
      getKernelPermissionNonceKey({
        permissionId: recoveryPermissionId,
        replayable: true
      })
    )
    const other = createChain(8453)
    other.setDeployed()
    for (const entry of (
      await signOperation(emptyLog, permissionChange(11), recovery)
    ).entries)
      other.include(operationFor(8453, entry))
    const rebuilt = await reconstructSliceWalletRotationLog({
      account,
      chains: targetsOf([empty, other]),
      creation
    })
    // The recovery key Base shows is counted on Optimism too.
    expect(rebuilt.unreadable.map(({ chainId }) => chainId)).toEqual([10])
    const { count, target } = counting(chain)
    const [outcome] = await syncSliceWalletRotationLog({
      log: await sign(log, mark("0x02")),
      targets: [target]
    })
    expect(outcome?.status).toBe("failed")
    expect(count()).toBe(0)
  })
})

describe("a transaction a history is read from", () => {
  const recorded = async () => {
    const log = await sign(emptyLog, mark("0x01"))
    const chain = createChain(8453)
    chain.setDeployed()
    const hash = chain.include(operationFor(8453, log.entries[0]))
    return { chain, hash, log }
  }

  test("a chain history with a tampered or misdirected transaction isn't read", async () => {
    for (const fault of ["wrongTarget", "tamperCallData"] as const) {
      const { chain } = await recorded()
      chain.faults[fault] = true
      await expect(
        readSliceWalletChainRotations({ account, client: chain.client })
      ).rejects.toThrow(SliceWalletRotationHistoryError)
    }
  })
})

describe("zero-fee entries in the shared log", () => {
  const recovery = {
    kind: "permission",
    permissionId: recoveryPermissionId
  } as const
  /** A recovery operation: one "all" group, charging the account nothing. */
  const recoveryEntry = (log: SliceWalletRotationLog, callData: Hex) =>
    signSliceWalletRotation({
      groups: prepareSliceWalletReplayableOperationGroups({
        account,
        callData,
        chainGas: [1, 10, 8453, 42_161].map((chainId) => ({
          chainId,
          gas: sliceWalletRecoveryOperationGas
        })),
        groupOf: () => "all",
        nonce: getSliceWalletRotationNextNonce({
          authority: recovery,
          entries: log.entries
        })
      }),
      log,
      sign: fakeSign
    })

  test("a zero-fee operation fits every chain, whatever group it carries", async () => {
    const log = await sign(
      await recoveryEntry(
        await sign(emptyLog, mark("0x01")),
        permissionChange(11)
      ),
      mark("0x02")
    )
    const [, zeroFee] = log.entries
    for (const chainId of [1, 10, 8453, 42_161])
      expect(
        operationFor(chainId, zeroFee).maxFeePerGas,
        `chain ${chainId}`
      ).toBe(0n)
    // A fee-paying entry still needs its own group's operation.
    expect(
      getSliceWalletRotationOperation({
        chainId: 1,
        entry: {
          ...(log.entries[0] as SliceWalletRotationLog["entries"][number]),
          operations:
            log.entries[0]?.operations.filter(({ group }) => group !== "l1") ??
            []
        }
      })
    ).toBeNull()
    const chains = [createChain(1), createChain(8453)]
    expect(
      (
        await syncSliceWalletRotationLog({ log, targets: targetsOf(chains) })
      ).map(({ applied, status }) => [status, applied])
    ).toEqual([
      ["synced", 3],
      ["synced", 3]
    ])
  })

  test("a zero-fee operation read back under one chain's group serves the others", async () => {
    const log = await recoveryEntry(emptyLog, permissionChange(11))
    const ethereum = createChain(1)
    const arbitrum = createChain(42_161)
    await syncSliceWalletRotationLog({ log, targets: targetsOf([ethereum]) })
    // Rebuilt from Ethereum alone, the operation is labelled "l1"; Arbitrum,
    // a rollup, takes it all the same.
    const rebuilt = await reconstructSliceWalletRotationLog({
      account,
      anchorChainIds: [1],
      chains: [ethereum, arbitrum].map(({ chainId, client }) => ({
        chainId,
        client
      })),
      creation
    })
    expect(
      rebuilt.log.entries[0]?.operations.map(({ group }) => group)
    ).toEqual(["l1"])
    const [, outcome] = await syncSliceWalletRotationLog({
      log: rebuilt.log,
      targets: targetsOf([ethereum, arbitrum])
    })
    expect(outcome).toMatchObject({ applied: 1, status: "synced" })
  })

  test("a payer through a bundler reports the chain blocked behind one, never done", async () => {
    const log = await sign(
      await recoveryEntry(
        await sign(emptyLog, mark("0x01")),
        permissionChange(11)
      ),
      mark("0x02")
    )
    const chain = createChain(8453)
    chain.setDeployed()
    const bundlerRequests: string[] = []
    const payer = createSliceWalletBundlerRotationPayer({
      account,
      chainId: 8453,
      client: chain.client,
      transport: custom({
        async request({ method }) {
          bundlerRequests.push(method)
          throw new Error("The bundler was never meant to be reached.")
        }
      })
    })
    const zeroFee = operationFor(8453, log.entries[1])
    await expect(payer.submit(zeroFee)).rejects.toBeInstanceOf(
      SliceWalletRotationRelayRequiredError
    )
    // The fee-paying entry before it goes through as usual.
    chain.include(operationFor(8453, log.entries[0]))
    const [outcome] = await syncSliceWalletRotationLog({
      log,
      targets: [{ chainId: 8453, client: chain.client, payer }]
    })
    expect(outcome).toMatchObject({ applied: 1, status: "blocked" })
    expect(outcome?.error).toContain("charges no fee")
    expect(bundlerRequests).toEqual([])
  })
})

describe("another key holder's replayable operation", () => {
  /** An app's or agent's own permission, signing in replayable mode. */
  const appKey = { kind: "permission", permissionId: "0x99999999" } as const
  const transferCall: Call = {
    data: "0x",
    to: "0x3333333333333333333333333333333333333333",
    value: 1n
  }
  const transfer = encodeKernelCalls([transferCall])
  const appOperation = (log: SliceWalletRotationLog) =>
    signOperation(log, transfer, appKey).then(
      (signed) => operationFor(8453, signed.entries.at(-1)) as never
    )
  /** An app's permission as Kernel holds it: scoped by CallPolicy. */
  const appPermission = {
    policies: [
      sliceWalletKernelAddresses.callPolicy,
      sliceWalletKernelAddresses.timestampPolicy
    ],
    signer: sliceWalletKernelAddresses.webAuthnSigner
  }
  const read = (chain: ReturnType<typeof createChain>) =>
    reconstructSliceWalletRotationLog({
      account,
      chains: targetsOf([chain]),
      creation
    })

  test("stays out of the log and never stops a chain's history from being read", async () => {
    const log = await sign(emptyLog, mark("0x01"))
    const base = createChain(8453)
    const optimism = createChain(10)
    base.setDeployed()
    base.setValidation(appKey.permissionId, appPermission)
    base.include(operationFor(8453, log.entries[0]))
    // The app runs its own operations on Base, sponsored or not.
    base.include(await appOperation(emptyLog))
    base.include(
      await appOperation(await signOperation(emptyLog, transfer, appKey)),
      { paymaster: "0x4444444444444444444444444444444444444444" }
    )
    const rebuilt = await reconstructSliceWalletRotationLog({
      account,
      chains: targetsOf([base, optimism]),
      creation
    })
    expect(rebuilt.unreadable).toEqual([])
    expect(rebuilt.log.entries.map(({ nonce }) => nonce)).toEqual(
      log.entries.map(({ nonce }) => nonce)
    )
    // Optimism follows the account's changes, the app's never reach it.
    const [, outcome] = await syncSliceWalletRotationLog({
      histories: rebuilt.histories,
      log: rebuilt.log,
      targets: targetsOf([base, optimism])
    })
    expect(outcome).toMatchObject({ applied: 1, status: "synced" })
  })

  test("an app permission removed since is still told apart, from the chain's history", async () => {
    const base = createChain(8453)
    base.setDeployed()
    // Installed when its operation ran (block 2), removed after.
    base.setValidation(appKey.permissionId, { ...appPermission, until: 2n })
    base.include(await appOperation(emptyLog))
    expect((await read(base)).unreadable).toEqual([])
  })

  test("a key the chain can't prove an app's fails closed", async () => {
    const base = createChain(8453)
    base.setDeployed()
    // Nothing installed under it now, and nothing the chain recorded.
    base.include(await appOperation(emptyLog))
    expect((await read(base)).unreadable.map(({ reason }) => reason)).toEqual([
      expect.stringContaining("is the account's")
    ])
    // A permission that can change the account isn't an app's either.
    const recoveryShaped = createChain(8453)
    recoveryShaped.setDeployed()
    recoveryShaped.setValidation(appKey.permissionId, {
      policies: [
        sliceWalletKernelAddresses.callPolicy,
        sliceWalletKernelAddresses.timelockPolicy
      ],
      signer: sliceWalletKernelAddresses.weightedEcdsaSigner
    })
    recoveryShaped.include(await appOperation(emptyLog))
    expect((await read(recoveryShaped)).unreadable).toHaveLength(1)
  })

  test("a recovery signer installed outside the log is tracked from its first change", async () => {
    // Installed by enable mode, never in a replayable change: the chain
    // shows its guardians' signer, so its key is the account's.
    const enabled = { kind: "permission", permissionId: "0x77777777" } as const
    const base = createChain(8453)
    base.setDeployed()
    base.setValidation(enabled.permissionId, {
      policies: [
        sliceWalletKernelAddresses.callPolicy,
        sliceWalletKernelAddresses.timelockPolicy
      ],
      signer: sliceWalletKernelAddresses.weightedEcdsaSigner
    })
    const proposed = await signOperation(emptyLog, permissionChange(7), enabled)
    base.include(operationFor(8453, proposed.entries[0]))
    const tracked = await read(base)
    expect(tracked.unreadable).toEqual([])
    expect(tracked.log.entries).toHaveLength(1)
    // From then on its key is cross-checked like any change key.
    base.bumpNonce(getSliceWalletRotationNonceKey(enabled))
    expect((await read(base)).unreadable).toHaveLength(1)
  })

  test("a permission installed in a batch is tracked, even with nothing run on it", async () => {
    const { authority: device, install } = devicePermission("0x0e")
    const base = createChain(8453)
    base.setDeployed()
    base.include(
      operationFor(
        8453,
        (
          await sign(emptyLog, [
            install,
            ...buildRecoveryRotationCalls({
              credentialIdHash: pad("0x0f", { size: 32 }),
              publicKey: `0x04${"0f".repeat(64)}`
            })
          ])
        ).entries[0]
      )
    )
    expect((await read(base)).unreadable).toEqual([])
    // The device key moved with no operation anyone can read: caught.
    base.bumpNonce(getSliceWalletRotationNonceKey(device))
    expect((await read(base)).unreadable).toHaveLength(1)
  })

  test("an install or execution the reader can't account for fails closed", async () => {
    const delegatecall = encodeFunctionData({
      abi: kernelAccountAbi,
      args: [pad("0xff", { dir: "right", size: 32 }), "0x"],
      functionName: "execute"
    })
    // Each inside a change that ends with its record, as the root signs one.
    for (const data of [
      // A call on the account itself outside Kernel's install functions.
      "0xdeadbeef" as Hex,
      // The account's own delegatecall execution.
      delegatecall,
      // A permission signer installed on its own, outside a permission.
      encodeFunctionData({
        abi: kernelAccountAbi,
        args: [6n, sliceWalletKernelAddresses.webAuthnSigner, "0x"],
        functionName: "installModule"
      })
    ]) {
      const base = createChain(8453)
      base.setDeployed()
      base.include(
        operationFor(
          8453,
          (await sign(emptyLog, [{ data, to: account, value: 0n }])).entries[0]
        )
      )
      expect(
        (await read(base)).unreadable.map(({ reason }) => reason),
        data
      ).toEqual([expect.stringContaining("account for")])
    }
    // The operation's own callData as a delegatecall holds no record at all.
    const base = createChain(8453)
    base.setDeployed()
    base.include(
      operationFor(
        8453,
        (await signOperation(emptyLog, delegatecall)).entries[0]
      )
    )
    expect((await read(base)).unreadable.map(({ reason }) => reason)).toEqual([
      expect.stringContaining("isn't a change every chain can run")
    ])
  })

  test("a sponsored recovery proposal breaks the history, never slips out of it", async () => {
    const base = createChain(8453)
    base.setDeployed()
    // The guardians' key, installed at creation: Kernel and TimelockPolicy
    // accept a sponsored proposal, Slice's admission doesn't.
    const proposal = await signOperation(
      emptyLog,
      encodeKernelCalls([
        buildRecoveryProposalCall({
          callData: permissionChange(5),
          nonce:
            (getKernelPermissionNonceKey({
              permissionId: recoveryPermissionId,
              replayable: true
            }) <<
              64n) |
            1n,
          permissionId: recoveryPermissionId
        })
      ]),
      { kind: "permission", permissionId: recoveryPermissionId }
    )
    base.include(operationFor(8453, proposal.entries[0]), {
      paymaster: "0x4444444444444444444444444444444444444444"
    })
    const rebuilt = await reconstructSliceWalletRotationLog({
      account,
      chains: targetsOf([base]),
      creation
    })
    expect(rebuilt.unreadable.map(({ reason }) => reason)).toEqual([
      expect.stringContaining("isn't a change every chain can run")
    ])
  })

  test("a device's replayable operation that isn't a rotation breaks the history", async () => {
    const { authority: device, install } = devicePermission("0x0d")
    // The root adds the device; the device then runs something else.
    const added = await sign(emptyLog, [install])
    const base = createChain(8453)
    base.setDeployed()
    base.include(operationFor(8453, added.entries[0]))
    // A rotation the device signs is the account's change.
    const rotated = await sign(added, rotation(6), device)
    base.include(operationFor(8453, rotated.entries[1]))
    const read = () =>
      reconstructSliceWalletRotationLog({
        account,
        chains: targetsOf([base]),
        creation
      })
    expect((await read()).log.entries).toHaveLength(2)
    base.include(
      operationFor(
        8453,
        (await sign(rotated, [transferCall], device)).entries.at(-1)
      )
    )
    expect((await read()).unreadable.map(({ reason }) => reason)).toEqual([
      expect.stringContaining("isn't a change every chain can run")
    ])
  })

  test("a sponsored replayable operation of the root breaks the history", async () => {
    const log = await sign(emptyLog, mark("0x01"))
    const base = createChain(8453)
    base.setDeployed()
    base.include(operationFor(8453, log.entries[0]), {
      paymaster: "0x4444444444444444444444444444444444444444"
    })
    const rebuilt = await reconstructSliceWalletRotationLog({
      account,
      chains: targetsOf([base]),
      creation
    })
    expect(rebuilt.unreadable.map(({ reason }) => reason)).toEqual([
      expect.stringContaining("isn't a change every chain can run")
    ])
  })
})

describe("a change's record in a chain's history", () => {
  const read = (chain: ReturnType<typeof createChain>) =>
    reconstructSliceWalletRotationLog({
      account,
      chains: targetsOf([chain]),
      creation
    })
  const record = (nonce: bigint): Call =>
    buildSliceWalletChangeRecordCall(nonce)
  const recoveryKeyNonce = (sequence: bigint) =>
    (getKernelPermissionNonceKey({
      permissionId: recoveryPermissionId,
      replayable: true
    }) <<
      64n) |
    sequence
  /** A chain that ran the root adding a device passkey. */
  const withDevice = async () => {
    const device = devicePermission("0x0c")
    const added = await sign(emptyLog, [device.install])
    const base = createChain(8453)
    base.setDeployed()
    base.include(operationFor(8453, added.entries[0]))
    return { added, base, device }
  }

  test("every change the root or a device signs is read back ending with its own record", async () => {
    const { added, base, device } = await withDevice()
    // The device removes a recovery's signed proposal, then itself.
    const burned = await sign(
      added,
      [buildSliceWalletRotationNonceBurnCall(recovery)],
      device.authority
    )
    const removed = await sign(burned, device.uninstall)
    for (const entry of removed.entries.slice(1))
      base.include(operationFor(8453, entry))
    const rebuilt = await read(base)
    expect(rebuilt.unreadable).toEqual([])
    expect(callDataOf(rebuilt.log)).toEqual(callDataOf(removed))
    for (const { callData, nonce } of rebuilt.log.entries) {
      const calls = decodeKernelCalls(callData)
      expect(calls.at(-1)).toEqual(record(nonce))
      expect(
        calls.filter(({ to }) => to === record(nonce).to),
        "one record a change"
      ).toHaveLength(1)
    }
  })

  test("a recovery's proposal and execution are read without one", async () => {
    const proposed = await signOperation(
      emptyLog,
      encodeKernelCalls([
        buildRecoveryProposalCall({
          callData: permissionChange(5),
          nonce: recoveryKeyNonce(1n),
          permissionId: recoveryPermissionId
        })
      ]),
      recovery
    )
    const executed = await signOperation(
      proposed,
      permissionChange(5),
      recovery
    )
    const base = createChain(8453)
    base.setDeployed()
    for (const entry of executed.entries)
      base.include(operationFor(8453, entry))
    const rebuilt = await read(base)
    expect(rebuilt.unreadable).toEqual([])
    expect(callDataOf(rebuilt.log)).toEqual(callDataOf(executed))
  })

  for (const variant of changeRecordVariants)
    test(`in a chain's history: ${variant.name}`, async () => {
      // On the root's key, whose other calls are its holder's business.
      const rootNonce = getKernelReplayableRootNonceKey() << 64n
      const rootChain = createChain(8453)
      rootChain.setDeployed()
      const signedByRoot = await signOperation(
        emptyLog,
        encodeKernelCalls(variant.calls({ account, nonce: rootNonce }))
      )
      rootChain.include(operationFor(8453, signedByRoot.entries[0]))
      const asRoot = await read(rootChain)
      expect(asRoot.unreadable.length === 0, "on the root's key").toBe(
        variant.rootHistory
      )
      if (variant.rootHistory)
        expect(callDataOf(asRoot.log)).toEqual(callDataOf(signedByRoot))

      // On a device's key, which carries only what the admission accepts.
      const { added, base, device } = await withDevice()
      const signedByDevice = await signOperation(
        added,
        encodeKernelCalls(
          variant.calls({
            account,
            nonce: getSliceWalletRotationNextNonce({
              authority: device.authority,
              entries: added.entries
            })
          })
        ),
        device.authority
      )
      base.include(operationFor(8453, signedByDevice.entries[1]))
      const asDevice = await read(base)
      expect(asDevice.unreadable.length === 0, "on a device's key").toBe(
        variant.admitted
      )
      if (variant.admitted)
        expect(callDataOf(asDevice.log)).toEqual(callDataOf(signedByDevice))
    })

  test("a root or device operation without its record, or with another nonce's, isn't a change", async () => {
    const burn = buildSliceWalletRotationNonceBurnCall(recovery)
    const rootNonce = getKernelReplayableRootNonceKey() << 64n
    for (const calls of [[burn], [burn, record(rootNonce + 1n)]]) {
      const base = createChain(8453)
      base.setDeployed()
      base.include(
        operationFor(
          8453,
          (await signOperation(emptyLog, encodeKernelCalls(calls))).entries[0]
        )
      )
      expect((await read(base)).unreadable.map(({ reason }) => reason)).toEqual(
        [expect.stringContaining("isn't a change every chain can run")]
      )
    }
    const { added, base, device } = await withDevice()
    const deviceNonce = getSliceWalletRotationNextNonce({
      authority: device.authority,
      entries: added.entries
    })
    for (const calls of [
      // Its own removal with no record: no Slice contract would show it.
      device.uninstall,
      [...device.uninstall, record(deviceNonce + 1n)]
    ]) {
      const chain = createChain(8453)
      chain.setDeployed()
      chain.include(operationFor(8453, added.entries[0]))
      chain.include(
        operationFor(
          8453,
          (
            await signOperation(
              added,
              encodeKernelCalls(calls),
              device.authority
            )
          ).entries[1]
        )
      )
      expect(
        (await read(chain)).unreadable.map(({ reason }) => reason)
      ).toEqual([expect.stringContaining("isn't a change every chain can run")])
    }
    // The chain that ran the device's install alone still reads whole.
    expect((await read(base)).unreadable).toEqual([])
  })

  test("a record the root's change ran anywhere but last breaks the history, even behind a proper one", async () => {
    const nonce = getKernelReplayableRootNonceKey() << 64n
    const burn = buildSliceWalletRotationNonceBurnCall(recovery)
    for (const nestedRecord of [record(nonce), record(nonce + 1n)]) {
      const base = createChain(8453)
      base.setDeployed()
      // Inside the account's own execution, where no index would match it
      // to an operation; the change still ends with its own record.
      const forged = await signOperation(
        emptyLog,
        encodeKernelCalls([
          {
            data: encodeKernelCalls([burn, nestedRecord]),
            to: account,
            value: 0n
          },
          record(nonce)
        ])
      )
      base.include(operationFor(8453, forged.entries[0]))
      expect((await read(base)).unreadable.map(({ reason }) => reason)).toEqual(
        [expect.stringContaining("isn't the change's own record")]
      )
    }
  })

  test("a broken record stops a sync before anything is sent on top of it", async () => {
    const nonce = getKernelReplayableRootNonceKey() << 64n
    const forged = await signOperation(
      emptyLog,
      encodeKernelCalls([
        buildSliceWalletRotationNonceBurnCall(recovery),
        record(nonce + 1n)
      ])
    )
    const base = createChain(8453)
    base.setDeployed()
    base.include(operationFor(8453, forged.entries[0]))
    const [outcome] = await syncSliceWalletRotationLog({
      log: await sign(forged, mark("0x02")),
      targets: targetsOf([base])
    })
    expect(outcome).toMatchObject({ applied: 0, status: "failed" })
    expect(base.sentCount()).toBe(0)
  })

  test("the one shape no key tells apart: a device's rotation of the root alone reads like a recovery's execution", async () => {
    // The admission can't tell whose permission a key is, so this passes on
    // a device's key with no record; the root validator's own event shows it.
    const { added, base, device } = await withDevice()
    const rotated = await signOperation(
      added,
      permissionChange(6),
      device.authority
    )
    base.include(operationFor(8453, rotated.entries[1]))
    const rebuilt = await read(base)
    expect(rebuilt.unreadable).toEqual([])
    expect(callDataOf(rebuilt.log)).toEqual(callDataOf(rotated))
    // The same bytes on the root's key are no change: the root records.
    const chain = createChain(8453)
    chain.setDeployed()
    chain.include(
      operationFor(
        8453,
        (await signOperation(emptyLog, permissionChange(6))).entries[0]
      )
    )
    expect((await read(chain)).unreadable.map(({ reason }) => reason)).toEqual([
      expect.stringContaining("isn't a change every chain can run")
    ])
  })

  test("a change whose calls reverted is still history, and still has to end with its record", async () => {
    const burn = buildSliceWalletRotationNonceBurnCall(recovery)
    // Reverted with its record: its nonce is used, its burn never ran, and
    // nothing it would have installed is looked for.
    const reverted = await sign(emptyLog, [
      burn,
      { data: "0xdeadbeef", to: account, value: 0n }
    ])
    const base = createChain(8453)
    base.setDeployed()
    base.include(operationFor(8453, reverted.entries[0]), { success: false })
    const rebuilt = await read(base)
    expect(rebuilt.unreadable).toEqual([])
    expect(callDataOf(rebuilt.log)).toEqual(callDataOf(reverted))
    // Reverted without one, or with a second: not a change, ran or not.
    const nonce = getKernelReplayableRootNonceKey() << 64n
    for (const calls of [[burn], [burn, record(nonce), record(nonce)]]) {
      const chain = createChain(8453)
      chain.setDeployed()
      chain.include(
        operationFor(
          8453,
          (await signOperation(emptyLog, encodeKernelCalls(calls))).entries[0]
        ),
        { success: false }
      )
      expect(
        (await read(chain)).unreadable.map(({ reason }) => reason)
      ).toEqual([expect.stringContaining("isn't a change every chain can run")])
    }
  })

  test("the root's key still carries whatever its holder signs before the record", async () => {
    // Not a rotation, and nothing a device could sign: the root's all the
    // same, once it ends with its record.
    const signed = await sign(emptyLog, [
      {
        data: "0x1234",
        to: "0x3333333333333333333333333333333333333333",
        value: 1n
      }
    ])
    const base = createChain(8453)
    base.setDeployed()
    base.include(operationFor(8453, signed.entries[0]))
    const rebuilt = await read(base)
    expect(rebuilt.unreadable).toEqual([])
    expect(callDataOf(rebuilt.log)).toEqual(callDataOf(signed))
  })
})

describe("a device's checkpoint of a chain's history", () => {
  const createStorage = () => {
    const values = new Map<string, string>()
    return {
      getItem: (key: string) => values.get(key) ?? null,
      removeItem: (key: string) => {
        values.delete(key)
      },
      setItem: (key: string, value: string) => {
        values.set(key, value)
      },
      values
    }
  }
  const changes = async (count: number) => {
    let log = emptyLog
    for (let index = 1; index <= count; index += 1)
      log = await sign(log, mark(toHex(index, { size: 2 })))
    return log
  }
  const read = (
    chain: ReturnType<typeof createChain>,
    checkpoints: ReturnType<typeof createSliceWalletRotationCheckpoints>
  ) =>
    reconstructSliceWalletRotationLog({
      account,
      chains: targetsOf([chain]),
      checkpoints,
      creation
    })

  test("a later read scans only the blocks after it", async () => {
    const log = await changes(3)
    const chain = createChain(8453)
    chain.setDeployed()
    chain.include(operationFor(8453, log.entries[0]))
    chain.include(operationFor(8453, log.entries[1]))
    const checkpoints = createSliceWalletRotationCheckpoints({
      account,
      storage: createStorage()
    })
    expect((await read(chain, checkpoints)).log.entries).toHaveLength(2)
    // The first read covered the whole history, from the deployment.
    expect(chain.operationLogsFrom).toEqual([1n])
    const saved = checkpoints.read(8453)
    expect(saved?.operations).toHaveLength(2)
    chain.include(operationFor(8453, log.entries[2]))
    const later = await read(chain, checkpoints)
    expect(later.unreadable).toEqual([])
    expect(later.log.entries.map(({ nonce }) => nonce)).toEqual(
      log.entries.map(({ nonce }) => nonce)
    )
    // Only past the checkpoint's block.
    expect(chain.operationLogsFrom.at(-1)).toBe((saved?.blockNumber ?? 0n) + 1n)
  })

  test("one the chain's nonces don't bear out is dropped for a whole read, never failed on", async () => {
    const log = await changes(3)
    const chain = createChain(8453)
    chain.setDeployed()
    for (const entry of log.entries) chain.include(operationFor(8453, entry))
    const storage = createStorage()
    const checkpoints = createSliceWalletRotationCheckpoints({
      account,
      storage
    })
    await read(chain, checkpoints)
    const saved = checkpoints.read(8453)
    if (saved === null) throw new Error("Expected a checkpoint.")
    // A checkpoint short of an operation the chain ran.
    checkpoints.write({ ...saved, operations: saved.operations.slice(0, 1) })
    const recovered = await read(chain, checkpoints)
    expect(recovered.unreadable).toEqual([])
    expect(recovered.log.entries).toHaveLength(3)
    // Read whole again, from the deployment, and the checkpoint rebuilt.
    expect(chain.operationLogsFrom.at(-1)).toBe(1n)
    expect(checkpoints.read(8453)?.operations).toHaveLength(3)
    // One that can't be read back counts as none.
    for (const key of storage.values.keys()) storage.setItem(key, "{")
    expect(checkpoints.read(8453)).toBeNull()
    expect((await read(chain, checkpoints)).log.entries).toHaveLength(3)
  })

  test("holds finalized blocks only, so a reorganized operation never stays in it", async () => {
    const log = await changes(2)
    const other = await sign(
      log.entries.length === 2 ? await changes(1) : log,
      mark("0xbeef")
    )
    const chain = createChain(8453)
    chain.setDeployed()
    chain.include(operationFor(8453, log.entries[0]))
    chain.include(operationFor(8453, log.entries[1]))
    // The head moved past the last operation's block, but not finality.
    chain.setFinalizedLag(1n)
    const checkpoints = createSliceWalletRotationCheckpoints({
      account,
      storage: createStorage()
    })
    expect((await read(chain, checkpoints)).log.entries).toHaveLength(2)
    const saved = checkpoints.read(8453)
    // The second operation's block isn't final: it isn't in the checkpoint.
    expect(saved?.operations).toHaveLength(1)
    // That block reorganizes away; another operation takes its nonce.
    chain.dropLast()
    chain.include(operationFor(8453, other.entries[1]))
    const after = await read(chain, checkpoints)
    expect(after.unreadable).toEqual([])
    expect(after.log.entries[1]?.callData).toBe(other.entries[1]?.callData)
  })
})
