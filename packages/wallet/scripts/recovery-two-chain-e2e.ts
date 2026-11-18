#!/usr/bin/env bun

/**
 * Recovery end to end on two chains with Slice's Kernel v4 contracts
 * (zerodevapp/kernel c960b42) and Slice's wallet modules. Each request runs
 * on a nonce key of its own, unused on both chains, so the guardians
 * (WeightedSigner, no chain in its domain) sign one proposal and one
 * execution for both, whatever each chain ran before. The runtime deploys
 * the account where it is missing and pays every transaction from an
 * externally owned account.
 *
 *   bun --conditions=development scripts/recovery-two-chain-e2e.ts <rpcA> <rpcB>
 *
 * Both RPCs serve Anvil seeded by SeedKernel, with chain ids 10 and 8453.
 *
 * 1. A recovery key.
 *    - A request proposed on both chains (Base deployed first) with one
 *      signature each for its proposal and its execution, then stopped by
 *      the root passkey: cancelled, its key burned twice. Replayed by
 *      anyone afterwards, neither signed operation runs on either chain.
 *    - A request that reaches one chain only, stopped the same way: its
 *      signed proposal can't start on the chain it never reached, and its
 *      signed execution runs on neither.
 *    - The chains now stand at different sequences on the keys they used.
 *      A new request draws those keys first, takes one both chains show
 *      unused and is recovered with one proposal signature and one
 *      execution signature, while a second request waits on a key of its
 *      own: replaying either's operations takes nothing from the other.
 *      The recovered passkey stops the second, then changes the root with
 *      each chain's live root nonce.
 * 2. Two wallets, both needed: the asking wallet only signs, a key in the
 *    page pays; the account is deployed on both chains before the other
 *    guardian approves.
 * 3. The same guardians set again on one chain: a removed permission id is
 *    never installed again, so they come back there under the next
 *    generation of their permission, another id than on the other chain.
 *    Each id takes a request of its own (its own key and two operations),
 *    and each chain refuses the other id's operations. One finish link
 *    carries both signed executions: a stranger who holds only the link
 *    sends each on its own chain.
 */

import {
  type Address,
  createPublicClient,
  createTestClient,
  createWalletClient,
  defineChain,
  type EIP1193Provider,
  encodeFunctionData,
  type Hex,
  http,
  numberToHex,
  type Transport,
  zeroAddress
} from "viem"
import {
  entryPoint09Abi,
  entryPoint09Address,
  toPackedUserOperation
} from "viem/account-abstraction"
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts"
import {
  buildSliceWalletAccountTargetCalls,
  getSliceWalletAccountTargetScope
} from "../src/accountTarget"
import { getSliceWalletDeviceApprovalChallenge } from "../src/deviceApproval"
import {
  readSliceWalletDeviceState,
  resolveSliceWalletDeviceAction
} from "../src/deviceState"
import { encodeKernelCalls } from "../src/kernel/execution"
import { generateSliceWalletP256KeyPair } from "../src/p256"
import { encodeSliceWalletDeviceApprovalHandIn } from "../src/protocol/accountSignature"
import { getSliceWalletDevicePermissionId } from "../src/protocol/devicePermission"
import {
  buildRecoveryPermissionInitConfig,
  createRecoveryPermission,
  createSliceWalletRecoveryKeyGuardians,
  encodeSliceWalletRecoveryGuardianSignature,
  encodeSliceWalletSecp256k1Approval,
  getSliceWalletRecoveryApprovalTypedData,
  getSliceWalletRecoveryFinalizationTypedData,
  normalizeSliceWalletRecoveryGuardians,
  readSliceWalletRecoveryGenerations,
  type SliceWalletRecoveryGuardians,
  sliceRecoveryTimelockDelaySec,
  sliceWalletKernelAddresses
} from "../src/protocol/index"
import {
  encodeKernelInstallPackagesCall,
  encodeKernelPermissionUninstallCalls,
  getKernelEntryPointNonce,
  getKernelPermissionInstalls,
  getKernelReplayableRootNonceKey,
  kernelValidatorLifecycleAbi,
  resolveSliceWalletDeployment,
  sliceWalletKernelV4Ep09R1DeploymentProfileId,
  splitKernelNonce
} from "../src/protocol/kernel"
import {
  createSliceWalletRootSalt,
  getSliceWalletRootConfigurationHash,
  getSliceWalletRootOperationApprovalHash,
  isSliceWalletRootOwner,
  toSliceWalletRootConfiguration
} from "../src/protocol/weightedRoot"
import {
  buildRecoveryCancelCall,
  buildRecoveryProposalCall,
  buildRecoveryRequestBurnCalls,
  buildRecoveryRotationCalls,
  parseSliceWalletRecoveryNonce
} from "../src/recovery"
import { encodeSliceWalletRecoveryCode } from "../src/recoveryCode"
import {
  decodeSliceWalletRecoveryFinishes,
  encodeSliceWalletRecoveryFinishes
} from "../src/recoveryFinishBundle"
import {
  getSliceWalletPendingRecoveryFinish,
  getSliceWalletRecoveryFinishOperation,
  sliceWalletRecoveryFinishGas,
  submitSliceWalletRecoveryFinish
} from "../src/recoveryRequest"
import {
  SliceWalletRecoveryCancelledError,
  SliceWalletRecoveryIncompleteError
} from "../src/recoveryRuntime/errors"
import { createSliceWalletRecoveryRuntime } from "../src/recoveryRuntime/runtime"
import {
  parseSliceWalletRecoverySession,
  sliceWalletRecoverySessionStorageKey
} from "../src/recoveryRuntime/session"
import {
  getSliceWalletRecoveryWalletCandidates,
  unlockSliceWalletRecoveryWallet
} from "../src/recoveryRuntime/unlock"
import { getSliceWalletRoot } from "../src/rootValidator"
import { getSliceWalletAccountCreation } from "../src/rotation/creation"
import {
  encodeSliceWalletChangeCallData,
  prepareSliceWalletReplayableOperationGroups,
  toSliceWalletReplayableViemUserOperation
} from "../src/rotation/operation"
import { createSliceWalletEoaRotationPayer } from "../src/rotation/payers"
import { parseSliceWalletReplayableUserOperation } from "../src/rotation/serialization"
import {
  getSliceWalletAccountChangeScope,
  isSameSliceWalletAccountState,
  readSliceWalletAccountState
} from "../src/rotation/state"
import { signTestPasskeyApproval } from "../src/test/passkeyApproval"
import type { SliceWalletDeviceApproval } from "../src/types/device"
import type {
  CreateSliceWalletRecoveryRuntimeParameters,
  SliceWalletPendingRecovery,
  SliceWalletRecoveryApprove
} from "../src/types/recoveryRuntime"
import type { SliceWalletReplayableUserOperation } from "../src/types/rotation"

// Anvil's third account sends what an account's own passkey changes need.
const relayKey =
  "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a" as const

const fail = (message: string): never => {
  throw new Error(`Recovery e2e: ${message}`)
}

const defineAnvil = (chainId: number, rpcUrl: string) =>
  defineChain({
    contracts: {
      multicall3: { address: "0xcA11bde05977b3631167028862bE2a173976CA11" }
    },
    id: chainId,
    name: chainId === 10 ? "OP Mainnet" : "Base",
    nativeCurrency: { decimals: 18, name: "Ether", symbol: "ETH" },
    rpcUrls: { default: { http: [rpcUrl] } }
  })

// The runner starts both chains on ports the system assigns: no port is known
// beforehand to fall back to.
const rpcUrlArgument = (index: number) =>
  process.argv[index] ??
  fail("run scripts/run-rotation-two-chain-e2e.sh, which passes both RPC URLs.")

const chains = [
  { chainId: 10, rpcUrl: rpcUrlArgument(2) },
  { chainId: 8453, rpcUrl: rpcUrlArgument(3) }
].map(({ chainId, rpcUrl }) => {
  const chain = defineAnvil(chainId, rpcUrl)
  return {
    chain,
    chainId,
    client: createPublicClient({ chain, transport: http(rpcUrl) }),
    rpcUrl,
    test: createTestClient({ chain, mode: "anvil", transport: http(rpcUrl) })
  }
})
for (const { chainId, client } of chains)
  if ((await client.getChainId()) !== chainId)
    fail(`the RPC for ${chainId} serves another chain.`)

const fund = async (address: Address) => {
  for (const { test } of chains)
    await test.setBalance({ address, value: 10n ** 19n })
}
const advance = async (seconds: bigint) => {
  for (const { test } of chains) {
    await test.increaseTime({ seconds: Number(seconds) })
    await test.mine({ blocks: 1 })
  }
}
const deployOn = async (
  chainId: number,
  creation: ReturnType<typeof getSliceWalletAccountCreation>
) => {
  const target = chains.find((chain) => chain.chainId === chainId)
  if (target === undefined) return fail(`no chain ${chainId}`)
  const walletClient = createWalletClient({
    account: privateKeyToAccount(relayKey),
    chain: target.chain,
    transport: http(target.rpcUrl)
  })
  await target.client.waitForTransactionReceipt({
    hash: await walletClient.sendTransaction({
      data: creation.factoryData,
      to: creation.factory
    })
  })
}

const expectRootEverywhere = async (account: Address, publicKey: Hex) => {
  for (const { chainId, client } of chains) {
    const { owner } = await getSliceWalletRoot({ account, chainId, client })
    if (!isSliceWalletRootOwner({ owner, publicKey }))
      fail(`chain ${chainId}'s root is not the expected passkey.`)
  }
}

/**
 * A chain the runtime can't reach while it is in `unreachable`: every
 * request fails, as an RPC that is down would. `cutAfterSend` cuts a chain
 * off once another chain takes its next transaction, so a request reaches
 * that one alone.
 */
const unreachable = new Set<number>()
let cutAfterSend: { on: number; cut: number } | null = null
const reach =
  (chainId: number, rpcUrl: string): Transport =>
  (config) => {
    const inner = http(rpcUrl)(config)
    return {
      ...inner,
      request: (async (args: { method: string }) => {
        if (unreachable.has(chainId))
          throw new Error(`Chain ${chainId} is unreachable.`)
        const result = await inner.request(args as never)
        if (
          args.method === "eth_sendRawTransaction" &&
          cutAfterSend?.on === chainId
        ) {
          unreachable.add(cutAfterSend.cut)
          cutAfterSend = null
        }
        return result
      }) as typeof inner.request
    }
  }

/** The request a pending recovery's proposal belongs to: its own key. */
const requestOf = (pending: SliceWalletPendingRecovery) => {
  const nonce = BigInt(pending.proposals[0]?.nonce ?? 0)
  const request = parseSliceWalletRecoveryNonce(nonce)
  if (request === null || request.sequence !== 1n)
    return fail("a proposal isn't at sequence 1 of a request's own key.")
  return { ...request, key: splitKernelNonce(nonce).key }
}

/** The journaled request of `storage`'s recovery, as the runtime keeps it. */
const journalOf = (storage: Storage) => {
  const requests =
    parseSliceWalletRecoverySession(
      storage.getItem(sliceWalletRecoverySessionStorageKey)
    )?.accounts[0]?.requests ?? []
  return requests.map(({ chainIds, creation, proposal }) => ({
    chainIds,
    /** The signed proposal: public once it reached any chain. */
    creation: parseSliceWalletReplayableUserOperation(creation),
    proposal
  }))
}

/** Where a key of the account stands on each chain. */
const sequencesOf = async (account: Address, key: bigint) =>
  (
    await Promise.all(
      chains.map(
        async ({ client }) =>
          splitKernelNonce(
            await getKernelEntryPointNonce({ account, client, key })
          ).sequence
      )
    )
  ).join(",")

/**
 * Sends a signed operation to EntryPoint as anyone holding its bytes could.
 * Answers why EntryPoint refuses it, or null when it would run.
 */
const replay = async (
  chainId: number,
  userOperation: SliceWalletReplayableUserOperation
) => {
  const target = chains.find((chain) => chain.chainId === chainId)
  if (target === undefined) return fail(`no chain ${chainId}`)
  const sender = privateKeyToAccount(relayKey).address
  try {
    await target.client.simulateContract({
      abi: entryPoint09Abi,
      account: sender,
      address: entryPoint09Address,
      args: [
        [
          toPackedUserOperation(
            toSliceWalletReplayableViemUserOperation(userOperation)
          )
        ],
        sender
      ],
      functionName: "handleOps",
      gas: 7_000_000n
    })
    return null
  } catch (error) {
    return error instanceof Error ? error.message : String(error)
  }
}
/** Fails unless EntryPoint refuses the operation on `chainId` for `reason`. */
const expectRefused = async (
  chainId: number,
  userOperation: SliceWalletReplayableUserOperation,
  reason: "AA24" | "AA25",
  what: string
) => {
  const refusal = await replay(chainId, userOperation)
  if (refusal === null) fail(`${what} still runs on chain ${chainId}.`)
  if (!refusal?.includes(reason))
    fail(
      `${what} was refused on chain ${chainId}, but not for ${reason}: ${refusal}`
    )
}

type Passkey = Awaited<ReturnType<typeof generateSliceWalletP256KeyPair>>

/**
 * Root changes use each chain's live nonce and root configuration, sharing a
 * signature only where both match.
 */
const changeRoot = async ({
  account,
  calls,
  signer,
  onlyChainIds
}: {
  account: Address
  calls: readonly { data: Hex; to: Address; value: bigint }[]
  creation: ReturnType<typeof getSliceWalletAccountCreation>
  signer: Passkey
  onlyChainIds?: readonly number[]
}) => {
  const selected = chains.filter(
    ({ chainId }) =>
      onlyChainIds === undefined || onlyChainIds.includes(chainId)
  )
  const contexts = new Map<
    string,
    { chainIds: number[]; configuration: Hex; nonce: bigint }
  >()
  for (const { chainId, client } of selected) {
    const nonce = await getKernelEntryPointNonce({
      account,
      client,
      key: getKernelReplayableRootNonceKey()
    })
    const configuration = toSliceWalletRootConfiguration({
      publicKey: signer.publicKeyHex,
      read: (await getSliceWalletRoot({ account, chainId, client }))
        .configuration
    })
    const key = `${nonce}:${configuration}`
    const context = contexts.get(key) ?? { chainIds: [], configuration, nonce }
    context.chainIds.push(chainId)
    contexts.set(key, context)
  }
  for (const { chainIds, configuration, nonce } of contexts.values()) {
    const [group] = prepareSliceWalletReplayableOperationGroups({
      account,
      callData: encodeSliceWalletChangeCallData({ calls, nonce }),
      nonce,
      groupOf: () => "all",
      chainGas: chainIds.map((chainId) => ({
        chainId,
        gas: {
          callGasLimit: 1_000_000n,
          preVerificationGas: 300_000n,
          verificationGasLimit: 2_000_000n,
          maxFeePerGas: 0n,
          maxPriorityFeePerGas: 0n
        }
      }))
    })
    if (group === undefined) return fail("a root change needs an operation.")
    const signed = {
      ...group.userOperation,
      signature: await signTestPasskeyApproval({
        challenge: getSliceWalletRootOperationApprovalHash({
          chainId: 10,
          configuration,
          replayable: true,
          userOperationHash: group.hash,
          validator: sliceWalletKernelAddresses.weightedValidator
        }),
        key: signer.privateKey,
        origin: "http://localhost",
        publicKey: signer.publicKeyHex
      })
    }
    for (const { chain, chainId, client, rpcUrl } of selected) {
      if (!chainIds.includes(chainId)) continue
      const payer = createSliceWalletEoaRotationPayer({
        account,
        chainId,
        client,
        walletClient: createWalletClient({
          account: privateKeyToAccount(relayKey),
          chain,
          transport: http(rpcUrl)
        })
      })
      if (!(await payer.submit(signed)).success)
        fail(`root change reverted on ${chainId}.`)
    }
  }
}

const createStorage = (): Storage => {
  const values = new Map<string, string>()
  return {
    clear: () => values.clear(),
    getItem: (key) => values.get(key) ?? null,
    get length() {
      return values.size
    },
    key: (index) => [...values.keys()][index] ?? null,
    removeItem: (key) => {
      values.delete(key)
    },
    setItem: (key, value) => {
      values.set(key, value)
    }
  }
}

/** The runtime's host: both Anvils, authorization on chain 10. */
const host = ({
  replacements
}: {
  replacements: Passkey[]
}): Omit<CreateSliceWalletRecoveryRuntimeParameters, "source"> => ({
  authorizations: {
    chainId: 10,
    invalidationCall: { data: "0x", to: zeroAddress, value: 0n },
    readEpoch: async () => 0
  },
  connect: (chainId) => {
    const target = chains.find((chain) => chain.chainId === chainId)
    if (target === undefined) return fail(`no chain ${chainId}`)
    return {
      batchFetch: async () => [],
      chain: target.chain,
      transport: reach(target.chainId, target.rpcUrl)
    }
  },
  createReplacementCredential: async () => {
    const key = await generateSliceWalletP256KeyPair()
    replacements.push(key)
    // A WebAuthn credential id: base64url.
    return {
      id: Buffer.from(`e2e-replacement-${replacements.length}`).toString(
        "base64url"
      ),
      publicKey: key.publicKeyHex
    }
  },
  rpId: "localhost",
  storage: createStorage(),
  walletChainId: 8453
})

const credentialOf = (key: Passkey, id: number) => ({
  credentialIdHash: `0x${id.toString(16).padStart(64, "0")}` as Hex,
  publicKey: key.publicKeyHex
})

const requestStates = async (
  runtime: Awaited<ReturnType<typeof createSliceWalletRecoveryRuntime>>
) => (await runtime.getStatus()).chains.map(({ request }) => request).join(",")

// What part 3 goes on with: the key's account, its creation and its root.
let keyRecovery: {
  account: Address
  creation: ReturnType<typeof getSliceWalletAccountCreation>
  guardians: SliceWalletRecoveryGuardians
  recoveryCode: string
  root: Passkey
} | null = null

// 1. A recovery key.
{
  const recoveryKey = generatePrivateKey()
  const keyAddress = privateKeyToAccount(recoveryKey).address
  await fund(keyAddress)
  const rootKey = await generateSliceWalletP256KeyPair()
  const guardians = createSliceWalletRecoveryKeyGuardians(keyAddress)
  const { initConfig } = await buildRecoveryPermissionInitConfig({
    chainId: 10,
    recoveryGuardians: guardians
  })
  const creation = getSliceWalletAccountCreation({
    chainId: 10,
    credential: credentialOf(rootKey, 11),
    index: 0n,
    initConfig
  })
  const { account } = creation
  // The account exists on chain 10 only.
  await deployOn(10, creation)
  const replacements: Passkey[] = []
  const storage = createStorage()
  const recoveryCode = encodeSliceWalletRecoveryCode({
    account,
    accountIndex: 0,
    chainId: 10,
    credentialIdHash: credentialOf(rootKey, 11).credentialIdHash,
    credentialPublicKey: rootKey.publicKeyHex,
    recoveryPrivateKey: recoveryKey
  })
  const source = {
    allowedChainIds: [10, 8453],
    kind: "code",
    recoveryCode
  } as const
  const runtime = await createSliceWalletRecoveryRuntime({
    ...host({ replacements }),
    source,
    storage
  })
  /** The request this browser holds: its key and both signed operations. */
  const held = (pending: SliceWalletPendingRecovery | null) => {
    const [journal] = journalOf(storage)
    const execution = runtime.getSignedExecutions()[0]?.userOperation
    if (journal === undefined || execution === undefined)
      return fail("no signed request.")
    const nonce = BigInt(journal.proposal.nonce)
    const request = parseSliceWalletRecoveryNonce(nonce)
    if (request === null) return fail("the request isn't on a key of its own.")
    if (pending !== null && requestOf(pending).key !== nonce >> 64n)
      fail("the pending proposal isn't the journaled request's.")
    return {
      cancel: buildRecoveryCancelCall({
        account,
        callData: journal.proposal.callData,
        nonce,
        permissionId: journal.proposal.permissionId
      }),
      execution,
      key: nonce >> 64n,
      proposal: journal.creation,
      request
    }
  }

  const first = await runtime.propose()
  if ((await requestStates(runtime)) !== "proposed,proposed")
    fail(`the proposal stands at ${await requestStates(runtime)}.`)
  if ((await chains[1]?.client.getCode({ address: account })) === undefined)
    fail("Base has no account after the proposal.")
  if (
    first.proposals.length !== 1 ||
    journalOf(storage).length !== 1 ||
    runtime.getSignedExecutions().length !== 1
  )
    fail("one request should serve both chains with one signature each.")
  const one = held(first)
  if ((await sequencesOf(account, one.key)) !== "1,1")
    fail(`the request's key stands at ${await sequencesOf(account, one.key)}.`)
  console.log(
    "✓ one proposal signature and one execution signature, on a key of the request's own, proposed on chains 10 and 8453 (Base deployed first)"
  )

  // An owner's own flows read each chain once, with no scan, and count the
  // proposal by whether it can still run. Each chain started its window on
  // its own clock: that is one state, not two.
  const scope = getSliceWalletAccountChangeScope({
    account,
    creation,
    entries: [
      {
        callData: encodeKernelCalls([
          buildRecoveryProposalCall({
            callData: first.proposals[0]?.callData,
            nonce: BigInt(first.proposals[0]?.nonce),
            permissionId: first.proposals[0]?.permissionId
          })
        ]),
        nonce: BigInt(first.proposals[0]?.nonce) - 1n
      }
    ]
  })
  const readStates = async () => {
    const [left, right] = await Promise.all(
      chains.map(({ chainId, client }) =>
        readSliceWalletAccountState({ account, chainId, client, scope })
      )
    )
    if (left === undefined || right === undefined) return fail("two chains.")
    return [left, right] as const
  }
  const waiting = await readStates()
  if (
    scope.proposals.length !== 1 ||
    !scope.keys.includes(one.key) ||
    !isSameSliceWalletAccountState(...waiting)
  )
    fail("a proposal waiting on both chains reads as two states.")

  // The root passkey stops it on both chains, where both hold it as
  // pending: its cancel and its key's two burns, in one signed change.
  await changeRoot({
    account,
    calls: [one.cancel, ...buildRecoveryRequestBurnCalls(one.request)],
    creation,
    signer: rootKey
  })
  const stopped = await runtime.getStatus()
  if (
    !stopped.cancelled ||
    (await requestStates(runtime)) !== "cancelled,cancelled"
  )
    fail(`the stopped recovery stands at ${await requestStates(runtime)}.`)
  const refusal = await runtime.propose().then(
    () => null,
    (error: unknown) => error
  )
  if (!(refusal instanceof SliceWalletRecoveryCancelledError))
    fail("a cancelled recovery resumed without being asked to start over.")
  const halted = await readStates()
  if (
    !isSameSliceWalletAccountState(...halted) ||
    halted[0].digest === waiting[0].digest
  )
    fail("a stopped proposal reads like one that can still run.")
  if ((await sequencesOf(account, one.key)) !== "3,3")
    fail(`the stopped key stands at ${await sequencesOf(account, one.key)}.`)
  // Anyone may send the signed operations again, wait or no wait: neither
  // chain takes either.
  await advance(BigInt(sliceRecoveryTimelockDelaySec) + 60n)
  for (const { chainId } of chains) {
    await expectRefused(chainId, one.proposal, "AA25", "the stopped proposal")
    await expectRefused(chainId, one.execution, "AA25", "the stopped execution")
  }
  console.log(
    "✓ the root passkey stopped it on both chains: cancelled, its key burned twice; replayed, neither signed operation runs"
  )
  console.log(
    "✓ one read per chain tells a waiting proposal from a stopped one, the same on both chains"
  )

  // A new request reaches chain 10 alone: Base goes down as it lands there.
  cutAfterSend = { cut: 8453, on: 10 }
  const partial = await runtime.propose({ restart: true }).then(
    () => null,
    (error: unknown) => error
  )
  unreachable.clear()
  if (!(partial instanceof SliceWalletRecoveryIncompleteError))
    fail("a request that missed Base was reported as started everywhere.")
  if ((await requestStates(runtime)) !== "proposed,requested")
    fail(`the partial request stands at ${await requestStates(runtime)}.`)
  const two = held(null)
  if (two.key === one.key) fail("the new request reused the stopped key.")
  if ((await sequencesOf(account, two.key)) !== "1,0")
    fail(`the partial key stands at ${await sequencesOf(account, two.key)}.`)
  // Its signed proposal is public on chain 10 and would still start on
  // Base. The owner stops it: Base holds no proposal, and a cancel there
  // would revert the whole change, so the one change for both chains is
  // the two burns. Chain 10's proposal is cancelled by a change of its own.
  if ((await replay(8453, two.proposal)) !== null)
    fail("the signed proposal should still be able to start on Base.")
  await changeRoot({
    account,
    calls: buildRecoveryRequestBurnCalls(two.request),
    creation,
    signer: rootKey
  })
  if ((await sequencesOf(account, two.key)) !== "3,2")
    fail(`the burned key stands at ${await sequencesOf(account, two.key)}.`)
  // The burns alone already retire both operations, on the chain the
  // proposal reached and on the one it didn't, before any cancel.
  await advance(BigInt(sliceRecoveryTimelockDelaySec) + 60n)
  await expectRefused(8453, two.proposal, "AA25", "the proposal Base never ran")
  for (const { chainId } of chains)
    await expectRefused(chainId, two.execution, "AA25", "its execution")
  await changeRoot({
    account,
    calls: [two.cancel],
    creation,
    onlyChainIds: [10],
    signer: rootKey
  })
  if ((await requestStates(runtime)) !== "cancelled,cancelled")
    fail(`the stopped partial request: ${await requestStates(runtime)}.`)
  for (const { chainId } of chains)
    await expectRefused(chainId, two.execution, "AA25", "its execution")
  console.log(
    "✓ a request that reached chain 10 alone was stopped everywhere: its signed proposal can't start on Base, its execution runs on neither chain"
  )

  // The chains stand at different sequences on the keys they used (3 and 2
  // on the last one). A new request draws those keys first: it reads them
  // used and takes one both chains show unused.
  const random = crypto.getRandomValues.bind(crypto)
  crypto.getRandomValues = ((values: ArrayBufferView) => {
    if (!(values instanceof Uint16Array) || values.length !== 4)
      return random(values as never)
    values.set([
      Number(two.request.requestKey),
      Number(one.request.requestKey),
      0x51c3,
      0x51c4
    ])
    return values
  }) as typeof crypto.getRandomValues
  const again = await runtime.propose({ restart: true }).finally(() => {
    crypto.getRandomValues = random
  })
  if (
    again.proposals.length !== 1 ||
    journalOf(storage).length !== 1 ||
    runtime.getSignedExecutions().length !== 1
  )
    fail("chains with different recovery pasts took more than one signature.")
  const three = held(again)
  if (three.request.requestKey !== 0x51c3n)
    fail(
      `the request took key ${three.request.requestKey}, not the first unused.`
    )
  if ((await requestStates(runtime)) !== "proposed,proposed")
    fail(`the new request stands at ${await requestStates(runtime)}.`)
  console.log(
    "✓ chains at different sequences on used keys: one proposal signature and one execution signature, on the first key both show unused"
  )

  // A second request waits at the same time, from another browser, on a
  // key of its own.
  const otherReplacements: Passkey[] = []
  const otherStorage = createStorage()
  const other = await createSliceWalletRecoveryRuntime({
    ...host({ replacements: otherReplacements }),
    source,
    storage: otherStorage
  })
  const otherPending = await other.propose()
  const four = requestOf(otherPending)
  const [otherJournal] = journalOf(otherStorage)
  const otherExecution = other.getSignedExecutions()[0]?.userOperation
  if (otherJournal === undefined || otherExecution === undefined)
    fail("the second request isn't signed.")
  if (four.key === three.key) fail("two requests share a key.")
  if (
    (await requestStates(runtime)) !== "proposed,proposed" ||
    (await requestStates(other)) !== "proposed,proposed"
  )
    fail("two requests don't wait side by side.")
  // Replaying either's signed proposal takes nothing from the other: they
  // share no nonce, so no replay can use up what a request still needs.
  for (const { chainId } of chains) {
    await expectRefused(chainId, three.proposal, "AA25", "a landed proposal")
    await expectRefused(
      chainId,
      otherJournal?.creation as SliceWalletReplayableUserOperation,
      "AA25",
      "the other landed proposal"
    )
  }
  await runtime
    .execute()
    .then(() => fail("executed before the delay."))
    .catch((error: Error) => {
      if (!error.message.includes("not executable yet")) throw error
    })
  await advance(BigInt(sliceRecoveryTimelockDelaySec) + 60n)
  if (
    (await requestStates(runtime)) !== "executable,executable" ||
    (await requestStates(other)) !== "executable,executable"
  )
    fail(
      `after the delay: ${await requestStates(runtime)} and ${await requestStates(other)}.`
    )
  await runtime.execute()
  const recovered = replacements.at(-1)
  if (recovered === undefined) fail("no replacement passkey.")
  await expectRootEverywhere(account, (recovered as Passkey).publicKeyHex)
  if ((await requestStates(runtime)) !== "executed,executed")
    fail(`after executing: ${await requestStates(runtime)}.`)
  console.log(
    "✓ executed with the one pre-signed operation: the recovered passkey is the root on both chains"
  )
  // The other request is its own: finishing one doesn't end it. The
  // recovered passkey stops it like any other, by its own key.
  if ((await requestStates(other)) !== "executable,executable")
    fail(`the other request stands at ${await requestStates(other)}.`)
  await changeRoot({
    account,
    calls: [
      buildRecoveryCancelCall({
        account,
        callData: otherPending.proposals[0]?.callData as Hex,
        nonce: BigInt(otherPending.proposals[0]?.nonce ?? 0),
        permissionId: four.permissionId
      }),
      ...buildRecoveryRequestBurnCalls(four)
    ],
    creation,
    signer: recovered as Passkey
  })
  if ((await requestStates(other)) !== "cancelled,cancelled")
    fail(`the other request, stopped: ${await requestStates(other)}.`)
  for (const { chainId } of chains)
    await expectRefused(
      chainId,
      otherExecution as SliceWalletReplayableUserOperation,
      "AA25",
      "the other request's execution"
    )
  await expectRootEverywhere(account, (recovered as Passkey).publicKeyHex)
  console.log(
    "✓ two requests waited at once on their own keys: replays took nothing from either, and the second was stopped by its own key"
  )

  // The recovered passkey changes the root on both chains at each chain's
  // live root nonce: one signature where the nonces match.
  const next = await generateSliceWalletP256KeyPair()
  await changeRoot({
    account,
    calls: buildRecoveryRotationCalls(
      { credential: credentialOf(next, 12), salt: createSliceWalletRootSalt() },
      { chainId: 10 }
    ),
    creation,
    signer: recovered as Passkey
  })
  await expectRootEverywhere(account, next.publicKeyHex)
  console.log(
    "✓ the recovered root's handover used each chain's live root nonce"
  )
  keyRecovery = { account, creation, guardians, recoveryCode, root: next }
}

// 2. Two wallets, both needed.
{
  const asking = privateKeyToAccount(generatePrivateKey())
  const approving = privateKeyToAccount(generatePrivateKey())
  const payer = privateKeyToAccount(generatePrivateKey())
  await fund(payer.address)
  const guardians: SliceWalletRecoveryGuardians =
    normalizeSliceWalletRecoveryGuardians({
      guardians: [
        { address: asking.address, weight: 1 },
        { address: approving.address, weight: 1 }
      ],
      threshold: 2
    })
  const rootKey = await generateSliceWalletP256KeyPair()
  const { initConfig } = await buildRecoveryPermissionInitConfig({
    chainId: 10,
    recoveryGuardians: guardians
  })
  const credential = credentialOf(rootKey, 21)
  const creation = getSliceWalletAccountCreation({
    chainId: 10,
    credential,
    index: 0n,
    initConfig
  })
  const { account } = creation
  // The asking wallet's provider: it signs typed data, and nothing else.
  const walletMethods: string[] = []
  const provider = {
    request: async ({
      method,
      params
    }: {
      method: string
      params?: unknown
    }) => {
      walletMethods.push(method)
      if (method === "eth_chainId") return numberToHex(10)
      if (method !== "eth_signTypedData_v4")
        return fail(`the wallet was asked for ${method}.`)
      const [, json] = params as [Address, string]
      const typedData = JSON.parse(json) as {
        domain: Record<string, unknown>
        message: Record<string, unknown>
        primaryType: string
        types: Record<string, { name: string; type: string }[]>
      }
      const fields = typedData.types[typedData.primaryType] ?? []
      const { EIP712Domain: _domain, ...types } = typedData.types
      return asking.signTypedData({
        domain: typedData.domain,
        message: Object.fromEntries(
          Object.entries(typedData.message).map(([name, value]) => [
            name,
            fields.find((field) => field.name === name)?.type.startsWith("uint")
              ? BigInt(value as string)
              : value
          ])
        ),
        primaryType: typedData.primaryType,
        types
      } as never)
    }
  } as unknown as EIP1193Provider
  let deployedWhenAsked = ""
  const approve: SliceWalletRecoveryApprove = async ({
    finalize,
    groups,
    request
  }) => {
    deployedWhenAsked = (
      await Promise.all(
        chains.map(async ({ client }) =>
          (await client.getCode({ address: account })) === undefined
            ? "no"
            : "yes"
        )
      )
    ).join(",")
    const signerModule = resolveSliceWalletDeployment({
      chainId: request.chainIds[0] ?? 10,
      factoryVersion: request.factoryVersion
    }).manifest.contracts.weightedSigner.address
    const signerSignature = async (
      group: NonNullable<typeof groups.creation>
    ) => {
      const approvalTypedData = getSliceWalletRecoveryApprovalTypedData({
        configuration: request.configuration,
        operation: group.userOperation,
        permissionId: request.permissionId,
        signerModule
      })
      const finalizationTypedData = getSliceWalletRecoveryFinalizationTypedData(
        {
          configuration: request.configuration,
          replayable: true,
          signerModule,
          userOperationHash: group.hash
        }
      )
      return encodeSliceWalletRecoveryGuardianSignature({
        approvalTypedData,
        approvals: [
          {
            approval: encodeSliceWalletSecp256k1Approval(
              await approving.signTypedData(approvalTypedData)
            ),
            guardian: approving.address
          }
        ],
        // The asking wallet signs last.
        finalization: {
          approval: encodeSliceWalletSecp256k1Approval(
            await finalize(finalizationTypedData as never)
          ),
          guardian: request.finalizer
        },
        finalizationTypedData,
        recoveryGuardians: request.recoveryGuardians
      })
    }
    return {
      ...(groups.creation === undefined
        ? {}
        : { creation: await signerSignature(groups.creation) }),
      execution: await signerSignature(groups.execution)
    }
  }
  const replacements: Passkey[] = []
  // The wallet is given the account: its address, the other wallet's, and
  // how it was created (what a lookup would tell), since it is deployed
  // nowhere yet. Each chain is asked directly, and no log is read.
  const unlocked = await unlockSliceWalletRecoveryWallet({
    ...host({ replacements }),
    account,
    allowedChainIds: [10, 8453],
    approve,
    candidates: getSliceWalletRecoveryWalletCandidates({
      others: [approving.address],
      wallet: asking.address
    }),
    creation: {
      accountIndex: 0,
      credentialIdHash: credential.credentialIdHash,
      credentialPublicKey: credential.publicKey,
      factoryVersion: sliceWalletKernelV4Ep09R1DeploymentProfileId,
      initConfig
    },
    payer,
    provider,
    signerAddress: asking.address
  })
  if (unlocked === null) fail("the wallets don't recover their account.")
  // Without the other wallet, this one recovers nothing.
  if (
    (await unlockSliceWalletRecoveryWallet({
      ...host({ replacements }),
      account,
      allowedChainIds: [10, 8453],
      approve,
      payer,
      provider,
      signerAddress: asking.address
    })) !== null
  )
    fail("one of two wallets opened the recovery alone.")
  const runtime = await (unlocked as NonNullable<typeof unlocked>).activate()
  await runtime.propose()
  if (deployedWhenAsked !== "yes,yes")
    fail(`the guardians were asked with deployments ${deployedWhenAsked}.`)
  if ((await requestStates(runtime)) !== "proposed,proposed")
    fail(`the proposal stands at ${await requestStates(runtime)}.`)
  console.log(
    "✓ two wallets proposed on both chains, the account deployed on both before they were asked"
  )
  await advance(BigInt(sliceRecoveryTimelockDelaySec) + 60n)
  await runtime.execute()
  const recovered = replacements.at(-1)
  if (recovered === undefined) fail("no replacement passkey.")
  await expectRootEverywhere(account, (recovered as Passkey).publicKeyHex)
  if (walletMethods.some((method) => method !== "eth_signTypedData_v4"))
    fail(`the wallet was asked for ${walletMethods.join(", ")}.`)
  const paid = await Promise.all(
    chains.map(({ client }) => client.getBalance({ address: payer.address }))
  )
  if (paid.some((balance) => balance >= 10n ** 19n))
    fail("the page's key didn't pay on every chain.")
  console.log(
    "✓ executed with the wallet signing only: the page's key paid on both chains"
  )
}

// 3. The same guardians, set up again on one chain.
{
  if (keyRecovery === null) fail("part 1 left no account.")
  const { account, creation, guardians, recoveryCode, root } =
    keyRecovery as NonNullable<typeof keyRecovery>
  const [ten] = chains
  // The root removes the recovery method on chain 10 and sets the same
  // guardians up again. A removed permission id can never be installed
  // again, so they come back under the next generation of their permission:
  // another id on chain 10 than on Base.
  const first = createRecoveryPermission({
    chainId: 10,
    recoveryGuardians: guardians
  })
  const again = createRecoveryPermission({
    chainId: 10,
    generation: 1,
    recoveryGuardians: guardians
  })
  await changeRoot({
    account,
    calls: [
      ...encodeKernelPermissionUninstallCalls(account, first),
      {
        data: encodeKernelInstallPackagesCall(
          getKernelPermissionInstalls(again)
        ),
        to: account,
        value: 0n
      }
    ],
    creation,
    onlyChainIds: [10],
    signer: root
  })
  // One call per chain tells where each generation stands.
  const standings = (
    await Promise.all(
      chains.map(async ({ chainId, client }) =>
        (
          await readSliceWalletRecoveryGenerations({
            account,
            chainId,
            client,
            recoveryGuardians: guardians
          })
        )
          .slice(0, 3)
          .map(({ state }) => state)
          .join("/")
      )
    )
  ).join(" ")
  if (standings !== "retired/installed/fresh installed/fresh/fresh")
    fail(`the guardians' generations stand at ${standings}.`)
  // The removed id is gone for good: ScopedCallPolicy refuses it again.
  const [policy] = getKernelPermissionInstalls(first)
  if (
    policy === undefined ||
    (await ten.client
      .call({
        account,
        data: encodeFunctionData({
          abi: kernelValidatorLifecycleAbi,
          args: [policy.moduleData],
          functionName: "onInstall"
        }),
        to: policy.module
      })
      .then(
        () => true,
        () => false
      ))
  )
    fail("a removed recovery permission could be installed again.")

  // The main passkey to be lost started as a device, installed through
  // approval key 0 on both chains, before becoming the main passkey.
  const lost = await generateSliceWalletP256KeyPair()
  const lostCredential = credentialOf(lost, 13)
  // Signed under the root configuration both chains hold since the
  // recovered passkey's change set one salt on both.
  const { configuration: rootConfiguration } = await getSliceWalletRoot({
    account,
    chainId: ten.chainId,
    client: ten.client
  })
  const approval: SliceWalletDeviceApproval = {
    configuration: rootConfiguration,
    index: 0,
    root: credentialOf(root, 12),
    signature: await signTestPasskeyApproval({
      challenge: getSliceWalletDeviceApprovalChallenge({
        account,
        approvalIndex: 0,
        configuration: rootConfiguration,
        credential: lostCredential
      }),
      key: root.privateKey,
      origin: "http://localhost",
      publicKey: root.publicKeyHex
    })
  }
  await changeRoot({
    account,
    calls: [
      {
        data: encodeSliceWalletDeviceApprovalHandIn({
          approvalIndex: 0,
          approvalSignature: approval.signature,
          credential: lostCredential
        }),
        to: account,
        value: 0n
      }
    ],
    creation,
    signer: root
  })
  // The target names the lost passkey as the main one, under one new salt
  // every chain installs.
  const lostRootSalt = createSliceWalletRootSalt()
  for (const { chainId, client } of chains) {
    const target = {
      account,
      recovery: {
        permissionId: chainId === 10 ? again.id : first.id,
        recoveryGuardians: guardians
      },
      removed: [],
      root: lostCredential,
      rootSalt: lostRootSalt,
      version: 1
    }
    const state = await readSliceWalletAccountState({
      account,
      chainId,
      client,
      scope: getSliceWalletAccountTargetScope({ target })
    })
    if (
      !state.permissions.get(
        getSliceWalletDevicePermissionId(lostCredential.credentialIdHash)
      )?.installed
    )
      fail(`the lost passkey was never a device on ${chainId}.`)
    await changeRoot({
      account,
      calls: buildSliceWalletAccountTargetCalls({
        acting: lostCredential,
        chainId,
        state,
        target
      }).operations.flat(),
      creation,
      onlyChainIds: [chainId],
      signer: root
    })
    const device = await readSliceWalletDeviceState({
      account,
      client,
      credential: lostCredential
    })
    if (
      device.installed ||
      splitKernelNonce(device.installNonce).sequence !== 1n
    )
      fail(
        `the promoted main passkey retained a device permission or did not spend key 0 on ${chainId}.`
      )
  }
  await expectRootEverywhere(account, lost.publicKeyHex)

  const replacements: Passkey[] = []
  const storage = createStorage()
  const runtime = await createSliceWalletRecoveryRuntime({
    ...host({ replacements }),
    source: { allowedChainIds: [10, 8453], kind: "code", recoveryCode },
    storage
  })
  // Base goes down as the proposal lands on chain 10, so Base still stands
  // where it was when chain 10's signed proposal is tried there.
  cutAfterSend = { cut: 8453, on: 10 }
  const partial = await runtime.propose().then(
    () => null,
    (error: unknown) => error
  )
  unreachable.clear()
  if (!(partial instanceof SliceWalletRecoveryIncompleteError))
    fail("a request that missed Base was reported as started everywhere.")
  const journal = journalOf(storage)
  const [forTen, forBase] = journal
  if (
    journal.length !== 2 ||
    forTen === undefined ||
    forBase === undefined ||
    journal
      .map(({ chainIds, proposal }) => `${chainIds}@${proposal.permissionId}`)
      .join(" ") !== `10@${again.id} 8453@${first.id}`
  )
    fail("each permission id doesn't have a request of its own.")
  // Both operations name the permission, in their nonce and in the proposal
  // they record: the two requests share neither.
  if (
    forTen?.proposal.nonce === forBase?.proposal.nonce ||
    forTen?.creation.nonce === forBase?.creation.nonce ||
    forTen?.creation.callData === forBase?.creation.callData ||
    forTen?.proposal.callData !== forBase?.proposal.callData
  )
    fail("the two ids' requests aren't apart, or rotate to different roots.")
  // Base doesn't hold chain 10's permission: it refuses its proposal.
  if (
    (await replay(
      8453,
      forTen?.creation as SliceWalletReplayableUserOperation
    )) === null
  )
    fail("chain 10's signed proposal runs on Base.")
  const pending = await runtime.propose()
  if ((await requestStates(runtime)) !== "proposed,proposed")
    fail(`the proposal stands at ${await requestStates(runtime)}.`)
  const executions = runtime.getSignedExecutions()
  if (
    pending.proposals.length !== 2 ||
    executions.length !== 2 ||
    executions[0]?.userOperation.nonce === executions[1]?.userOperation.nonce
  )
    fail("the two ids don't each have a signed execution.")
  // The wait step's finish link: one for both requests, each under its own
  // permission id, key and signature.
  const held = executions.flatMap(({ chainIds, userOperation }) => {
    const finish = getSliceWalletPendingRecoveryFinish({
      chainIds,
      factoryVersion: runtime.factoryVersion,
      pending,
      userOperation
    })
    return finish === null ? [] : [finish]
  })
  if (held.length !== 2)
    fail("a held execution isn't its pending proposal's rotation.")
  const link = new URL("https://id.slice.so/recover/finish")
  link.hash = encodeSliceWalletRecoveryFinishes(held)
  await advance(BigInt(sliceRecoveryTimelockDelaySec) + 60n)
  // Each chain refuses the other id's signed execution too.
  for (const { chainIds, userOperation } of executions)
    for (const { chainId } of chains)
      if (
        !chainIds.includes(chainId) &&
        (await replay(chainId, userOperation)) === null
      )
        fail(`another permission's signed execution runs on ${chainId}.`)
  // A stranger finishes it, holding the link alone: no journal, no key of
  // the recovery's. Each finish is rebuilt from the link (only its
  // signature is the link's), simulated and sent on its own chain.
  const finishes = decodeSliceWalletRecoveryFinishes(link.hash)
  if (
    finishes
      .map(({ chainIds, permissionId }) => `${chainIds}@${permissionId}`)
      .join(" ") !== `10@${again.id} 8453@${first.id}` ||
    finishes[0]?.nonce === finishes[1]?.nonce
  )
    fail("the link doesn't carry each permission id's own finish.")
  const stranger = privateKeyToAccount(generatePrivateKey())
  await fund(stranger.address)
  for (const finish of finishes) {
    const rebuilt = getSliceWalletRecoveryFinishOperation(finish)
    if (
      !executions.some(
        ({ userOperation }) =>
          userOperation.nonce === rebuilt.nonce &&
          userOperation.callData === rebuilt.callData &&
          userOperation.signature === rebuilt.signature
      )
    )
      fail("a finish from the link isn't a signed execution of the recovery.")
    for (const target of chains) {
      const walletClient = createWalletClient({
        account: stranger,
        chain: target.chain,
        transport: http(target.rpcUrl)
      })
      if (!finish.chainIds.includes(target.chainId)) {
        // The link names each finish's own chains: it is sent on no other.
        const refused = await submitSliceWalletRecoveryFinish({
          chainId: target.chainId,
          client: target.client,
          finish,
          walletClient
        }).then(
          () => false,
          () => true
        )
        if (!refused)
          fail(`a finish was sent on ${target.chainId}, not one of its chains.`)
        continue
      }
      const sent = await submitSliceWalletRecoveryFinish({
        chainId: target.chainId,
        client: target.client,
        finish,
        walletClient
      })
      const receipt = await target.client.getTransactionReceipt({
        hash: sent.transactionHash
      })
      if (!sent.success || receipt.gasUsed > sliceWalletRecoveryFinishGas)
        fail(`the finish from the link didn't run on ${target.chainId}.`)
    }
  }
  const recovered = replacements.at(-1)
  if (recovered === undefined) fail("no replacement passkey.")
  await expectRootEverywhere(account, (recovered as Passkey).publicKeyHex)
  if ((await requestStates(runtime)) !== "executed,executed")
    fail(`after the link's finish: ${await requestStates(runtime)}.`)
  for (const { chainId, client } of chains) {
    const device = await readSliceWalletDeviceState({
      account,
      client,
      credential: lostCredential
    })
    if (
      device.installed ||
      resolveSliceWalletDeviceAction({
        approval,
        creationRoot: credentialOf(root, 12),
        state: device
      }).mode !== "unavailable"
    )
      fail(
        `guardian recovery left the lost main passkey device authority on ${chainId}.`
      )
    const nonce = await getKernelEntryPointNonce({
      account,
      client,
      key: getKernelReplayableRootNonceKey()
    })
    const [group] = prepareSliceWalletReplayableOperationGroups({
      account,
      callData: encodeSliceWalletChangeCallData({
        calls: [{ data: "0x", to: zeroAddress, value: 0n }],
        nonce
      }),
      nonce,
      groupOf: () => "all",
      chainGas: [
        {
          chainId,
          gas: {
            callGasLimit: 1_000_000n,
            preVerificationGas: 300_000n,
            verificationGasLimit: 2_000_000n,
            maxFeePerGas: 0n,
            maxPriorityFeePerGas: 0n
          }
        }
      ]
    })
    if (group === undefined) fail("no lost-root operation was built.")
    await expectRefused(
      chainId,
      {
        ...group.userOperation,
        // Well formed, under the configuration it held: refused only
        // because the guardians took the root from it.
        signature: await signTestPasskeyApproval({
          challenge: getSliceWalletRootOperationApprovalHash({
            chainId: 10,
            configuration: getSliceWalletRootConfigurationHash({
              publicKey: lost.publicKeyHex,
              salt: lostRootSalt
            }),
            replayable: true,
            userOperationHash: group.hash,
            validator: sliceWalletKernelAddresses.weightedValidator
          }),
          key: lost.privateKey,
          origin: "http://localhost",
          publicKey: lost.publicKeyHex
        })
      },
      "AA24",
      "the lost main passkey's root signature after guardian recovery"
    )
  }
  console.log(
    "✓ a device promoted on both chains has no device permission; guardian recovery replaces it and its former main passkey can neither act as a device nor validate a root signature on either chain"
  )

  // The browser that started it has nothing left to send: it only verifies.
  await runtime.execute()
  const status = await runtime.getStatus()
  if (
    status.leftOut.length !== 0 ||
    status.chains.map(({ recovered: done }) => done).join(",") !== "true,true"
  )
    fail("the recovery isn't verified on each chain.")
  console.log(
    "✓ guardians set up again on one chain: found there under their next generation; each id took a request of its own, each chain refused the other's, and one finish link carried both to a stranger who sent each on its own chain"
  )
}
