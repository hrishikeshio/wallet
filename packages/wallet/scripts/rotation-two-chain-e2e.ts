#!/usr/bin/env bun

/**
 * Rotation log, end to end on two chains with Slice's Kernel v4 contracts
 * (zerodevapp/kernel c960b42): one passkey signature, in Kernel's replayable
 * mode, changes the root on both chains; a chain without the account gets it
 * deployed with its creation first; a chain left behind catches up later from
 * the log rebuilt from the other chain's data alone, with no new signature.
 * Each change ends with the account's record in Slice's AccountChangeLog,
 * which then lists the same changes on both chains.
 *
 * Then the same without any history read, as Slice ID's own flows do it: a
 * second device that signed nothing reads each chain's state once, takes the
 * signed changes from what the ID registry would answer, checks them by
 * simulation against the chain that ran them, and brings the other chain up
 * (deploying the account there first), with no log query at all.
 *
 *   bun --conditions=development scripts/rotation-two-chain-e2e.ts <rpcA> <rpcB>
 *
 * Both RPCs serve Anvil seeded by SeedKernel, with chain ids 10 and 8453
 * (rollups both, so one operation and one signature serve them).
 */

import {
  type Address,
  createPublicClient,
  createWalletClient,
  custom,
  defineChain,
  type Hex,
  http
} from "viem"
import { privateKeyToAccount } from "viem/accounts"
import { getSliceWalletDevicePermissionId } from "../src/deviceValidator"
import {
  encodeSliceWalletSyntheticWebAuthnSignature,
  generateSliceWalletP256KeyPair
} from "../src/p256"
import { encodeSliceWalletWebAuthnSignerData } from "../src/permissionSigners"
import { sliceWalletAccountChangeLogAbi } from "../src/protocol/accountChangeLog"
import {
  sliceWalletCurrentDeploymentProfileId,
  sliceWalletKernelAddresses
} from "../src/protocol/constants"
import {
  encodeKernelInstallPackagesCall,
  encodeKernelPermissionSignature,
  getKernelEntryPointNonce,
  getKernelPermissionInstalls,
  splitKernelNonce
} from "../src/protocol/kernel"
import { buildRecoveryPermissionInitConfig } from "../src/protocol/recovery"
import { buildRecoveryRotationCalls } from "../src/recovery"
import {
  getSliceWalletRootValidatorPublicKey,
  parseSliceWalletUncompressedPublicKey
} from "../src/rootValidator"
import {
  resolveSliceWalletAccountChangeReference,
  syncSliceWalletAccountChanges
} from "../src/rotation/accountChanges"
import {
  admitSliceWalletAccountChangeCandidates,
  groupSliceWalletStoredAccountChanges,
  parseSliceWalletStoredAccountChanges
} from "../src/rotation/candidates"
import {
  prepareSliceWalletAccountChange,
  prepareSliceWalletRotation,
  signSliceWalletRotation
} from "../src/rotation/change"
import {
  getSliceWalletAccountCreation,
  getSliceWalletRegistryAccountCreation
} from "../src/rotation/creation"
import {
  buildSliceWalletRotationNonceBurnCall,
  createSliceWalletRotationEntry,
  getSliceWalletRotationNonceKey
} from "../src/rotation/operation"
import { createSliceWalletEoaRotationPayer } from "../src/rotation/payers"
import { reconstructSliceWalletRotationLog } from "../src/rotation/reconstruct"
import { serializeSliceWalletReplayableUserOperation } from "../src/rotation/serialization"
import {
  getSliceWalletAccountChangeScope,
  getSliceWalletAccountStateAuthority,
  readSliceWalletAccountState
} from "../src/rotation/state"
import { syncSliceWalletRotationLog } from "../src/rotation/sync"
import { parseJsonRpcPayload } from "../src/rpc/readPayload"
import type {
  SliceWalletAccountChangeTarget,
  SliceWalletRotationAuthority,
  SliceWalletRotationEntry,
  SliceWalletRotationLog,
  SliceWalletRotationTarget
} from "../src/types/rotation"

// Anvil's second account pays: deploys, deposits, submits handleOps.
const payerKey =
  "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d" as const

const fail = (message: string): never => {
  throw new Error(`Rotation e2e: ${message}`)
}

const connect = (chainId: number, rpcUrl: string) => {
  const chain = defineChain({
    contracts: {
      multicall3: { address: "0xcA11bde05977b3631167028862bE2a173976CA11" }
    },
    id: chainId,
    name: `Slice rotation Anvil ${chainId}`,
    nativeCurrency: { decimals: 18, name: "Ether", symbol: "ETH" },
    rpcUrls: { default: { http: [rpcUrl] } }
  })
  const client = createPublicClient({ chain, transport: http(rpcUrl) })
  const walletClient = createWalletClient({
    account: privateKeyToAccount(payerKey),
    chain,
    transport: http(rpcUrl)
  })
  return { chain, chainId, client, rpcUrl, walletClient }
}

const chains = [
  connect(10, process.argv[2] ?? "http://127.0.0.1:8565"),
  connect(8453, process.argv[3] ?? "http://127.0.0.1:8566")
] as const
for (const { chainId, client } of chains)
  if ((await client.getChainId()) !== chainId)
    fail(`the RPC for ${chainId} serves another chain.`)

const credentialOf = (
  key: Awaited<ReturnType<typeof generateSliceWalletP256KeyPair>>,
  id: number
) => ({
  credentialIdHash: `0x${id.toString(16).padStart(64, "0")}` as Hex,
  publicKey: key.publicKeyHex
})
const first = await generateSliceWalletP256KeyPair()
const second = await generateSliceWalletP256KeyPair()
const third = await generateSliceWalletP256KeyPair()
const creation = getSliceWalletAccountCreation({
  chainId: 10,
  credential: credentialOf(first, 1),
  index: 0n
})
const account: Address = creation.account

const targets = (live: readonly number[]): SliceWalletRotationTarget[] =>
  chains.map(({ chainId, client, walletClient }) => ({
    chainId,
    client,
    payer: live.includes(chainId)
      ? createSliceWalletEoaRotationPayer({
          account,
          chainId,
          client,
          walletClient
        })
      : null
  }))

const rootOn = async (chainId: number) => {
  const chain = chains.find((candidate) => candidate.chainId === chainId)
  if (chain === undefined) return fail(`unknown chain ${chainId}`)
  return getSliceWalletRootValidatorPublicKey({
    account,
    chainId,
    client: chain.client
  })
}
const expectRoot = async (chainId: number, publicKey: Hex) => {
  const root = await rootOn(chainId)
  const expected = parseSliceWalletUncompressedPublicKey(publicKey)
  if (root === null || root.x !== expected.x || root.y !== expected.y)
    fail(`chain ${chainId}'s root is not the expected passkey.`)
}

/** One change, signed once per group by `signer`, appended to `log`. */
const change = async ({
  calls,
  log,
  signer
}: {
  calls: readonly { data: Hex; to: Address; value: bigint }[]
  log: SliceWalletRotationLog
  signer: Awaited<ReturnType<typeof generateSliceWalletP256KeyPair>>
}) => {
  const groups = await prepareSliceWalletRotation({
    account,
    authority: { kind: "root" },
    calls,
    chainIds: chains.map(({ chainId }) => chainId),
    estimateGas: async () => null,
    // Within the rollups' safety envelope (0.01 ETH of account gas).
    fallbackGas: async () => ({
      callGasLimit: 1_000_000n,
      maxFeePerGas: 2_000_000_000n,
      maxPriorityFeePerGas: 1_000_000_000n,
      preVerificationGas: 300_000n,
      verificationGasLimit: 2_000_000n
    }),
    log
  })
  if (groups.length !== 1)
    fail(`two rollups should share one operation, got ${groups.length}.`)
  let prompts = 0
  const next = await signSliceWalletRotation({
    groups,
    log,
    sign: async ({ hash }) => {
      prompts += 1
      return encodeSliceWalletSyntheticWebAuthnSignature({
        chainId: 10,
        challenge: hash,
        key: signer.privateKey,
        origin: "http://localhost",
        rpId: "localhost"
      })
    }
  })
  if (prompts !== 1) fail(`one change took ${prompts} signatures.`)
  return next
}

let log: SliceWalletRotationLog = { account, creation, entries: [] }

// 1. The account exists on chain 10 only: anyone may deploy it.
{
  const [optimism] = chains
  const hash = await optimism.walletClient.sendTransaction({
    data: creation.factoryData,
    to: creation.factory
  })
  await optimism.client.waitForTransactionReceipt({ hash })
  await expectRoot(10, first.publicKeyHex)
}

// 2. One signature rotates the root on both chains; Base gets the account
//    deployed with its creation first.
log = await change({
  calls: buildRecoveryRotationCalls(credentialOf(second, 2), { chainId: 10 }),
  log,
  signer: first
})
{
  const outcomes = await syncSliceWalletRotationLog({
    log,
    targets: targets([10, 8453])
  })
  for (const outcome of outcomes)
    if (outcome.status !== "synced")
      fail(
        `chain ${outcome.chainId} didn't apply the rotation: ${outcome.status} ${outcome.error ?? ""}`
      )
  await expectRoot(10, second.publicKeyHex)
  await expectRoot(8453, second.publicKeyHex)
  console.log("✓ one signature rotated the root on chains 10 and 8453")
}

// 3. The new root rotates again and burns a recovery key's next sequence,
//    applied on chain 10 alone: Base falls behind.
const burned = { kind: "permission", permissionId: "0xabcdef01" } as const
log = await change({
  calls: [
    ...buildRecoveryRotationCalls(credentialOf(third, 3), { chainId: 10 }),
    buildSliceWalletRotationNonceBurnCall(burned)
  ],
  log,
  signer: second
})
{
  const [optimism, base] = await syncSliceWalletRotationLog({
    log,
    targets: targets([10])
  })
  if (optimism?.status !== "synced" || base?.status !== "unpaid")
    fail("the second change should apply on chain 10 alone.")
  await expectRoot(10, third.publicKeyHex)
  await expectRoot(8453, second.publicKeyHex)
}

// 4. The log, rebuilt from chain 10's data alone (no registry, no journal),
//    brings Base up without a signature.
{
  const rebuilt = await reconstructSliceWalletRotationLog({
    account,
    anchorChainIds: [10],
    chains: chains.map(({ chainId, client }) => ({ chainId, client })),
    creation
  })
  if (rebuilt.log.entries.length !== 2)
    fail(`the rebuilt log holds ${rebuilt.log.entries.length} entries.`)
  if (rebuilt.unreadable.length > 0)
    fail(`unreadable: ${JSON.stringify(rebuilt.unreadable)}`)
  const outcomes = await syncSliceWalletRotationLog({
    histories: rebuilt.histories,
    log: rebuilt.log,
    targets: targets([8453])
  })
  const base = outcomes.find(({ chainId }) => chainId === 8453)
  if (base?.status !== "synced")
    fail(`Base didn't catch up: ${base?.status} ${base?.error ?? ""}`)
  await expectRoot(8453, third.publicKeyHex)
  for (const { chainId, client } of chains) {
    const key = getSliceWalletRotationNonceKey(burned)
    const sequence = splitKernelNonce(
      await getKernelEntryPointNonce({ account, client, key })
    ).sequence
    if (sequence !== 1n)
      fail(`chain ${chainId}'s burned key stands at ${sequence}.`)
  }
  console.log(
    "✓ the log rebuilt from chain 10 alone brought chain 8453 up, no new signature"
  )
}

// 5. Replaying an applied entry changes nothing: its nonce is used.
{
  const outcomes = await syncSliceWalletRotationLog({
    log,
    targets: targets([10, 8453])
  })
  for (const outcome of outcomes)
    if (outcome.status !== "synced" || outcome.applied !== 2)
      fail(`chain ${outcome.chainId} is not at the log's head.`)
  console.log("✓ both chains hold the same root and the same log")
}

// 6. Each chain's AccountChangeLog names the account once per change, at the
//    change's nonce: the same list on both, though Base ran them later.
for (const { chainId, client } of chains) {
  const records = await client.getContractEvents({
    abi: sliceWalletAccountChangeLogAbi,
    address: sliceWalletKernelAddresses.accountChangeLog,
    args: { account },
    eventName: "AccountChanged",
    fromBlock: 0n
  })
  const nonces = records.map(({ args }) => args.nonce)
  if (
    nonces.length !== log.entries.length ||
    log.entries.some(({ nonce }, position) => nonces[position] !== nonce)
  )
    fail(`chain ${chainId}'s change log lists ${nonces.join(", ")}.`)
}
console.log("✓ both chains' change logs list the account's two changes")

// 7. Account changes without a scan, as Slice ID's own flows make them. A
//    new account, created with a guardian's recovery, on chain 10 alone.
{
  const [optimism] = chains
  const owner = await generateSliceWalletP256KeyPair()
  const phone = await generateSliceWalletP256KeyPair()
  const tablet = await generateSliceWalletP256KeyPair()
  const promoted = await generateSliceWalletP256KeyPair()
  const recoveryGuardians = {
    guardians: [
      {
        address: "0x70997970C51812dc3A010C7d01b50e0d17dc79C8" as Address,
        weight: 1
      }
    ],
    threshold: 1
  }
  const ownerCredential = credentialOf(owner, 11)
  /** The registry's row of the passkey the account was created with. */
  const row = {
    accountIndex: 0,
    ...ownerCredential,
    factoryVersion: sliceWalletCurrentDeploymentProfileId,
    recoveryGuardians
  }
  const created = getSliceWalletAccountCreation({
    chainId: 10,
    credential: ownerCredential,
    index: 0n,
    initConfig: (
      await buildRecoveryPermissionInitConfig({
        chainId: 10,
        recoveryGuardians
      })
    ).initConfig
  })
  const changing: Address = created.account
  await optimism.client.waitForTransactionReceipt({
    hash: await optimism.walletClient.sendTransaction({
      data: created.factoryData,
      to: created.factory
    })
  })

  /** A device passkey's permission: sudo and its WebAuthn signer. */
  const deviceOf = (
    key: Awaited<ReturnType<typeof generateSliceWalletP256KeyPair>>,
    id: number
  ) => {
    const credential = credentialOf(key, id)
    const permissionId = getSliceWalletDevicePermissionId(
      credential.credentialIdHash
    )
    return {
      authority: { kind: "permission", permissionId } as const,
      credential,
      install: [
        {
          data: encodeKernelInstallPackagesCall(
            getKernelPermissionInstalls({
              id: permissionId,
              policies: [
                {
                  address: sliceWalletKernelAddresses.sudoPolicy,
                  data: "0x",
                  kind: "sudo"
                }
              ],
              signer: {
                address: sliceWalletKernelAddresses.webAuthnSigner,
                data: encodeSliceWalletWebAuthnSignerData(credential)
              }
            })
          ),
          to: changing,
          value: 0n
        }
      ],
      permissionId
    }
  }
  const phoneDevice = deviceOf(phone, 12)
  const tabletDevice = deviceOf(tablet, 13)

  /** What the ID registry keeps and answers: every operation, as JSON. */
  const stored: {
    group: string
    ordinal: number
    userOperation: Record<string, string>
  }[] = []
  const store = (entry: SliceWalletRotationEntry) => {
    for (const { group, userOperation } of entry.operations)
      stored.push({
        group,
        ordinal: stored.length,
        userOperation:
          serializeSliceWalletReplayableUserOperation(userOperation)
      })
  }
  /** Each chain as a device reaches it: through Slice's relay, counted. */
  const observe = () =>
    chains.map(({ chain, chainId, rpcUrl, walletClient }) => {
      const requests: string[] = []
      const client = createPublicClient({
        chain,
        transport: custom({
          request: async ({ method, params }) => {
            requests.push(method)
            if (method === "eth_getLogs")
              fail(`a device asked chain ${chainId} for logs.`)
            // What Slice's relay admits of a browser's reads.
            if (
              (method === "eth_call" || method === "eth_simulateV1") &&
              parseJsonRpcPayload({
                id: 1,
                jsonrpc: "2.0",
                method,
                params
              } as never) === null
            )
              fail(`Slice's relay refuses this ${method} on chain ${chainId}.`)
            const response = await fetch(rpcUrl, {
              body: JSON.stringify({ id: 1, jsonrpc: "2.0", method, params }),
              headers: { "content-type": "application/json" },
              method: "POST"
            })
            const answer = (await response.json()) as {
              error?: { message: string }
              result?: unknown
            }
            if (answer.error !== undefined)
              throw new Error(`${method}: ${answer.error.message}`)
            return answer.result
          }
        })
      })
      return { chainId, client, requests, walletClient }
    })
  /** One action of a device: what it knows, one read per chain, the sync. */
  const act = async ({
    credential,
    known,
    live,
    pending = []
  }: {
    credential: { credentialIdHash: Hex; publicKey: Hex }
    /** What the device takes from the registry's answer. */
    known: unknown
    live: readonly number[]
    pending?: readonly SliceWalletRotationEntry[]
  }) => {
    const observed = observe()
    const creationFromRows = await getSliceWalletRegistryAccountCreation({
      account: changing,
      chainId: 10,
      credentials: [row]
    })
    if (creationFromRows === null)
      return fail("the registry's row doesn't derive the account.")
    const candidates = admitSliceWalletAccountChangeCandidates({
      account: changing,
      candidates: groupSliceWalletStoredAccountChanges(
        parseSliceWalletStoredAccountChanges(known)
      ),
      chainIds: chains.map(({ chainId }) => chainId)
    })
    const scope = getSliceWalletAccountChangeScope({
      account: changing,
      creation: creationFromRows,
      entries: [...candidates, ...pending],
      permissionIds: [
        getSliceWalletDevicePermissionId(credential.credentialIdHash)
      ]
    })
    const states = await Promise.all(
      observed.map(({ chainId, client }) =>
        readSliceWalletAccountState({
          account: changing,
          chainId,
          client,
          scope
        })
      )
    )
    const reference = resolveSliceWalletAccountChangeReference({
      anchorChainIds: states
        .filter(
          (state) =>
            getSliceWalletAccountStateAuthority({ credential, state }) !== null
        )
        .map(({ chainId }) => chainId),
      scope,
      states
    })
    if (reference === null) return fail("the passkey holds no chain.")
    const targets: SliceWalletAccountChangeTarget[] = observed.map(
      ({ chainId, client, walletClient }, index) => ({
        chainId,
        client,
        payer: live.includes(chainId)
          ? createSliceWalletEoaRotationPayer({
              account: changing,
              chainId,
              client,
              walletClient
            })
          : null,
        state: states[index] ?? fail("a chain wasn't read.")
      })
    )
    const outcomes = await syncSliceWalletAccountChanges({
      account: changing,
      candidates,
      creation: creationFromRows,
      pending,
      reference,
      scope,
      targets
    })
    return { observed, outcomes, reference, states }
  }
  /** A change signed once for both rollups, at the next nonce of its key. */
  const signChange = async ({
    authority,
    calls,
    key,
    sequence
  }: {
    authority: SliceWalletRotationAuthority
    calls: readonly { data: Hex; to: Address; value: bigint }[]
    key: Awaited<ReturnType<typeof generateSliceWalletP256KeyPair>>
    sequence: bigint
  }) => {
    const groups = await prepareSliceWalletAccountChange({
      account: changing,
      calls,
      chainIds: chains.map(({ chainId }) => chainId),
      estimateGas: async () => ({
        callGasLimit: 1_000_000n,
        maxFeePerGas: 2_000_000_000n,
        maxPriorityFeePerGas: 1_000_000_000n,
        preVerificationGas: 300_000n,
        verificationGasLimit: 2_000_000n
      }),
      nonce: (getSliceWalletRotationNonceKey(authority) << 64n) | sequence
    })
    const signatures = new Map<string, Hex>()
    for (const { group, hash } of groups) {
      const assertion = await encodeSliceWalletSyntheticWebAuthnSignature({
        chainId: 10,
        challenge: hash,
        key: key.privateKey,
        origin: "http://localhost",
        rpId: "localhost"
      })
      signatures.set(
        group,
        authority.kind === "root"
          ? assertion
          : encodeKernelPermissionSignature({
              policySignatures: ["0x"],
              signerSignature: assertion
            })
      )
    }
    return createSliceWalletRotationEntry({ groups, signatures })
  }

  // The owner adds a phone: signed, stored, and run on chain 10 alone.
  const addPhone = await signChange({
    authority: { kind: "root" },
    calls: phoneDevice.install,
    key: owner,
    sequence: 0n
  })
  store(addPhone)
  {
    const { observed, outcomes } = await act({
      credential: ownerCredential,
      known: stored,
      live: [10],
      pending: [addPhone]
    })
    const [first, second] = outcomes
    if (first?.status !== "synced" || second?.status !== "unpaid")
      fail(
        `the phone should be added on chain 10 alone: ${first?.status} ${first?.error ?? ""}, ${second?.status} ${second?.error ?? ""}`
      )
    if (observed[1]?.requests.join() !== "eth_call")
      fail(`chain 8453 was asked ${observed[1]?.requests.join()}.`)
  }
  // The same nonce, signed again to add a tablet from a browser that hadn't
  // seen the phone's change land: stored, and never run anywhere.
  store(
    await signChange({
      authority: { kind: "root" },
      calls: tabletDevice.install,
      key: owner,
      sequence: 0n
    })
  )
  // The phone then makes another passkey the main one, on chain 10 alone:
  // a device's change, on the phone's own key.
  const promote = await signChange({
    authority: phoneDevice.authority,
    calls: buildRecoveryRotationCalls(credentialOf(promoted, 14), {
      chainId: 10
    }),
    key: phone,
    sequence: 0n
  })
  store(promote)
  {
    const { outcomes } = await act({
      credential: phoneDevice.credential,
      known: stored,
      live: [10],
      pending: [promote]
    })
    if (outcomes[0]?.status !== "synced")
      fail(
        `the promotion should run on chain 10: ${outcomes[0]?.status} ${outcomes[0]?.error ?? ""}`
      )
  }

  // A second device, with the new main passkey and no journal: everything
  // it knows comes from the registry's answer and one read per chain. Chain
  // 8453 has no account: it is deployed, then caught up, once the stored
  // changes are shown to be the ones chain 10 ran.
  const { observed, outcomes } = await act({
    credential: credentialOf(promoted, 14),
    known: JSON.parse(JSON.stringify(stored)),
    live: [10, 8453]
  })
  for (const outcome of outcomes)
    if (outcome.status !== "synced")
      fail(
        `chain ${outcome.chainId} didn't catch up from the stored changes: ${outcome.status} ${outcome.error ?? ""}`
      )
  const [upToDate, caughtUp] = outcomes
  if (
    upToDate === undefined ||
    caughtUp === undefined ||
    upToDate.state.digest !== caughtUp.state.digest
  )
    fail("the chains don't end in the same state.")
  if (observed[0]?.requests.join() !== "eth_call")
    fail(`chain 10 was asked ${observed[0]?.requests.join()}.`)
  const asked = observed[1]?.requests ?? []
  if (asked.includes("eth_getLogs")) fail("chain 8453 was asked for logs.")
  // The tablet's change is the newest kept for its nonce and is tried
  // first: the phone's promotion can't run after it, so the next is tried.
  const simulations = asked.filter((method) => method === "eth_simulateV1")
  if (simulations.length !== 2)
    fail(`chain 8453 took ${simulations.length} simulations.`)
  const final = caughtUp?.state
  if (
    final?.permissions.get(phoneDevice.permissionId.toLowerCase())
      ?.installed !== true ||
    final.permissions.get(tabletDevice.permissionId.toLowerCase())
      ?.installed !== false
  )
    fail("chain 8453 doesn't hold the phone alone.")
  const mainKey = parseSliceWalletUncompressedPublicKey(promoted.publicKeyHex)
  if (
    final?.root.publicKey?.x !== mainKey.x ||
    final.root.publicKey.y !== mainKey.y
  )
    fail("chain 8453's main passkey is not the promoted one.")
  console.log(
    "✓ a device with no journal caught chain 8453 up from stored changes, past one that never ran: two simulations, no log query"
  )
}
