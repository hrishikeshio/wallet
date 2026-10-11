#!/usr/bin/env bun

/**
 * Live-state account alignment on two chains with Slice's Kernel v4
 * contracts. A second device reads each chain's current state, obtains
 * signed candidates from the registry, validates replay through EntryPoint
 * simulation and aligns the security configuration without a history scan.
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
import {
  sliceWalletCurrentDeploymentProfileId,
  sliceWalletKernelAddresses
} from "../src/protocol/constants"
import {
  encodeKernelInstallPackagesCall,
  encodeKernelPermissionSignature,
  getKernelPermissionInstalls
} from "../src/protocol/kernel"
import { buildRecoveryPermissionInitConfig } from "../src/protocol/recovery"
import { buildRecoveryRotationCalls } from "../src/recovery"
import { parseSliceWalletUncompressedPublicKey } from "../src/rootValidator"
import {
  resolveSliceWalletAccountChangeReference,
  syncSliceWalletAccountChanges
} from "../src/rotation/accountChanges"
import {
  admitSliceWalletAccountChangeCandidates,
  groupSliceWalletStoredAccountChanges,
  parseSliceWalletStoredAccountChanges
} from "../src/rotation/candidates"
import { prepareSliceWalletAccountChange } from "../src/rotation/change"
import {
  getSliceWalletAccountCreation,
  getSliceWalletRegistryAccountCreation
} from "../src/rotation/creation"
import {
  createSliceWalletRotationEntry,
  getSliceWalletRotationNonceKey
} from "../src/rotation/operation"
import { createSliceWalletEoaRotationPayer } from "../src/rotation/payers"
import { serializeSliceWalletReplayableUserOperation } from "../src/rotation/serialization"
import {
  getSliceWalletAccountChangeScope,
  getSliceWalletAccountStateAuthority,
  readSliceWalletAccountState
} from "../src/rotation/state"
import { parseJsonRpcPayload } from "../src/rpc/readPayload"
import type {
  SliceWalletAccountChangeTarget,
  SliceWalletRotationAuthority,
  SliceWalletRotationEntry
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

// The runner starts both chains on ports the system assigns: no port is known
// beforehand to fall back to.
const rpcUrlArgument = (index: number) =>
  process.argv[index] ??
  fail("run scripts/run-rotation-two-chain-e2e.sh, which passes both RPC URLs.")

const chains = [
  connect(10, rpcUrlArgument(2)),
  connect(8453, rpcUrlArgument(3))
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
// Account changes without a scan, as Slice ID's own flows make them. A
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
        .slice(0, 1)
        .map(({ chainId }) => chainId),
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
  // The tablet's change was kept last, so EntryPoint takes it for the nonce
  // and refuses the phone's promotion after it: no phone signs there. The
  // next simulation starts from the phone's change, and the promotion is
  // tried again after it: together they reach the intended state.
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
