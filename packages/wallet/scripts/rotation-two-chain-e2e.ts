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
 *   bun --conditions=development scripts/rotation-two-chain-e2e.ts <rpcA> <rpcB>
 *
 * Both RPCs serve Anvil seeded by SeedKernel, with chain ids 10 and 8453
 * (rollups both, so one operation and one signature serve them).
 */

import {
  type Address,
  createPublicClient,
  createWalletClient,
  defineChain,
  type Hex,
  http
} from "viem"
import { privateKeyToAccount } from "viem/accounts"
import {
  encodeSliceWalletSyntheticWebAuthnSignature,
  generateSliceWalletP256KeyPair
} from "../src/p256"
import { sliceWalletAccountChangeLogAbi } from "../src/protocol/accountChangeLog"
import { sliceWalletKernelAddresses } from "../src/protocol/constants"
import {
  getKernelEntryPointNonce,
  splitKernelNonce
} from "../src/protocol/kernel"
import { buildRecoveryRotationCalls } from "../src/recovery"
import {
  getSliceWalletRootValidatorPublicKey,
  parseSliceWalletUncompressedPublicKey
} from "../src/rootValidator"
import {
  prepareSliceWalletRotation,
  signSliceWalletRotation
} from "../src/rotation/change"
import { getSliceWalletAccountCreation } from "../src/rotation/creation"
import {
  buildSliceWalletRotationNonceBurnCall,
  getSliceWalletRotationNonceKey
} from "../src/rotation/operation"
import { createSliceWalletEoaRotationPayer } from "../src/rotation/payers"
import { reconstructSliceWalletRotationLog } from "../src/rotation/reconstruct"
import { syncSliceWalletRotationLog } from "../src/rotation/sync"
import type {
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
  return { chain, chainId, client, walletClient }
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
