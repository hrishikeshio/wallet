#!/usr/bin/env bun

/**
 * Recovery end to end on two chains with Slice's Kernel v4 contracts
 * (zerodevapp/kernel c960b42) and ZeroDev's PR #61 modules: the runtime
 * proposes and executes one replayable operation per step on both chains,
 * signed once by the guardians (WeightedECDSASigner, no chain in its
 * domain), deploying the account where it is missing and paying every
 * transaction from an externally owned account.
 *
 *   bun --conditions=development scripts/recovery-two-chain-e2e.ts <rpcA> <rpcB>
 *
 * Both RPCs serve Anvil seeded by SeedKernel, with chain ids 10 and 8453.
 *
 * 1. A recovery key: proposed on both chains (Base deployed first), stopped
 *    by the root passkey (cancelled and its nonce burned), started over,
 *    executed after the delay. The recovered passkey then changes the root
 *    on both chains with one signature, on top of the same log.
 * 2. Two wallets, both needed: the asking wallet only signs, a key in the
 *    page pays; the account is deployed on both chains before the other
 *    guardian approves.
 */

import {
  type Address,
  createPublicClient,
  createTestClient,
  createWalletClient,
  defineChain,
  type EIP1193Provider,
  type Hex,
  http,
  numberToHex,
  zeroAddress
} from "viem"
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts"
import { encodeKernelCalls } from "../src/kernel/execution"
import {
  encodeSliceWalletSyntheticWebAuthnSignature,
  generateSliceWalletP256KeyPair
} from "../src/p256"
import { sliceWalletAccountChangeLogAbi } from "../src/protocol/accountChangeLog"
import { sliceWalletKernelAddresses } from "../src/protocol/constants"
import {
  buildRecoveryPermissionInitConfig,
  createSliceWalletRecoveryKeyGuardians,
  encodeSliceWalletRecoveryGuardianSignature,
  getSliceWalletRecoveryApprovalTypedData,
  getSliceWalletRecoveryFinalizationTypedData,
  normalizeSliceWalletRecoveryGuardians,
  type SliceWalletRecoveryGuardians,
  sliceRecoveryTimelockDelaySec
} from "../src/protocol/index"
import {
  resolveSliceWalletDeployment,
  sliceWalletKernelV4Ep09R1DeploymentProfileId
} from "../src/protocol/kernel"
import {
  buildRecoveryCancelCall,
  buildRecoveryProposalCall,
  buildRecoveryRotationCalls
} from "../src/recovery"
import { encodeSliceWalletRecoveryCode } from "../src/recoveryCode"
import { SliceWalletRecoveryCancelledError } from "../src/recoveryRuntime/errors"
import { createSliceWalletRecoveryRuntime } from "../src/recoveryRuntime/runtime"
import {
  getSliceWalletRootValidatorPublicKey,
  parseSliceWalletUncompressedPublicKey
} from "../src/rootValidator"
import {
  prepareSliceWalletRotation,
  signSliceWalletRotation
} from "../src/rotation/change"
import { getSliceWalletAccountCreation } from "../src/rotation/creation"
import { buildSliceWalletRotationNonceBurnCall } from "../src/rotation/operation"
import { createSliceWalletEoaRotationPayer } from "../src/rotation/payers"
import { reconstructSliceWalletRotationLog } from "../src/rotation/reconstruct"
import {
  getSliceWalletAccountChangeScope,
  isSameSliceWalletAccountState,
  readSliceWalletAccountState
} from "../src/rotation/state"
import { syncSliceWalletRotationLog } from "../src/rotation/sync"
import type {
  CreateSliceWalletRecoveryRuntimeParameters,
  SliceWalletRecoveryApprove
} from "../src/types/recoveryRuntime"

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

const chains = [
  { chainId: 10, rpcUrl: process.argv[2] ?? "http://127.0.0.1:8565" },
  { chainId: 8453, rpcUrl: process.argv[3] ?? "http://127.0.0.1:8566" }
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
  const expected = parseSliceWalletUncompressedPublicKey(publicKey)
  for (const { chainId, client } of chains) {
    const root = await getSliceWalletRootValidatorPublicKey({
      account,
      chainId,
      client
    })
    if (root === null || root.x !== expected.x || root.y !== expected.y)
      fail(`chain ${chainId}'s root is not the expected passkey.`)
  }
}

type Passkey = Awaited<ReturnType<typeof generateSliceWalletP256KeyPair>>

/**
 * A change of the account's root passkey on both chains, from the log
 * rebuilt from chain data: one signature for both rollups, sent by the
 * relay key. Each chain's AccountChangeLog then names the account at the
 * change's nonce.
 */
const changeRoot = async ({
  account,
  calls,
  creation,
  signer
}: {
  account: Address
  calls: readonly { data: Hex; to: Address; value: bigint }[]
  creation: ReturnType<typeof getSliceWalletAccountCreation>
  signer: Passkey
}) => {
  const rebuilt = await reconstructSliceWalletRotationLog({
    account,
    chains: chains.map(({ chainId, client }) => ({ chainId, client })),
    creation
  })
  if (rebuilt.unreadable.length > 0)
    fail(`unreadable: ${JSON.stringify(rebuilt.unreadable)}`)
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
    log: rebuilt.log
  })
  let prompts = 0
  const log = await signSliceWalletRotation({
    groups,
    log: rebuilt.log,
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
  const outcomes = await syncSliceWalletRotationLog({
    histories: rebuilt.histories,
    log,
    targets: chains.map(({ chain, chainId, client, rpcUrl }) => ({
      chainId,
      client,
      payer: createSliceWalletEoaRotationPayer({
        account,
        chainId,
        client,
        walletClient: createWalletClient({
          account: privateKeyToAccount(relayKey),
          chain,
          transport: http(rpcUrl)
        })
      })
    }))
  })
  for (const outcome of outcomes)
    if (outcome.status !== "synced" || (outcome.reverted?.length ?? 0) > 0)
      fail(
        `chain ${outcome.chainId} didn't apply the change: ${outcome.status} ${outcome.error ?? ""}`
      )
  const nonce = log.entries.at(-1)?.nonce
  for (const { chainId, client } of chains) {
    const records = await client.getContractEvents({
      abi: sliceWalletAccountChangeLogAbi,
      address: sliceWalletKernelAddresses.accountChangeLog,
      args: { account, nonce },
      eventName: "AccountChanged",
      fromBlock: 0n
    })
    if (records.length !== 1)
      fail(`chain ${chainId}'s change log holds ${records.length} records.`)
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
      transport: http(target.rpcUrl)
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
  const runtime = await createSliceWalletRecoveryRuntime({
    ...host({ replacements }),
    source: {
      allowedChainIds: [10, 8453],
      kind: "code",
      recoveryCode: encodeSliceWalletRecoveryCode({
        account,
        accountIndex: 0,
        chainId: 10,
        credentialIdHash: credentialOf(rootKey, 11).credentialIdHash,
        credentialPublicKey: rootKey.publicKeyHex,
        recoveryPrivateKey: recoveryKey
      })
    }
  })
  const first = await runtime.propose()
  if ((await requestStates(runtime)) !== "proposed,proposed")
    fail(`the proposal stands at ${await requestStates(runtime)}.`)
  if ((await chains[1]?.client.getCode({ address: account })) === undefined)
    fail("Base has no account after the proposal.")
  console.log(
    "✓ one guardian signature proposed on chains 10 and 8453, Base deployed first"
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
            callData: first.proposal.callData,
            nonce: BigInt(first.proposal.nonce),
            permissionId: first.proposal.permissionId
          })
        ]),
        nonce: BigInt(first.proposal.nonce) - 1n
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
    !isSameSliceWalletAccountState(...waiting)
  )
    fail("a proposal waiting on both chains reads as two states.")

  // The root passkey stops it on both chains: cancels the proposal and
  // burns the recovery's next nonce.
  const signed = runtime.getSignedExecution()
  if (signed === null) fail("no pre-signed execution.")
  await changeRoot({
    account,
    calls: [
      buildRecoveryCancelCall({
        account,
        callData: first.proposal.callData,
        nonce: BigInt(first.proposal.nonce),
        permissionId: first.proposal.permissionId
      }),
      buildSliceWalletRotationNonceBurnCall({
        kind: "permission",
        permissionId: first.proposal.permissionId
      })
    ],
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
  console.log(
    "✓ the root passkey stopped it on both chains: cancelled, nonce burned"
  )
  console.log(
    "✓ one read per chain tells a waiting proposal from a stopped one, the same on both chains"
  )

  const again = await runtime.propose({ restart: true })
  if (BigInt(again.proposal.nonce) <= BigInt(first.proposal.nonce))
    fail("the new request reused a burned nonce.")
  await runtime
    .execute()
    .then(() => fail("executed before the delay."))
    .catch((error: Error) => {
      if (!error.message.includes("not executable yet")) throw error
    })
  await advance(BigInt(sliceRecoveryTimelockDelaySec) + 60n)
  if ((await requestStates(runtime)) !== "executable,executable")
    fail(`after the delay: ${await requestStates(runtime)}.`)
  await runtime.execute()
  const recovered = replacements.at(-1)
  if (recovered === undefined) fail("no replacement passkey.")
  await expectRootEverywhere(account, (recovered as Passkey).publicKeyHex)
  if ((await requestStates(runtime)) !== "executed,executed")
    fail(`after executing: ${await requestStates(runtime)}.`)
  console.log(
    "✓ started over and executed with the pre-signed operation: the recovered passkey is the root on both chains"
  )

  // The recovered passkey changes the root on both chains with one
  // signature, on top of the log that holds the recovery.
  const next = await generateSliceWalletP256KeyPair()
  await changeRoot({
    account,
    calls: buildRecoveryRotationCalls(credentialOf(next, 12), { chainId: 10 }),
    creation,
    signer: recovered as Passkey
  })
  await expectRootEverywhere(account, next.publicKeyHex)
  console.log(
    "✓ the recovered passkey changed the root on both chains with one signature"
  )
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
    }).manifest.contracts.weightedEcdsaSigner.address
    const signerSignature = async (
      group: NonNullable<typeof groups.creation>
    ) => {
      const approvalTypedData = getSliceWalletRecoveryApprovalTypedData({
        configurationEpoch: request.configurationEpoch,
        operation: group.userOperation,
        permissionId: request.permissionId,
        signerModule
      })
      const finalizationTypedData = getSliceWalletRecoveryFinalizationTypedData(
        {
          configurationEpoch: request.configurationEpoch,
          replayable: true,
          signerModule,
          userOperationHash: group.hash
        }
      )
      return encodeSliceWalletRecoveryGuardianSignature({
        approvalTypedData,
        approvals: [
          {
            guardian: approving.address,
            signature: await approving.signTypedData(approvalTypedData)
          }
        ],
        // The asking wallet signs last.
        finalization: {
          guardian: request.finalizer,
          signature: await finalize(finalizationTypedData as never)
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
  const runtime = await createSliceWalletRecoveryRuntime({
    ...host({ replacements }),
    approve,
    source: {
      account: {
        account,
        accountIndex: 0,
        activity: {
          address: account,
          code: { status: "ok", value: null },
          nativeBalance: { status: "ok", value: "0" },
          tokenBalances: {}
        } as never,
        chainId: 10,
        credentialIdHash: credential.credentialIdHash,
        credentialPublicKey: credential.publicKey,
        factoryVersion: sliceWalletKernelV4Ep09R1DeploymentProfileId,
        initConfig,
        recoveryGuardians: guardians
      },
      allowedChainIds: [10, 8453],
      kind: "wallet",
      payer,
      provider,
      signerAddress: asking.address
    }
  })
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
