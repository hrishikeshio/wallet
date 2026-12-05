#!/usr/bin/env bun

/**
 * Account changes a paymaster pays for, on two chains, for an account that
 * holds no ETH on either, and a chain's catch-up repaid by the change that
 * runs behind it, batched as the relayer batches it.
 *
 *   bun --conditions=development scripts/relay-catch-up-two-chain-e2e.ts <rpcA> <rpcB>
 *
 * Both RPCs serve Anvil seeded by SeedKernel. Chain A is local development
 * (31337); chain B is chain 10, with its recorded Slice Staker, and stands for
 * Ethereum: a chain the account never used. A paymaster that accepts every
 * operation (`anvil_setCode`, funded at EntryPoint) stands for Slice ID's.
 * Each relay is what the ID registry plans for a chain, and what the relayer
 * sends: its deployment, then its operations cut and run before they are
 * sent (`cutSliceWalletRelayBatch`, `dryRunSliceWalletRelayBatch`), from
 * Anvil's account #8.
 *
 * 1. An account created by its first passkey on chain A, with no code on
 *    chain B and no ETH on either.
 * 2. Two passkeys added one after the other, the second by the first one
 *    added, each on chain A alone, its own operation paid by the paymaster:
 *    chain B misses both.
 * 3. A fourth passkey added by the third, on both chains with one approval.
 *    Chain B's operation runs behind both copies and the relayer's
 *    deployment there, and repays them through its fees. One relay sends
 *    them: the deployment, the first copy, the second in the next
 *    transaction (signed by the passkey the first adds, it validates only
 *    once that one ran), then the change. Chain B then holds all four
 *    passkeys, in line with the target, and the relayer was repaid at least
 *    what every transaction cost it.
 * 4. The fourth passkey signs a message on chain B with a plain signature.
 */

import {
  type Address,
  createPublicClient,
  createTestClient,
  createWalletClient,
  defineChain,
  type Hex,
  hashMessage,
  http,
  isAddressEqual,
  parseAbi,
  parseErc6492Signature,
  parseEther,
  parseGwei
} from "viem"
import { entryPoint09Abi, type PaymasterClient } from "viem/account-abstraction"
import { privateKeyToAccount } from "viem/accounts"
import {
  getSliceWalletAccountTargetScope,
  holdsSliceWalletAccountTarget
} from "../src/accountTarget"
import { applySliceWalletAccountTargetChange } from "../src/accountTargetCalls"
import { serializeSliceWalletAccountTargetProof } from "../src/protocol/accountTarget"
import { readSliceWalletRoot } from "../src/protocol/authorization"
import { sliceWalletCurrentDeploymentProfileId } from "../src/protocol/constants"
import { sliceWalletEntryPoint } from "../src/protocol/index"
import { getSliceWalletOwnerId } from "../src/protocol/ownerKey"
import {
  buildRecoveryPermissionInitConfig,
  createSliceWalletRecoveryGuardians
} from "../src/protocol/recovery"
import type {
  SliceWalletAccountTarget,
  SliceWalletAccountTargetRow,
  SliceWalletAccountTargetUserOperation
} from "../src/protocol/types/accountTarget"
import {
  getSliceWalletRootInstallHash,
  sliceWalletRootCreationSalt
} from "../src/protocol/weightedRoot"
import {
  cutSliceWalletRelayBatch,
  getSliceWalletRelayOperationBatchGas,
  getSliceWalletRelayOperationHash,
  readSliceWalletUserOperationEvents
} from "../src/relay/batch"
import { dryRunSliceWalletRelayBatch } from "../src/relay/dryRun"
import { getSliceWalletRelayShortfall } from "../src/relay/fees"
import {
  createSliceWalletRelayNode,
  readSliceWalletRelayFees
} from "../src/relay/node"
import {
  getSliceWalletRelayStoredCopies,
  parseSliceWalletRelayOperation
} from "../src/relay/operation"
import {
  getSliceWalletRelayOperationFor,
  planSliceWalletRelay
} from "../src/relay/plan"
import { getSliceWalletRelayQuote } from "../src/relay/quote"
import {
  getSliceWalletRelayCreation,
  getSliceWalletRelayScope
} from "../src/relay/scope"
import { simulateSliceWalletRelay } from "../src/relay/simulation"
import {
  buildSliceWalletRelayTransactions,
  getSliceWalletRelayGasLimit
} from "../src/relay/transactions"
import {
  createSliceWalletLocalRootSigner,
  createSliceWalletRegisteredKernelAccount
} from "../src/rootValidator"
import {
  getSliceWalletAccountChangeApproval,
  getSliceWalletAccountChangeProof,
  prepareSliceWalletAccountChange,
  signSliceWalletAccountChange
} from "../src/rotation/change"
import { sponsorSliceWalletAccountChangeOperation } from "../src/rotation/changeSponsorship"
import { getSliceWalletAccountCreation } from "../src/rotation/creation"
import { readSliceWalletAccountState } from "../src/rotation/state"
import {
  createTestOwner,
  signTestOwnerApproval,
  testOwnerSigner
} from "../src/test/testOwner"
import type {
  SliceWalletRelayOperation,
  SliceWalletRelayOperationRequest,
  SliceWalletRelayPasskey
} from "../src/types/relay"

// Anvil's first account creates the account on chain A and funds the
// paymaster; its ninth (#8) is the relayer's.
const broadcaster = privateKeyToAccount(
  "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
)
const sender = privateKeyToAccount(
  "0xdbda1821b80551c9d65939329250298aa3472ba22feea921c0cf5d620ea67b97"
)
const idOrigin = "http://localhost"
/**
 * A paymaster that takes every operation: `validatePaymasterUserOp`
 * answers no context and a validation of 0, for any call, so EntryPoint
 * never calls its `postOp`.
 */
const paymaster: Address = "0x00000000000000000000000000000000000fa1d0"
const acceptingPaymasterCode: Hex = "0x604060005260606000f3"

const fail = (message: string): never => {
  throw new Error(`Catch-up e2e: ${message}`)
}

const urlArgument = (index: number) =>
  process.argv[index] ??
  fail("run scripts/run-wallet-two-chain-e2e.sh, which passes both RPC URLs.")

const connect = async (chainId: number, rpcUrl: string) => {
  const chain = defineChain({
    contracts: {
      multicall3: { address: "0xcA11bde05977b3631167028862bE2a173976CA11" }
    },
    id: chainId,
    name: `Slice catch-up Anvil ${chainId}`,
    nativeCurrency: { decimals: 18, name: "Ether", symbol: "ETH" },
    rpcUrls: { default: { http: [rpcUrl] } }
  })
  const client = createPublicClient({ chain, transport: http(rpcUrl) })
  if ((await client.getChainId()) !== chainId)
    fail(`the RPC for ${chainId} serves another chain.`)
  return {
    anvil: createTestClient({ chain, mode: "anvil", transport: http(rpcUrl) }),
    chainId,
    client,
    node: createSliceWalletRelayNode({ url: rpcUrl }),
    /** The node, suggesting a rollup's tip of 0.001 gwei, as OP Mainnet's. */
    rollupNode: createSliceWalletRelayNode({
      fetch: async (input, init) => {
        const body =
          typeof init?.body === "string"
            ? (JSON.parse(init.body) as { id?: number; method?: string })
            : null
        return body?.method === "eth_maxPriorityFeePerGas"
          ? Response.json({ id: body.id, jsonrpc: "2.0", result: "0xf4240" })
          : fetch(input, init)
      },
      url: rpcUrl
    }),
    walletOf: (account: typeof sender) =>
      createWalletClient({ account, chain, transport: http(rpcUrl) })
  }
}
type Chain = Awaited<ReturnType<typeof connect>>

const chainA = await connect(31_337, urlArgument(2))
const chainB = await connect(10, urlArgument(3))
const chains = [chainA, chainB] as const

/** An owner: a passkey and its leanSPHINCS key. */
type Passkey = {
  credential: { credentialIdHash: Hex; publicKey: Hex }
  key: CryptoKey
  owner: Awaited<ReturnType<typeof createTestOwner>>
}
const newPasskey = async (id: number): Promise<Passkey> => {
  const owner = await createTestOwner()
  return {
    credential: {
      credentialIdHash: `0x${id.toString(16).padStart(64, "0")}`,
      publicKey: owner.publicKey
    },
    key: owner.key,
    owner
  }
}
/** An owner's id, as WeightedValidator holds it. */
const idOf = ({ credential }: Passkey) =>
  getSliceWalletOwnerId(credential.publicKey)
const passkeys = await Promise.all([0xc1, 0xc2, 0xc3, 0xc4].map(newPasskey))
const [first, second, third, fourth] = passkeys
const passkeyOf = (passkey: Passkey | undefined) =>
  passkey ?? fail("missing a passkey.")
const firstPasskey = passkeyOf(first)

// 1. The account, on chain A only, with no ETH anywhere.
const recoveryGuardians = createSliceWalletRecoveryGuardians({
  keys: [{ address: broadcaster.address, kind: "wallet" }],
  threshold: 1
})
const creationRow = {
  accountIndex: 0,
  ...firstPasskey.credential,
  factoryVersion: sliceWalletCurrentDeploymentProfileId,
  recoveryGuardians
}
const { account } = getSliceWalletAccountCreation({
  chainId: chainA.chainId,
  credential: firstPasskey.credential,
  index: 0n,
  initConfig: (
    await buildRecoveryPermissionInitConfig({
      chainId: chainA.chainId,
      recoveryGuardians
    })
  ).initConfig
})
const created =
  (await getSliceWalletRelayCreation({
    account,
    chainId: chainA.chainId,
    credentials: [creationRow]
  })) ?? fail("the registry's row doesn't derive the account.")
const recoveryMethod = created.recovery ?? fail("the account has no recovery.")
await chainA.client.waitForTransactionReceipt({
  hash: await chainA.walletOf(broadcaster).sendTransaction({
    data: created.call.factoryData,
    to: created.call.factory
  })
})
const installHash = getSliceWalletRootInstallHash({
  owners: [firstPasskey.credential],
  salt: sliceWalletRootCreationSalt
})
const hasCode = async ({ client }: Chain) => {
  const code = await client.getCode({ address: account })
  return code !== undefined && code !== "0x"
}
if (!(await hasCode(chainA)) || (await hasCode(chainB)))
  fail("the account should have code on chain A alone.")

/** What the account holds on a chain: ETH and its EntryPoint deposit. */
const depositOf = (chain: Chain, holder: Address) =>
  chain.client.readContract({
    abi: entryPoint09Abi,
    address: sliceWalletEntryPoint.address,
    args: [holder],
    functionName: "balanceOf"
  })
const fundsOn = async (chain: Chain) =>
  (await chain.client.getBalance({ address: account })) +
  (await depositOf(chain, account))
for (const chain of chains)
  if ((await fundsOn(chain)) !== 0n) fail("the account should hold nothing.")

// The paymaster on both chains, with a deposit at EntryPoint.
for (const chain of chains) {
  await chain.anvil.setCode({
    address: paymaster,
    bytecode: acceptingPaymasterCode
  })
  await chain.client.waitForTransactionReceipt({
    hash: await chain.walletOf(broadcaster).writeContract({
      abi: entryPoint09Abi,
      address: sliceWalletEntryPoint.address,
      args: [paymaster],
      functionName: "depositTo",
      value: parseEther("1")
    })
  })
}
/** The stub supplies gas for pricing, then the paymaster approves the repriced operation. */
const paymasterClient: Pick<
  PaymasterClient,
  "getPaymasterData" | "getPaymasterStubData"
> = {
  getPaymasterData: async () => ({ paymaster, paymasterData: "0x" }),
  getPaymasterStubData: async () => ({
    isFinal: false,
    paymaster,
    paymasterData: "0x",
    paymasterPostOpGasLimit: 0n,
    paymasterVerificationGasLimit: 30_000n
  })
}

// The ID registry's rows.
const rows: SliceWalletRelayPasskey[] = passkeys.map(({ credential }) => ({
  credential,
  removed: false
}))
let target: SliceWalletAccountTarget | null = null
let row: SliceWalletAccountTargetRow | null = null
const copyEntries: { signer: unknown; userOperation: unknown }[] = []

const quoteOn = async (chain: Chain) => {
  const fees = await readSliceWalletRelayFees(
    chain === chainB ? chain.rollupNode : chain.node,
    chain.chainId
  )
  if (fees.status !== "priced") return fail("a chain can't be priced.")
  return {
    fees,
    quote:
      getSliceWalletRelayQuote({
        baseFeePerGas: fees.baseFeePerGas,
        chainId: chain.chainId,
        dataFeePerByteWei: 0n,
        maxPriorityFeePerGas: fees.tip
      }) ?? fail("a chain can't be quoted.")
  }
}

/**
 * A change `by` signs with one approval for both chains, each chain's own
 * operation priced at its quote and paid by the paymaster. The registry
 * stores the target, proven by the copy, and the copy.
 */
const signChange = async ({
  by,
  change
}: {
  by: Passkey
  change: Parameters<typeof applySliceWalletAccountTargetChange>[0]["change"]
}) => {
  const creation = { owners: created.owners, recovery: created.recovery }
  const next = applySliceWalletAccountTargetChange({
    account,
    change,
    creation,
    current: target
  })
  const scope = getSliceWalletAccountTargetScope({
    passkeys: passkeys.map(({ credential }) => credential),
    recoveryMethods: [recoveryMethod],
    target: next
  })
  const priced = await Promise.all(
    chains.map(async (chain) => ({
      chainId: chain.chainId,
      quote: (await quoteOn(chain)).quote,
      state: await readSliceWalletAccountState({
        account,
        chainId: chain.chainId,
        client: chain.client,
        scope
      })
    }))
  )
  const prepared = prepareSliceWalletAccountChange({
    chains: priced,
    creation: { ...creation, call: created.call },
    previous: target ?? creation,
    signer: by.credential,
    target: next
  })
  const sponsored = await Promise.all(
    prepared.operations.map(
      async (operation) =>
        (await sponsorSliceWalletAccountChangeOperation({
          operation,
          paymaster: paymasterClient,
          proofLevels: prepared.proofLevels,
          quote:
            priced.find(({ chainId }) => chainId === operation.chainId)
              ?.quote ?? fail("no quote.")
        })) ?? fail(`the paymaster's fields don't fit ${operation.chainId}.`)
    )
  )
  const operations: {
    chainId: number | null
    userOperation: SliceWalletAccountTargetUserOperation
  }[] = [...sponsored, { chainId: null, userOperation: prepared.copy }]
  const approval = getSliceWalletAccountChangeApproval({
    installHash,
    operations
  })
  const signed = signSliceWalletAccountChange({
    // Both of the owner's keys, in one prompt.
    approval: await signTestOwnerApproval({
      hash: approval.hash,
      origin: idOrigin,
      owner: by.owner
    }),
    operations,
    proofs: approval.proofs,
    proposals: approval.proposals,
    root: approval.root
  })
  const copy = signed.at(-1) ?? fail("the change has no copy.")
  const signer = { ...by.credential, installHash }
  target = next
  row = {
    proof: getSliceWalletAccountChangeProof({
      copy: copy.userOperation,
      installHash,
      signer: by.credential
    }),
    target: next
  }
  const wire = serializeSliceWalletAccountTargetProof({
    chainId: null,
    signer,
    userOperation: copy.userOperation
  })
  copyEntries.push({ signer: wire.signer, userOperation: wire.userOperation })
  return {
    /** Why a chain got no operation: `prepareSliceWalletAccountChange`'s reason. */
    skipped: prepared.skipped,
    own: (chain: Chain): SliceWalletRelayOperationRequest => ({
      chainIds: [chain.chainId],
      signer,
      userOperation: (
        signed.find(({ chainId }) => chainId === chain.chainId) ??
        fail(`the change has no operation of chain ${chain.chainId}.`)
      ).userOperation
    }),
    sponsored
  }
}

/** Every transaction the relayer sent: what it cost, and what it was repaid. */
const ledger: {
  chainId: number
  costWei: bigint
  kind: string
  relay: string
  repaidWei: bigint
}[] = []

/**
 * One chain's relay: planned as the registry plans it where Slice sponsors
 * nothing, simulated once, then sent as the relayer sends it: its
 * deployment, then its operations batch after batch, each cut from what is
 * left and run before it is signed. Answers each transaction's kinds.
 */
const relay = async (
  name: string,
  chain: Chain,
  request: SliceWalletRelayOperationRequest
) => {
  const { chainId, client } = chain
  const parsed = parseSliceWalletRelayOperation({
    account,
    idOrigin,
    operation: request,
    passkeys: rows,
    row
  })
  if ("refused" in parsed) return fail(`${name} refused: ${parsed.refused}.`)
  const admitted: SliceWalletRelayOperation[] = [parsed.operation]
  const creation = await getSliceWalletRelayCreation({
    account,
    chainId,
    credentials: [creationRow]
  })
  const operation = getSliceWalletRelayOperationFor({
    chainId,
    operations: admitted
  })
  const scope = getSliceWalletRelayScope({
    creation,
    passkeys: rows,
    row,
    stops: []
  })
  const state = await readSliceWalletAccountState({
    account,
    chainId,
    client,
    scope
  })
  const plan = planSliceWalletRelay({
    account,
    copies: getSliceWalletRelayStoredCopies({
      account,
      chainIds: [chainId],
      entries: copyEntries,
      idOrigin,
      row
    }),
    creation,
    operation,
    row,
    sponsored: false,
    state
  })
  if (plan.status !== "planned")
    return fail(`${name}: ${"reason" in plan ? plan.reason : plan.status}.`)
  for (const step of plan.steps)
    if (
      step.kind === "operation" &&
      getSliceWalletRelayShortfall({
        funds: state.funds,
        gas: step.operation.userOperation
      }) > 0n
    )
      fail(`${name}: the account would pay.`)
  const transactions = buildSliceWalletRelayTransactions({
    account,
    chainId,
    creation,
    sender: sender.address,
    steps: plan.steps
  })
  const simulation = await simulateSliceWalletRelay({
    account,
    chainId,
    client,
    scope,
    sender: sender.address,
    steps: plan.steps,
    transactions
  })
  if (!simulation.ok)
    return fail(
      `${name}: simulation_failed (${simulation.reason} at ${simulation.failed}).`
    )
  const wallet = chain.walletOf(sender)
  const sent: string[] = []
  const record = async (hash: Hex, kind: string) => {
    const receipt = await client.waitForTransactionReceipt({ hash })
    if (receipt.status !== "success")
      fail(`${name}: a transaction reverted on chain ${chainId}.`)
    sent.push(kind)
    ledger.push({
      chainId,
      costWei: receipt.gasUsed * receipt.effectiveGasPrice,
      kind,
      relay: name,
      repaidWei: readSliceWalletUserOperationEvents(receipt.logs).reduce(
        (sum, { actualGasCost }) => sum + actualGasCost,
        0n
      )
    })
  }
  // The deployment first, at its simulated gas and the relayer's fees.
  const { fees: priced } = await quoteOn(chain)
  for (const [index, transaction] of transactions.entries())
    if (transaction.kind === "deploy")
      await record(
        await wallet.sendTransaction({
          data: transaction.data,
          gas: getSliceWalletRelayGasLimit({
            gasUsed: simulation.gasUsed[index] ?? fail("no simulated gas."),
            l1Gas: 0n,
            transaction
          }),
          maxFeePerGas: priced.fees.maxFeePerGas,
          maxPriorityFeePerGas: priced.fees.maxPriorityFeePerGas,
          to: transaction.to,
          value: 0n
        }),
        "deploy"
      )
  // Then the operations, as the relayer's queue holds them.
  let queue = plan.steps.flatMap((step) =>
    step.kind === "operation"
      ? [
          {
            account,
            gas: getSliceWalletRelayOperationBatchGas(
              step.operation.userOperation
            ),
            hash: getSliceWalletRelayOperationHash({
              chainId,
              userOperation: step.operation.userOperation
            }),
            kind: step.operation.kind,
            ready: true,
            repaid: step.operation.userOperation.maxFeePerGas > 0n,
            userOperation: step.operation.userOperation
          }
        ]
      : []
  )
  while (queue.length > 0) {
    const { fees } = await quoteOn(chain)
    const hashes = cutSliceWalletRelayBatch({
      chainId,
      maxFeePerGas: fees.fees.maxFeePerGas,
      queue
    })
    const batch = queue.filter(({ hash }) => hashes.includes(hash))
    const run = await dryRunSliceWalletRelayBatch({
      beneficiary: sender.address,
      chainId,
      client,
      operations: batch,
      price: { baseFeePerGas: fees.baseFeePerGas, ...fees.fees }
    })
    if (run.dropped.length > 0)
      fail(`${name}: the dry run dropped ${run.dropped[0]?.refusal.reason}.`)
    if (run.data === null) return fail(`${name}: nothing to send.`)
    const kept = run.kept.map(({ operation }) => operation)
    await record(
      await wallet.sendTransaction({
        data: run.data,
        gas: run.gasLimit,
        maxFeePerGas: fees.fees.maxFeePerGas,
        maxPriorityFeePerGas: fees.fees.maxPriorityFeePerGas,
        to: sliceWalletEntryPoint.address
      }),
      kept.map(({ kind }) => kind).join("+")
    )
    queue = queue.filter((queued) => !kept.includes(queued))
  }
  return sent.join(",")
}

const ownersOn = async ({ chainId, client }: Chain) => {
  const root = await readSliceWalletRoot({
    account,
    chainId,
    client,
    owners: passkeys.map(idOf)
  })
  return passkeys
    .filter((passkey) =>
      root.owners.some((owner) => isAddressEqual(owner, idOf(passkey)))
    )
    .map(({ credential }) => credential.credentialIdHash.slice(-2))
    .join(",")
}

const inLineOn = async (chain: Chain) => {
  if (target === null) return fail("no target is stored.")
  return holdsSliceWalletAccountTarget({
    creation: { owners: created.owners, recovery: created.recovery },
    recoveryMethods: [recoveryMethod],
    state: await readSliceWalletAccountState({
      account,
      chainId: chain.chainId,
      client: chain.client,
      scope: getSliceWalletAccountTargetScope({
        passkeys: passkeys.map(({ credential }) => credential),
        recoveryMethods: [recoveryMethod],
        target
      })
    }),
    target
  })
}

// 2. Two passkeys added on chain A alone, the paymaster paying.
const deposited = await depositOf(chainA, paymaster)
const secondAdded = await signChange({
  by: firstPasskey,
  change: { kind: "add", passkey: passkeyOf(second).credential }
})
if (
  (await relay("second added, A", chainA, secondAdded.own(chainA))) !== "change"
)
  fail("chain A should take the second passkey's addition alone.")
const thirdAdded = await signChange({
  by: passkeyOf(second),
  change: { kind: "add", passkey: passkeyOf(third).credential }
})
if (
  (await relay("third added, A", chainA, thirdAdded.own(chainA))) !== "change"
)
  fail("chain A should take the third passkey's addition alone.")
if ((await ownersOn(chainA)) !== "c1,c2,c3")
  fail("chain A should hold the first three passkeys.")
if ((await depositOf(chainA, paymaster)) >= deposited)
  fail("the paymaster should have paid on chain A.")
if (await hasCode(chainB)) fail("chain B should still have no code.")

// 3. The fourth passkey, by the third, on both chains: chain B catches up.
// At a rollup's base fee and tip: within its caps, one operation's fees
// carry a deployment and two copies only at a rollup's prices (Anvil's own,
// 1 gwei, leave the priority fee's raise no room).
await chainB.anvil.setNextBlockBaseFeePerGas({
  baseFeePerGas: parseGwei("0.01")
})
await chainB.anvil.mine({ blocks: 1 })
const fourthAdded = await signChange({
  by: passkeyOf(third),
  change: { kind: "add", passkey: passkeyOf(fourth).credential }
})
const behind =
  fourthAdded.sponsored.find(({ chainId }) => chainId === chainB.chainId) ??
  fail(`no operation for chain B (${JSON.stringify(fourthAdded.skipped)}).`)
if ((behind.repaysGas ?? 0n) === 0n)
  fail("chain B's operation should repay the catch-up before it.")
if (
  (await relay("fourth added, A", chainA, fourthAdded.own(chainA))) !== "change"
)
  fail("chain A should take the fourth passkey's addition alone.")
const catchUp = await relay("fourth added, B", chainB, fourthAdded.own(chainB))
if (catchUp !== "deploy,copy,copy,change")
  fail(
    `chain B should take its deployment, each copy in a transaction of its own and the change, and took ${catchUp}.`
  )
for (const chain of chains) {
  if ((await ownersOn(chain)) !== "c1,c2,c3,c4")
    fail(`chain ${chain.chainId} should hold all four passkeys.`)
  if (!(await inLineOn(chain)))
    fail(`chain ${chain.chainId} should be in line with the target.`)
  if ((await chain.client.getBalance({ address: account })) !== 0n)
    fail(`the account should still hold no ETH on ${chain.chainId}.`)
}
const onB = ledger.filter(({ relay: name }) => name === "fourth added, B")
const spent = onB.reduce((sum, { costWei }) => sum + costWei, 0n)
const repaid = onB.reduce((sum, { repaidWei }) => sum + repaidWei, 0n)
if (repaid < spent)
  fail(
    `chain B's change repaid ${repaid} wei of the ${spent} its catch-up cost the relayer.`
  )

// 4. The fourth passkey signs on chain B with a plain signature.
const fourthAccount = await createSliceWalletRegisteredKernelAccount({
  address: account,
  chainId: chainB.chainId,
  client: chainB.client,
  credential: passkeyOf(fourth).credential,
  rootSigner: createSliceWalletLocalRootSigner({
    chainId: chainB.chainId,
    client: chainB.client,
    publicKey: passkeyOf(fourth).credential.publicKey,
    rootInstallHash: installHash,
    sign: testOwnerSigner(passkeyOf(fourth).owner, idOrigin)
  })
})
const message = "Sign in to an app on chain B"
const signature = parseErc6492Signature(
  await fourthAccount.signMessage({ message })
).signature
if (
  (await chainB.client.readContract({
    abi: parseAbi([
      "function isValidSignature(bytes32 hash, bytes signature) view returns (bytes4)"
    ]),
    address: account,
    args: [hashMessage(message), signature],
    functionName: "isValidSignature"
  })) !== "0x1626ba7e"
)
  fail("the fourth passkey's signature should verify on chain B.")

console.log("Catch-up e2e: every transaction, by chain and relay.")
for (const entry of ledger)
  console.log(
    `  chain ${entry.chainId}, ${entry.relay}: ${entry.kind} cost ${entry.costWei} wei, repaid ${entry.repaidWei} wei`
  )
console.log(
  `Catch-up e2e: passed; chain B's change repaid ${repaid} wei for the ${spent} its catch-up cost (${account}).`
)
