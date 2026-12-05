#!/usr/bin/env bun

/**
 * The Slice relayer's chain-facing code end to end on two chains with
 * Slice's Kernel v4 contracts (zerodevapp/kernel c960b42). A funded account
 * that holds none of the account's keys sends every transaction itself: no
 * bundler and no paymaster.
 *
 *   bun --conditions=development scripts/relay-two-chain-e2e.ts <rpcA> <rpcB>
 *
 * Both RPCs serve Anvil seeded by SeedKernel. Chain A is local development
 * (31337); chain B is chain 10, with its recorded Slice Staker. Each relay
 * below is what the ID registry does for one chain: the account's rows (kept
 * here as the registry keeps them, its catch-up copies among them), one read
 * of the chain, the plan, the funds of an account that pays against its
 * operation's prefund, its transactions, one simulation, and then the
 * sends, each from Anvil's account #8 with the gas the simulation gave it.
 *
 * 1. An account created by its first passkey and one guardian, on chain A
 *    only, holding no ETH on either chain.
 * 2. A second passkey added with one approval of the first: each chain's
 *    own operation and the change's catch-up copy, under one Merkle root.
 *    The account can't pay, so Slice relays the copy alone: on chain A as
 *    the account stands, on chain B after deploying it from its creation.
 *    Both chains then hold both passkeys as owners, under the creation's
 *    install hash, and are in line with the target.
 * 3. The account funded on chain A. A third passkey added, signed by the
 *    second: chain A takes its own operation, paid by the account (repaying
 *    the relayer at least what it cost); chain B, which can't pay
 *    (`account_unfunded`), takes the copy, Slice paying.
 * 4. The first passkey removed by the third, the same way: on both chains
 *    it is no owner, for good, and its own stop is refused
 *    (`signer_removed`).
 * 5. A recovery request stopped once by the second passkey, on both
 *    chains: its key goes from 0 to 2 on each.
 * 6. Nothing is sent for the third change's own operation sent again
 *    (`nonce_mismatch`).
 * 7. The gas of every transaction, by chain and step; each kind's cap is
 *    more than 1.5 times the most it used.
 */

import {
  type Address,
  createPublicClient,
  createWalletClient,
  defineChain,
  type Hex,
  http,
  isAddressEqual,
  parseEther
} from "viem"
import { entryPoint09Abi } from "viem/account-abstraction"
import { privateKeyToAccount } from "viem/accounts"
import {
  getSliceWalletAccountTargetScope,
  holdsSliceWalletAccountTarget
} from "../src/accountTarget"
import { applySliceWalletAccountTargetChange } from "../src/accountTargetCalls"
import { serializeSliceWalletAccountTargetProof } from "../src/protocol/accountTarget"
import { readSliceWalletRoot } from "../src/protocol/authorization"
import {
  sliceWalletCurrentDeploymentProfileId,
  sliceWalletKernelAddresses
} from "../src/protocol/constants"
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
  getSliceWalletRootOperationApprovalHash,
  sliceWalletRootCreationSalt
} from "../src/protocol/weightedRoot"
import { getSliceWalletRecoveryNonceKey } from "../src/recovery"
import { buildSliceWalletRecoveryStop } from "../src/recoveryStop"
import { readSliceWalletUserOperationEvents } from "../src/relay/batch"
import { getSliceWalletRelayShortfall } from "../src/relay/fees"
import { sliceWalletRelayLimits } from "../src/relay/limits"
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
  getSliceWalletAccountChangeApproval,
  getSliceWalletAccountChangeProof,
  prepareSliceWalletAccountChange,
  signSliceWalletAccountChange
} from "../src/rotation/change"
import { getSliceWalletAccountCreation } from "../src/rotation/creation"
import { readSliceWalletAccountState } from "../src/rotation/state"
import { createTestOwner, signTestOwnerApproval } from "../src/test/testOwner"
import type { SliceWalletRecoveryStop } from "../src/types/recoveryStop"
import type {
  SliceWalletRelayOperation,
  SliceWalletRelayOperationRequest,
  SliceWalletRelayPasskey
} from "../src/types/relay"

// Anvil's first account creates the account on chain A and funds it, and
// stands for its guardian. Its ninth (#8) is the relayer's: it holds none of
// the account's keys.
const broadcaster = privateKeyToAccount(
  "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
)
const sender = privateKeyToAccount(
  "0xdbda1821b80551c9d65939329250298aa3472ba22feea921c0cf5d620ea67b97"
)
const idOrigin = "http://localhost"

const fail = (message: string): never => {
  throw new Error(`Relay e2e: ${message}`)
}

// The runner starts both chains on ports the system assigns: no port is
// known beforehand to fall back to.
const urlArgument = (index: number) =>
  process.argv[index] ??
  fail("run scripts/run-wallet-two-chain-e2e.sh, which passes both RPC URLs.")

const connect = async (chainId: number, rpcUrl: string) => {
  const chain = defineChain({
    contracts: {
      multicall3: { address: "0xcA11bde05977b3631167028862bE2a173976CA11" }
    },
    id: chainId,
    name: `Slice relay Anvil ${chainId}`,
    nativeCurrency: { decimals: 18, name: "Ether", symbol: "ETH" },
    rpcUrls: { default: { http: [rpcUrl] } }
  })
  const client = createPublicClient({ chain, transport: http(rpcUrl) })
  if ((await client.getChainId()) !== chainId)
    fail(`the RPC for ${chainId} serves another chain.`)
  return {
    chainId,
    client,
    /** The node as the relayer reads its fees. */
    node: createSliceWalletRelayNode({ url: rpcUrl }),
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

// 1. The account: its first passkey and one guardian, on chain A only.
const first = await newPasskey(0xa1)
const second = await newPasskey(0xa2)
const third = await newPasskey(0xa3)
const recoveryGuardians = createSliceWalletRecoveryGuardians({
  keys: [{ address: broadcaster.address, kind: "wallet" }],
  threshold: 1
})
const creationRow = {
  accountIndex: 0,
  ...first.credential,
  factoryVersion: sliceWalletCurrentDeploymentProfileId,
  recoveryGuardians
}
const { account } = getSliceWalletAccountCreation({
  chainId: chainA.chainId,
  credential: first.credential,
  index: 0n,
  initConfig: (
    await buildRecoveryPermissionInitConfig({
      chainId: chainA.chainId,
      recoveryGuardians
    })
  ).initConfig
})
// How the relayer learns it: from the registry's row alone.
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
  owners: [first.credential],
  salt: sliceWalletRootCreationSalt
})

const hasCode = async ({ client }: Chain) => {
  const code = await client.getCode({ address: account })
  return code !== undefined && code !== "0x"
}
if (!(await hasCode(chainA)) || (await hasCode(chainB)))
  fail("the account should have code on chain A alone.")

/** What the account pays its operations with on a chain: ETH and its deposit. */
const fundsOn = async ({ client }: Chain) => {
  const [balance, deposit] = await Promise.all([
    client.getBalance({ address: account }),
    client.readContract({
      abi: entryPoint09Abi,
      address: sliceWalletEntryPoint.address,
      args: [account],
      functionName: "balanceOf"
    })
  ])
  return balance + deposit
}

// The ID registry's rows: the passkeys, the target, the copies and stops.
const rows: SliceWalletRelayPasskey[] = [first, second, third].map(
  ({ credential }) => ({ credential, removed: false })
)
let target: SliceWalletAccountTarget | null = null
let row: SliceWalletAccountTargetRow | null = null
const copyEntries: { signer: unknown; userOperation: unknown }[] = []

/** Every transaction the relayer sent, for the figures printed at the end. */
const ledger: {
  chainId: number
  costWei: bigint
  gasUsed: bigint
  kind: string
  relay: string
  repaidWei: bigint
}[] = []

/**
 * One chain's relay, as the ID registry runs it: the request is admitted
 * with no chain read, the chain is read once, and an operation the account
 * pays for is refused when its ETH and deposit there don't cover its
 * prefund (`account_unfunded`). The plan is simulated once, and each
 * transaction is sent by the relayer's own account with the gas its
 * simulation used.
 */
const relay = async (
  name: string,
  chain: Chain,
  {
    operations = [],
    sponsored = true,
    stops = []
  }: {
    operations?: readonly SliceWalletRelayOperationRequest[]
    sponsored?: boolean
    stops?: readonly SliceWalletRecoveryStop[]
  } = {}
) => {
  const { chainId, client } = chain
  const admitted: SliceWalletRelayOperation[] = []
  for (const operation of operations) {
    const parsed = parseSliceWalletRelayOperation({
      account,
      idOrigin,
      operation,
      passkeys: rows,
      row
    })
    if ("refused" in parsed) return { reason: parsed.refused } as const
    admitted.push(parsed.operation)
  }
  const copies = getSliceWalletRelayStoredCopies({
    account,
    chainIds: [chainId],
    entries: copyEntries,
    idOrigin,
    row
  })
  const operation = getSliceWalletRelayOperationFor({
    chainId,
    operations: admitted
  })
  const creation = await getSliceWalletRelayCreation({
    account,
    chainId,
    credentials: [creationRow]
  })
  const scope = getSliceWalletRelayScope({
    creation,
    passkeys: rows,
    row,
    stops: [
      ...(operation?.operation.kind === "stop" ? [operation.operation] : []),
      ...stops
    ]
  })
  const state = await readSliceWalletAccountState({
    account,
    chainId,
    client,
    scope
  })
  const plan = planSliceWalletRelay({
    account,
    copies,
    creation,
    operation,
    row,
    sponsored,
    state,
    stops
  })
  if (plan.status !== "planned")
    return plan.status === "current"
      ? ({ current: true } as const)
      : ({ reason: plan.reason } as const)
  for (const step of plan.steps)
    if (
      step.kind === "operation" &&
      getSliceWalletRelayShortfall({
        funds: state.funds,
        gas: step.operation.userOperation
      }) > 0n
    )
      return { reason: "account_unfunded" } as const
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
    return {
      reason: `simulation_failed (${simulation.reason} at step ${simulation.failed})`
    } as const
  const wallet = chain.walletOf(sender)
  const kinds: string[] = []
  for (const [index, transaction] of transactions.entries()) {
    const step = plan.steps[index]
    const receipt = await client.waitForTransactionReceipt({
      hash: await wallet.sendTransaction({
        data: transaction.data,
        gas: getSliceWalletRelayGasLimit({
          gasUsed: simulation.gasUsed[index] ?? fail("no simulated gas."),
          // Anvil takes no gas for a transaction's data.
          l1Gas: 0n,
          transaction
        }),
        to: transaction.to,
        value: 0n
      })
    })
    if (receipt.status !== "success")
      fail(`the ${transaction.kind} reverted on chain ${chainId}.`)
    const kind =
      step?.kind === "operation" ? step.operation.kind : transaction.kind
    kinds.push(kind)
    ledger.push({
      chainId,
      costWei: receipt.gasUsed * receipt.effectiveGasPrice,
      gasUsed: receipt.gasUsed,
      kind: transaction.kind,
      relay: name,
      repaidWei: readSliceWalletUserOperationEvents(receipt.logs).reduce(
        (sum, { actualGasCost }) => sum + actualGasCost,
        0n
      )
    })
  }
  return { sent: kinds.join(",") } as const
}
type Relayed = Awaited<ReturnType<typeof relay>>

const describe = (relayed: Relayed) =>
  "sent" in relayed
    ? relayed.sent
    : "current" in relayed
      ? "current"
      : `refused: ${relayed.reason}`
const expectRelay = (relayed: Relayed, expected: string, where: string) => {
  if (describe(relayed) !== expected)
    fail(`${where} should be ${expected}, and was ${describe(relayed)}.`)
}

/** The owners of the account's root on a chain, among the three passkeys. */
const ownersOn = async ({ chainId, client }: Chain) => {
  const root = await readSliceWalletRoot({
    account,
    chainId,
    client,
    owners: [first, second, third].map(idOf)
  })
  if (root.installHash !== installHash)
    fail(`chain ${chainId}'s root is under another install.`)
  return [first, second, third]
    .filter((passkey) =>
      root.owners.some((owner) => isAddressEqual(owner, idOf(passkey)))
    )
    .map(({ credential }) => credential.credentialIdHash.slice(-2))
    .join(",")
}

/** Whether a chain is in line with the stored target, by its state alone. */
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
        passkeys: [first.credential, second.credential, third.credential],
        recoveryMethods: [recoveryMethod],
        target
      })
    }),
    target
  })
}

/**
 * A change `by` signs with one approval: each chain's own operation, priced
 * at the chain's quote, and the copy, under one Merkle root. The registry
 * stores the target, proven by the copy, and the copy itself.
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
    passkeys: [first.credential, second.credential, third.credential],
    recoveryMethods: [recoveryMethod],
    target: next
  })
  const priced = await Promise.all(
    chains.map(async (chain) => {
      const fees = await readSliceWalletRelayFees(chain.node, chain.chainId)
      if (fees.status !== "priced") return fail("a chain can't be priced.")
      const quote =
        getSliceWalletRelayQuote({
          baseFeePerGas: fees.baseFeePerGas,
          chainId: chain.chainId,
          dataFeePerByteWei: 0n,
          maxPriorityFeePerGas: fees.tip
        }) ?? fail("a chain can't be quoted.")
      return {
        chainId: chain.chainId,
        quote,
        state: await readSliceWalletAccountState({
          account,
          chainId: chain.chainId,
          client: chain.client,
          scope
        })
      }
    })
  )
  const prepared = prepareSliceWalletAccountChange({
    chains: priced,
    creation: { ...creation, call: created.call },
    previous: target ?? creation,
    signer: by.credential,
    target: next
  })
  const operations: {
    chainId: number | null
    userOperation: SliceWalletAccountTargetUserOperation
  }[] = [
    ...prepared.operations,
    { chainId: null, userOperation: prepared.copy }
  ]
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
  /** Each chain's own operation, as a request names it. */
  const own = (chain: Chain): SliceWalletRelayOperationRequest => {
    const found =
      signed.find(({ chainId }) => chainId === chain.chainId) ??
      fail(`the change has no operation of chain ${chain.chainId}.`)
    return {
      chainIds: [chain.chainId],
      signer,
      userOperation: found.userOperation
    }
  }
  return { own, prepared }
}

// 2. The second passkey, added by the first with one approval. The account
// holds no ETH: Slice sends the copy alone, deploying the account on B.
const addition = await signChange({
  by: first,
  change: { kind: "add", passkey: second.credential }
})
if (addition.prepared.operations.length !== 2)
  fail("the addition should have one operation for each chain.")
for (const chain of chains)
  if ((await fundsOn(chain)) !== 0n) fail("the account should hold nothing.")
expectRelay(
  await relay("addition, A", chainA, { operations: [addition.own(chainA)] }),
  "refused: account_unfunded",
  "the addition's own operation on chain A"
)
expectRelay(await relay("addition, A", chainA), "copy", "chain A's copy")
expectRelay(
  await relay("addition, B", chainB),
  "deploy,copy",
  "chain B's deployment and copy"
)
for (const chain of chains) {
  if ((await ownersOn(chain)) !== "a1,a2")
    fail(`chain ${chain.chainId} should hold the first two passkeys.`)
  if (!(await inLineOn(chain)))
    fail(`chain ${chain.chainId} should be in line with the first target.`)
}
expectRelay(await relay("again, B", chainB), "current", "chain B again")

// 3. The account pays on chain A: the third passkey, added by the second.
await chainA.client.waitForTransactionReceipt({
  hash: await chainA.walletOf(broadcaster).sendTransaction({
    to: account,
    value: parseEther("1")
  })
})
const third1 = await signChange({
  by: second,
  change: { kind: "add", passkey: third.credential }
})
expectRelay(
  await relay("third added, A", chainA, {
    operations: [third1.own(chainA)],
    sponsored: false
  }),
  "change",
  "chain A's own operation"
)
expectRelay(
  await relay("third added, B", chainB, { operations: [third1.own(chainB)] }),
  "refused: account_unfunded",
  "chain B's own operation"
)
expectRelay(await relay("third added, B", chainB), "copy", "chain B's copy")
for (const chain of chains)
  if ((await ownersOn(chain)) !== "a1,a2,a3")
    fail(`chain ${chain.chainId} should hold all three passkeys.`)

// 4. The first passkey removed by the third.
const removal = await signChange({
  by: third,
  change: { kind: "remove", passkey: first.credential }
})
expectRelay(
  await relay("first removed, A", chainA, {
    operations: [removal.own(chainA)],
    sponsored: false
  }),
  "change",
  "chain A's removal"
)
expectRelay(
  await relay("first removed, B", chainB),
  "copy",
  "chain B's removal"
)
for (const chain of chains) {
  if ((await ownersOn(chain)) !== "a2,a3")
    fail(`chain ${chain.chainId} should hold the second and third passkeys.`)
  if (!(await inLineOn(chain)))
    fail(`chain ${chain.chainId} should be in line with the third target.`)
}
/** The one-prompt stop of `request` by `by`, signed once for every chain. */
const stopBy = async (
  by: Passkey,
  request: { permissionId: Hex; requestKey: bigint }
): Promise<SliceWalletRecoveryStop> => {
  const signer = { ...by.credential, installHash }
  const { hash, userOperation } = buildSliceWalletRecoveryStop({
    account,
    gas: sliceWalletRelayLimits.signedGas,
    request,
    sequence: 0n,
    signer
  })
  return {
    request,
    sequence: 0n,
    signer,
    userOperation: {
      ...userOperation,
      signature: await signTestOwnerApproval({
        hash: getSliceWalletRootOperationApprovalHash({
          chainId: chainA.chainId,
          installHash,
          replayable: true,
          userOperationHash: hash,
          validator: sliceWalletKernelAddresses.weightedValidator
        }),
        origin: idOrigin,
        owner: by.owner
      })
    }
  }
}
const stopRequestOf = (stop: SliceWalletRecoveryStop, chain: Chain) => ({
  chainIds: [chain.chainId],
  signer: stop.signer,
  userOperation: stop.userOperation
})

// The registry marks the first passkey removed: its own stop is refused.
const firstRow = rows.find(
  ({ credential }) =>
    credential.credentialIdHash === first.credential.credentialIdHash
)
if (firstRow !== undefined) firstRow.removed = true
const request = {
  permissionId: recoveryMethod.permissionId,
  requestKey: 0x51cen
}
expectRelay(
  await relay("first's stop, A", chainA, {
    operations: [stopRequestOf(await stopBy(first, request), chainA)]
  }),
  "refused: signer_removed",
  "a stop of the removed passkey"
)

// 5. A recovery request stopped once by the second passkey, on both chains.
const stop = await stopBy(second, request)
for (const chain of chains) {
  const requestKey = getSliceWalletRecoveryNonceKey(request)
  const sequenceOn = async () =>
    (await chain.client.readContract({
      abi: entryPoint09Abi,
      address: sliceWalletEntryPoint.address,
      args: [account, requestKey],
      functionName: "getNonce"
    })) & 0xffffffffffffffffn
  const stood = await sequenceOn()
  expectRelay(
    await relay(`stop, ${chain.chainId}`, chain, {
      operations: [stopRequestOf(stop, chain)]
    }),
    "stop",
    `the stop on chain ${chain.chainId}`
  )
  if ((await sequenceOn()) !== stood + 2n)
    fail(`the stop should burn the request's key twice on ${chain.chainId}.`)
}

// 6. Nothing is sent for the third change's own operation again.
expectRelay(
  await relay("again, A", chainA, {
    operations: [removal.own(chainA)],
    sponsored: false
  }),
  "refused: nonce_mismatch",
  "the removal sent again"
)

// 7. The figures.
console.log("Relay e2e: every transaction, by chain and step.")
for (const entry of ledger)
  console.log(
    `  chain ${entry.chainId}, ${entry.relay}: ${entry.kind} used ${entry.gasUsed} gas, cost ${entry.costWei} wei, repaid ${entry.repaidWei} wei`
  )
for (const entry of ledger)
  if (
    entry.relay.startsWith("third added, A") &&
    entry.repaidWei < entry.costWei
  )
    fail("the account's own operation repaid the relayer less than it cost.")
const most = (kind: string) =>
  ledger
    .filter((entry) => entry.kind === kind)
    .reduce((top, { gasUsed }) => (gasUsed > top ? gasUsed : top), 0n)
for (const [kind, cap] of [
  ["deploy", sliceWalletRelayLimits.deploymentGas],
  ["operation", sliceWalletRelayLimits.transactionGas]
] as const)
  if (most(kind) * 3n > cap * 2n)
    fail(
      `a ${kind} used ${most(kind)} gas: its cap of ${cap} is under 1.5 times that.`
    )
console.log(
  `Relay e2e: passed, ${ledger.length} transactions on two chains for one account (${account as Address}).`
)
