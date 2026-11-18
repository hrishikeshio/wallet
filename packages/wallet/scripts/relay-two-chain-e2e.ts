#!/usr/bin/env bun

/**
 * The Slice relayer's chain-facing code end to end on two chains with
 * Slice's Kernel v4 contracts (zerodevapp/kernel c960b42). A funded account
 * that holds none of the account's keys sends every transaction itself: no
 * bundler and no paymaster. Through step 11 the account never holds ETH or
 * an EntryPoint deposit on either chain; steps 12 and 13 take three more
 * accounts, funded to pay for their own operations.
 *
 *   bun --conditions=development scripts/relay-two-chain-e2e.ts <rpcA> <rpcB>
 *
 * Both RPCs serve Anvil seeded by SeedKernel. Chain A is local development
 * (31337), whose manifest names no P-256 precompile, so its signatures are
 * encoded for the Solidity verifier; chain B is chain 10, whose manifest
 * names one. Each relay below is what the Slice API does for one chain: the
 * account's rows (kept here as the ID registry keeps them), one read of the
 * chain, the plan, the funds of an account that pays against its
 * operation's prefund, its transactions, one simulation, and then the sends,
 * each from Anvil's account #8 with the gas the simulation gave it.
 *
 * 1. An account with a main passkey and one guardian, created on chain A
 *    only. On chain B it has no code. Its balance and its EntryPoint deposit
 *    are 0 on both chains, here and after every step.
 * 2. A phone the main passkey approved. A relay naming chain B and the
 *    phone deploys the account there and installs the phone. The same
 *    relay again finds the chain current and sends nothing.
 * 3. A spare passkey, approved and never used. The main passkey removes it:
 *    the account's first target, each chain's calls built from its state
 *    (all four burns of the spare's approval keys and the two markers), signed
 *    once with no fee and the relay's gas. Relayed on both chains, both
 *    are in line with the target, which their state says and never their
 *    markers, and the spare's key stands at 1. On chain B as it stood
 *    before, the stored proof alone does the same with no operation in the
 *    request.
 * 4. Nothing is sent for: the removed spare's installation; the same change
 *    with the burn left out; an operation with a fee, from an account that
 *    can't pay it (`account_unfunded`, the whole prefund short, before any
 *    simulation); a guardian's recovery proposal; an operation the removed
 *    spare signed.
 * 5. The phone, installed on chain B and only approved on chain A, removes
 *    a second passkey: the account's second target, signed once. On chain A
 *    the relay installs the phone first.
 *
 * Then the one-prompt stop of a recovery request, on a second account whose
 * two chains stand differently (`OnePromptStop.t.sol` proves the contracts'
 * part). Its stops are kept here as they are kept beside its target, and
 * handed to the plan directly.
 *
 * 6. A second account on chain A only. A stop its main passkey signs
 *    before anything else is refused on chain B, where the account has no
 *    code, and nothing is deployed for it. Then chain A: two changes of the
 *    main passkey (its change key at sequence 2), a phone installed, a
 *    guardian's proposal pending. Chain B: the account created through
 *    KernelFactory and nothing more: the change key at 0, the phone only
 *    approved, nothing of the request.
 * 7. That one signed stop, relayed on both: chain A's request key goes
 *    from 1 to 3, chain B's from 0 to 2. The proposal is then refused on
 *    chain B, and the execution on chain A after its delay.
 * 8. The stop as it is stored, read back and verified with no chain, on
 *    chain B as it stood before step 7: stopped there with no signature
 *    and no operation in the request.
 * 9. A second request. The phone signs one stop: on chain B its approval
 *    is handed in first, and both chains end the request.
 * 10. The first request signed again by the guardian from where its key
 *    stands on chain A (its proposal at sequence 3). The main passkey's
 *    second stop, at sequence 1 of its stop key, ends it there. On chain B
 *    as it stood before step 7 that stop waits for the stored first one,
 *    then runs.
 * 11. Nothing is sent for: three burns; a cancel beside the burns; a nonce
 *    key that is not the burned request's; a fee, which only a change
 *    takes; a stop signed by a passkey the account removed.
 *
 * Then operations the account pays for, on three accounts created on both
 * chains and funded there, the only ones that hold anything.
 *
 * 12. A stop the account pays for: a change of the two burns of a request,
 *    on the main passkey's change key, priced as Slice ID prices a change
 *    (each chain's quote and the fixed budgets of two calls) and signed
 *    once. Relayed on both chains as production relays, with no chain
 *    sponsored, it takes exactly its `actualGasCost`
 *    from the account's ETH and deposit there, and EntryPoint repays the
 *    relayer at least what the transaction cost it.
 * 13. One `handleOps` on each chain, cut, run and encoded as the relayer
 *    does its queue: two payers' next stops, and between them a third
 *    payer's change whose call reverts (the cancel of a proposal no chain
 *    holds). The dry run leaves that one out (`calls_reverted`: its account
 *    would pay for nothing) and the batch carries no event of it; the two
 *    land in one transaction, sent with the gas limit the dry run gave it,
 *    which repays the relayer at least what it cost.
 * 14. The gas, the cost and what EntryPoint repaid of every transaction, by
 *    chain and step; each kind's cap, a batch's included, is more than 1.5
 *    times the most it used.
 */

import {
  type Address,
  createPublicClient,
  createTestClient,
  createWalletClient,
  defineChain,
  encodeFunctionData,
  type Hex,
  http,
  isAddressEqual,
  parseEther
} from "viem"
import {
  entryPoint09Abi,
  toPackedUserOperation
} from "viem/account-abstraction"
import { privateKeyToAccount } from "viem/accounts"
import {
  buildSliceWalletAccountTargetCalls,
  getSliceWalletAccountTargetMarkers,
  getSliceWalletAccountTargetScope,
  holdsSliceWalletAccountTarget,
  selectSliceWalletAccountTargetRemoved
} from "../src/accountTarget"
import { getSliceWalletDeviceApprovalChallenge } from "../src/deviceApproval"
import { readSliceWalletDeviceState } from "../src/deviceState"
import { encodeKernelCalls } from "../src/kernel/execution"
import {
  encodeSliceWalletSyntheticWebAuthnSignature,
  generateSliceWalletP256KeyPair
} from "../src/p256"
import {
  buildSliceWalletAccountTargetProof,
  parseSliceWalletAccountTarget,
  serializeSliceWalletAccountTargetProof
} from "../src/protocol/accountTarget"
import {
  sliceWalletCurrentDeploymentProfileId,
  sliceWalletKernelAddresses
} from "../src/protocol/constants"
import {
  getSliceWalletDeviceInstallNonceKey,
  getSliceWalletDevicePermissionId,
  sliceWalletDeviceApprovalLimit
} from "../src/protocol/devicePermission"
import {
  buildRecoveryPermissionInitConfig,
  createSliceWalletRecoveryKeyGuardians,
  encodeSliceWalletSecp256k1Approval,
  sliceWalletEntryPoint
} from "../src/protocol/index"
import {
  encodeKernelPermissionSignature,
  getKernelReplayableRootNonceKey
} from "../src/protocol/kernel"
import {
  encodeSliceWalletRecoveryGuardianSignature,
  getSliceWalletRecoveryApprovalTypedData,
  getSliceWalletRecoveryFinalizationTypedData,
  readSliceWalletRecoveryConfigurationHash
} from "../src/protocol/recoveryGuardians"
import type {
  SliceWalletAccountTarget,
  SliceWalletAccountTargetRow,
  SliceWalletAccountTargetSigner
} from "../src/protocol/types/accountTarget"
import {
  createSliceWalletRootSalt,
  getSliceWalletRootOperationApprovalHash,
  sliceWalletRootCreationSalt,
  toSliceWalletRootConfiguration
} from "../src/protocol/weightedRoot"
import {
  attachSliceWalletRecoverySignature,
  buildRecoveryCancelCall,
  buildRecoveryProposalCall,
  buildRecoveryRequestBurnCalls,
  buildRecoveryRotationCalls,
  getSliceWalletRecoveryNonceKey,
  prepareSliceWalletRecoveryExecution
} from "../src/recovery"
import {
  buildSliceWalletRecoveryStop,
  getSliceWalletRecoveryStopNonceKey
} from "../src/recoveryStop"
import {
  cutSliceWalletRelayBatch,
  getSliceWalletRelayOperationBatchGas,
  getSliceWalletRelayOperationSize,
  readSliceWalletUserOperationEvents
} from "../src/relay/batch"
import {
  dryRunSliceWalletRelayBatch,
  getSliceWalletRelayBatchGasLimit
} from "../src/relay/dryRun"
import { getSliceWalletRelayShortfall } from "../src/relay/fees"
import { sliceWalletRelayLimits } from "../src/relay/limits"
import {
  createSliceWalletRelayNode,
  readSliceWalletRelayFees
} from "../src/relay/node"
import {
  getSliceWalletRelayStoredOperation,
  getSliceWalletRelayStoredStops,
  parseSliceWalletRelayOperation
} from "../src/relay/operation"
import { parseSliceWalletRelayPasskey } from "../src/relay/passkey"
import {
  getSliceWalletRelayCreation,
  getSliceWalletRelayOperationFor,
  getSliceWalletRelayScope,
  planSliceWalletRelay
} from "../src/relay/plan"
import {
  getSliceWalletRelayOperationGas,
  getSliceWalletRelayQuote
} from "../src/relay/quote"
import { simulateSliceWalletRelay } from "../src/relay/simulation"
import {
  buildSliceWalletRelayTransactions,
  getSliceWalletRelayGasLimit
} from "../src/relay/transactions"
import {
  getSliceWalletRoot,
  getSliceWalletRootDummySignature
} from "../src/rootValidator"
import { getSliceWalletAccountCreation } from "../src/rotation/creation"
import { getSliceWalletAccountChangeGas } from "../src/rotation/estimate"
import {
  adaptSliceWalletReplayableSignature,
  combineSliceWalletRotationGas,
  getSliceWalletReplayableEntryPointHash,
  getSliceWalletReplayableOperationHash,
  getSliceWalletReplayablePrefund,
  getSliceWalletRotationNonceKey,
  toSliceWalletReplayableViemUserOperation
} from "../src/rotation/operation"
import { readSliceWalletAccountState } from "../src/rotation/state"
import { signTestPasskeyApproval } from "../src/test/passkeyApproval"
import type { SliceWalletDeviceApproval } from "../src/types/device"
import type { SliceWalletRecoveryCall } from "../src/types/recovery"
import type {
  SliceWalletRecoveryStop,
  SliceWalletRecoveryStopRequest
} from "../src/types/recoveryStop"
import type {
  SliceWalletRelayOperation,
  SliceWalletRelayOperationRequest,
  SliceWalletRelayPasskey
} from "../src/types/relay"
import type { SliceWalletReplayableUserOperation } from "../src/types/rotation"

// Anvil's first account creates the account on chain A, and stands for its
// guardian. Its ninth (#8) is the relayer's: it holds none of the account's
// keys, and is the one the Slice API signs with on the local chain.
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
if (
  !isAddressEqual(sender.address, "0x23618e81E3f5cdF7f54C3d65f7FBc0aBf5B21E8f")
)
  fail("the relayer's account is not Anvil's #8.")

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
    test: createTestClient({ chain, mode: "anvil", transport: http(rpcUrl) }),
    walletOf: (account: typeof sender) =>
      createWalletClient({ account, chain, transport: http(rpcUrl) })
  }
}
type Chain = Awaited<ReturnType<typeof connect>>

const chainA = await connect(31_337, urlArgument(2))
const chainB = await connect(10, urlArgument(3))
const chains = [chainA, chainB] as const

type Passkey = {
  credential: { credentialIdHash: Hex; publicKey: Hex }
  key: CryptoKey
}
const newPasskey = async (id: number): Promise<Passkey> => {
  const pair = await generateSliceWalletP256KeyPair()
  return {
    credential: {
      credentialIdHash: `0x${id.toString(16).padStart(64, "0")}`,
      publicKey: pair.publicKeyHex
    },
    key: pair.privateKey
  }
}
/**
 * A passkey's assertion over `challenge`, as a browser's authenticator
 * gives it: it names no chain, and the relay encodes it for each chain's
 * verifier.
 */
const assertionOf = ({ key }: Passkey, challenge: Hex) =>
  encodeSliceWalletSyntheticWebAuthnSignature({
    chainId: chainA.chainId,
    challenge,
    key,
    origin: idOrigin,
    rpId: new URL(idOrigin).hostname,
    usePrecompiled: false
  })

/**
 * The root configuration `by`'s approvals sign under: the one every chain
 * holds, read from each (a chain without the account holds its creation's).
 */
const rootConfigurationOf = async (by: Passkey) => {
  const configurations = new Set(
    await Promise.all(
      chains.map(async ({ chainId, client }) =>
        toSliceWalletRootConfiguration({
          publicKey: by.credential.publicKey,
          read: (await getSliceWalletRoot({ account, chainId, client }))
            .configuration
        })
      )
    )
  )
  const [configuration, ...others] = configurations
  if (configuration === undefined || others.length > 0)
    return fail("the chains hold different root configurations.")
  return configuration
}
/** `by`'s packed root approval of `challenge`, as the weighted modules take it. */
const rootApprovalOf = ({ credential, key }: Passkey, challenge: Hex) =>
  signTestPasskeyApproval({
    challenge,
    key,
    origin: idOrigin,
    publicKey: credential.publicKey
  })
/**
 * `by`'s signature of a replayable operation's `hash`: a device's
 * assertion, or the root's packed approval under every chain's root
 * configuration.
 */
const replayableSignatureOf = async (
  by: Passkey,
  kind: "device" | "root",
  hash: Hex
) =>
  kind === "root"
    ? rootApprovalOf(
        by,
        getSliceWalletRootOperationApprovalHash({
          chainId: chainA.chainId,
          configuration: await rootConfigurationOf(by),
          replayable: true,
          userOperationHash: hash,
          validator: sliceWalletKernelAddresses.weightedValidator
        })
      )
    : encodeKernelPermissionSignature({
        policySignatures: ["0x"],
        signerSignature: await assertionOf(by, hash)
      })

// 1. The account: a main passkey and one guardian, on chain A only.
const main = await newPasskey(0xa5)
const recoveryGuardians = createSliceWalletRecoveryKeyGuardians(
  broadcaster.address
)
/** The ID registry's row of the passkey an account is created with. */
const creationRowOf = ({ credential }: Passkey) => ({
  accountIndex: 0,
  ...credential,
  factoryVersion: sliceWalletCurrentDeploymentProfileId,
  recoveryGuardians
})
const accountOf = async ({ credential }: Passkey): Promise<Address> =>
  getSliceWalletAccountCreation({
    chainId: chainA.chainId,
    credential,
    index: 0n,
    initConfig: (
      await buildRecoveryPermissionInitConfig({
        chainId: chainA.chainId,
        recoveryGuardians
      })
    ).initConfig
  }).account
// The account every helper below acts for: this one until step 6, which
// takes a second.
let creationRow = creationRowOf(main)
let account = await accountOf(main)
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

/** What `holder` pays its operations with on a chain: ETH and its deposit. */
const fundsOn = async ({ client }: Chain, holder: Address) => {
  const [balance, deposit] = await Promise.all([
    client.getBalance({ address: holder }),
    client.readContract({
      abi: entryPoint09Abi,
      address: sliceWalletEntryPoint.address,
      args: [holder],
      functionName: "balanceOf"
    })
  ])
  return { balance, deposit }
}
/**
 * The account pays nothing: no ETH and no EntryPoint deposit, anywhere.
 * Every account holds nothing but the three of steps 12 and 13, funded to
 * pay for their own operations.
 */
const expectUnfunded = async (after: string, holder = account) => {
  for (const chain of chains) {
    const { balance, deposit } = await fundsOn(chain, holder)
    if (balance !== 0n || deposit !== 0n)
      fail(
        `after ${after}, the account holds ${balance} wei and a deposit of ${deposit} wei on chain ${chain.chainId}.`
      )
  }
}
const hasCode = async ({ client }: Chain) => {
  const code = await client.getCode({ address: account })
  return code !== undefined && code !== "0x"
}
if (!(await hasCode(chainA)) || (await hasCode(chainB)))
  fail("the account should have code on chain A alone.")
await expectUnfunded("its creation")

// The ID registry's rows: each passkey with its approvals, and the target.
let rows: SliceWalletRelayPasskey[] = [
  { approvals: [], credential: main.credential, removed: false }
]
let row: SliceWalletAccountTargetRow | null = null
/** A device passkey a main passkey approves: one signature, no chain. */
const addDevice = async (id: number, by = main) => {
  const device = await newPasskey(id)
  const configuration = await rootConfigurationOf(by)
  const approval: SliceWalletDeviceApproval = {
    configuration,
    index: 0,
    root: by.credential,
    signature: await rootApprovalOf(
      by,
      getSliceWalletDeviceApprovalChallenge({
        account,
        approvalIndex: 0,
        configuration,
        credential: device.credential
      })
    )
  }
  rows.push({
    approvals: [approval],
    credential: device.credential,
    removed: false
  })
  return device
}
const deviceOn = (chain: Chain, { credential }: Passkey) =>
  readSliceWalletDeviceState({ account, client: chain.client, credential })

type Sent = {
  costWei: bigint
  gasLimit: bigint
  gasUsed: bigint
  kind: string
  /** What EntryPoint repaid the relayer: its operations' `actualGasCost`. */
  repaidWei: bigint
  simulatedGas: bigint
}
/** Every transaction the relayer sent, for the figures printed at the end. */
const ledger: (Sent & { chainId: number; relay: string })[] = []
/** What a transaction's operations repaid, from their `UserOperationEvent`s. */
const repaidBy = (events: readonly { actualGasCost: bigint }[]) =>
  events.reduce((sum, { actualGasCost }) => sum + actualGasCost, 0n)

/**
 * One chain's relay, as the Slice API runs it: the request is admitted with
 * no chain read, the chain is read once, and an operation the account pays
 * for is refused when its ETH and deposit there don't cover its prefund
 * (`account_unfunded`, with the shortfall). The plan is simulated once, and
 * each transaction is sent by the relayer's own account with the gas its
 * simulation used and a quarter more.
 */
const relay = async (
  name: string,
  chain: Chain,
  {
    install = [],
    operations = [],
    sponsored = true,
    stops = []
  }: {
    install?: readonly Passkey[]
    operations?: readonly SliceWalletRelayOperationRequest[]
    /**
     * Whether Slice pays for the chain's deployment, hand-ins and operations
     * that charge no fee: production's account-paid relayer pays for none.
     */
    sponsored?: boolean
    /** The account's stored stops, read and verified with no chain. */
    stops?: readonly SliceWalletRecoveryStop[]
  } = {}
) => {
  const { chainId, client } = chain
  for (const { credential } of install) {
    const parsed = parseSliceWalletRelayPasskey({
      account,
      credentialIdHash: credential.credentialIdHash,
      idOrigin,
      passkeys: rows
    })
    if ("refused" in parsed)
      return { reason: parsed.refused, status: "refused" } as const
  }
  const admitted: SliceWalletRelayOperation[] = []
  for (const operation of operations) {
    const parsed = parseSliceWalletRelayOperation({
      account,
      idOrigin,
      operation,
      passkeys: rows,
      row
    })
    if ("refused" in parsed)
      return { reason: parsed.refused, status: "refused" } as const
    admitted.push(parsed.operation)
  }
  const stored =
    row === null
      ? null
      : getSliceWalletRelayStoredOperation({
          account,
          chainIds: [chainId],
          idOrigin,
          passkeys: rows,
          row
        })
  const operation =
    getSliceWalletRelayOperationFor({ chainId, operations: admitted }) ??
    (stored === null ? null : { operation: stored, source: "stored" as const })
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
    sponsored,
    account,
    chainId,
    creation,
    idOrigin,
    install: install.map(({ credential }) => credential.credentialIdHash),
    operation,
    passkeys: rows,
    row,
    state,
    stops
  })
  if (plan.status !== "planned") return plan
  // The account pays: its ETH and deposit there must cover the prefund.
  for (const step of plan.steps)
    if (step.kind === "operation") {
      const shortfallWei = getSliceWalletRelayShortfall({
        funds: state.funds,
        gas: step.operation.userOperation
      })
      if (shortfallWei > 0n)
        return {
          reason: "account_unfunded",
          shortfallWei,
          status: "refused"
        } as const
    }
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
    creation,
    idOrigin,
    row,
    scope,
    sender: sender.address,
    steps: plan.steps,
    transactions
  })
  if (!simulation.ok)
    return {
      reason: `simulation_failed (${simulation.reason} at step ${simulation.failed})`,
      status: "refused"
    } as const
  const wallet = chain.walletOf(sender)
  const steps: Sent[] = []
  for (const [index, transaction] of transactions.entries()) {
    const simulatedGas = simulation.gasUsed[index] ?? fail("no simulated gas.")
    const gasLimit = getSliceWalletRelayGasLimit({
      gasUsed: simulatedGas,
      // Anvil takes no gas for a transaction's data, whatever chain id it
      // serves.
      l1Gas: 0n,
      transaction
    })
    const receipt = await client.waitForTransactionReceipt({
      hash: await wallet.sendTransaction({
        data: transaction.data,
        gas: gasLimit,
        to: transaction.to,
        value: 0n
      })
    })
    if (receipt.status !== "success")
      fail(`the ${transaction.kind} reverted on chain ${chainId}.`)
    const sent = {
      costWei: receipt.gasUsed * receipt.effectiveGasPrice,
      gasLimit,
      gasUsed: receipt.gasUsed,
      kind: transaction.kind,
      repaidWei: repaidBy(readSliceWalletUserOperationEvents(receipt.logs)),
      simulatedGas
    }
    steps.push(sent)
    ledger.push({ ...sent, chainId, relay: name })
  }
  return { status: "settled", steps } as const
}
type Relayed = Awaited<ReturnType<typeof relay>>

const expectSettled = (relayed: Relayed, kinds: string, where: string) => {
  const got =
    relayed.status === "settled"
      ? relayed.steps.map(({ kind }) => kind).join(",")
      : relayed.status === "refused"
        ? `refused: ${relayed.reason}`
        : relayed.status
  if (got !== kinds) fail(`${where} should send ${kinds}, and gave ${got}.`)
}
const expectRefused = (relayed: Relayed, reason: string, where: string) => {
  if (relayed.status !== "refused" || relayed.reason !== reason)
    fail(
      `${where} should be refused as ${reason}, and gave ${
        relayed.status === "refused" ? relayed.reason : relayed.status
      }.`
    )
}
const senderNonces = () =>
  Promise.all(
    chains.map(({ client }) =>
      client.getTransactionCount({ address: sender.address })
    )
  )
/** Runs a relay that must send nothing, on either chain. */
const expectNothingSent = async <Result>(run: () => Promise<Result>) => {
  const before = await senderNonces()
  const result = await run()
  if ((await senderNonces()).join() !== before.join())
    fail("a relay that should send nothing sent a transaction.")
  return result
}

// 2. A phone the main passkey approved: deployed and installed on chain B.
const phone = await addDevice(0x11)
expectSettled(
  await relay("deploy and install", chainB, { install: [phone] }),
  "deploy,install",
  "chain B's first relay"
)
if (!(await hasCode(chainB))) fail("chain B has no account.")
if (!(await deviceOn(chainB, phone)).installed)
  fail("chain B doesn't hold the phone.")
await expectUnfunded("the deployment and the installation")
// The same relay again: the chain is where it should be.
const again = await expectNothingSent(() =>
  relay("again", chainB, { install: [phone] })
)
if (again.status !== "current")
  fail(`the same relay again gave ${again.status}, not current.`)
console.log(
  "✓ the relayer deployed the account on a chain where it held nothing and installed an approved passkey from its stored approval; the same relay again was current and sent nothing"
)

/** The read a passkey makes of a chain before it writes a target. */
const stateFor = (
  { chainId, client }: Chain,
  target: SliceWalletAccountTarget
) =>
  readSliceWalletAccountState({
    account,
    chainId,
    client,
    scope: getSliceWalletAccountTargetScope({
      passkeys: rows,
      recoveryMethods: [recoveryMethod],
      target
    })
  })
/**
 * Whether a chain is in line with `target`: its state shows every field
 * applied. The markers are not asked: anyone can set them on a chain by
 * sending it another chain's batch.
 */
const inLineOn = async (chain: Chain, target: SliceWalletAccountTarget) =>
  holdsSliceWalletAccountTarget({
    creation: created,
    recoveryMethods: [recoveryMethod],
    state: await stateFor(chain, target),
    target
  })
/** The version a chain is marked with: a floor under older rows, no more. */
const versionOn = async (chain: Chain, target: SliceWalletAccountTarget) => {
  const { floor, version } = getSliceWalletAccountTargetMarkers({
    state: await stateFor(chain, target),
    targetHash: null
  })
  if (floor !== 0n) fail(`chain ${chain.chainId}'s floor was raised.`)
  return version
}
const expectTarget = async (target: SliceWalletAccountTarget) => {
  for (const chain of chains) {
    if (!(await inLineOn(chain, target)))
      fail(`chain ${chain.chainId}'s state is behind target ${target.version}.`)
    // The change wrote its floor with it: no older row applies there.
    const version = await versionOn(chain, target)
    if (version !== BigInt(target.version))
      fail(
        `chain ${chain.chainId} is marked with version ${version}, not ${target.version}.`
      )
  }
}

/**
 * A change `by` signs once for every chain, with no fee and the relay's
 * gas: the calls every chain needs to reach `target`, built from each
 * chain's own state, which must agree.
 */
const signChange = async ({
  by,
  fields = {},
  kind,
  leaveOut = 0,
  target
}: {
  by: Passkey
  fields?: Partial<SliceWalletReplayableUserOperation>
  kind: "device" | "root"
  /** Calls dropped from the start of the change, for a refusal. */
  leaveOut?: number
  target: SliceWalletAccountTarget
}): Promise<SliceWalletRelayOperationRequest> => {
  const built = await Promise.all(
    chains.map(async (chain) =>
      buildSliceWalletAccountTargetCalls({
        // Only the target's own root builds the root's step.
        acting: by.credential,
        chainId: chain.chainId,
        creation: created,
        recoveryMethods: [recoveryMethod],
        state: await stateFor(chain, target),
        target
      })
    )
  )
  const [first, ...others] = built.map(({ final, operations }) => {
    const [calls, ...more] = operations
    // One batch that ends with the markers, or nothing the relayer sends.
    if (!final || calls === undefined || more.length > 0)
      return fail("a chain needs more than one operation.")
    return encodeKernelCalls(calls.slice(leaveOut))
  })
  if (first === undefined || others.some((callData) => callData !== first))
    fail("the chains need different calls.")
  const unsigned: SliceWalletReplayableUserOperation = {
    callData: first as Hex,
    ...sliceWalletRelayLimits.signedGas,
    maxFeePerGas: 0n,
    maxPriorityFeePerGas: 0n,
    nonce:
      (kind === "root"
        ? getKernelReplayableRootNonceKey()
        : getSliceWalletRotationNonceKey({
            kind: "permission",
            permissionId: getSliceWalletDevicePermissionId(
              by.credential.credentialIdHash
            )
          })) << 64n,
    sender: account,
    signature: "0x",
    ...fields
  }
  return {
    chainIds: chains.map(({ chainId }) => chainId),
    signer:
      kind === "root"
        ? {
            ...by.credential,
            configuration: await rootConfigurationOf(by),
            kind: "root"
          }
        : { ...by.credential, kind: "device" },
    userOperation: {
      ...unsigned,
      signature: await replayableSignatureOf(
        by,
        kind,
        getSliceWalletReplayableOperationHash(unsigned)
      )
    }
  }
}
/** The registry's write of a target: the row, and its removals marked. */
const store = (
  target: SliceWalletAccountTarget,
  { signer, userOperation }: SliceWalletRelayOperationRequest
) => {
  row = {
    proof: buildSliceWalletAccountTargetProof({
      chainId: null,
      signer,
      userOperation
    }),
    target
  }
  for (const { credentialIdHash, version } of target.removed)
    if (version === target.version)
      for (const candidate of rows)
        if (candidate.credential.credentialIdHash === credentialIdHash)
          candidate.removed = true
}
const approvalKeyOn = async (chain: Chain, device: Passkey) =>
  (await deviceOn(chain, device)).installNonce -
  (getSliceWalletDeviceInstallNonceKey({
    permissionId: getSliceWalletDevicePermissionId(
      device.credential.credentialIdHash
    )
  }) <<
    64n)

/** Every key is burned, including approvals no registry row supplied. */
const expectRemovalKeysSpent = async (
  chain: Chain,
  device: Passkey,
  target: SliceWalletAccountTarget
) => {
  const state = await stateFor(chain, target)
  const permissionId = getSliceWalletDevicePermissionId(
    device.credential.credentialIdHash
  )
  for (
    let approvalIndex = 0;
    approvalIndex < sliceWalletDeviceApprovalLimit;
    approvalIndex++
  ) {
    const key = getSliceWalletDeviceInstallNonceKey({
      approvalIndex,
      permissionId
    })
    if (state.installNonces.get(key) !== 1n)
      fail(
        `removed passkey approval key ${approvalIndex} is not spent on chain ${chain.chainId}.`
      )
  }
}

// 3. The main passkey removes a spare: the account's first target.
const spare = await addDevice(0x12)
const first = parseSliceWalletAccountTarget({
  account,
  recovery: recoveryMethod,
  removed: [
    {
      credentialIdHash: spare.credential.credentialIdHash,
      version: 1
    }
  ],
  root: main.credential,
  rootSalt: sliceWalletRootCreationSalt,
  version: 1
})
const removal = await signChange({ by: main, kind: "root", target: first })
// What step 4 refuses, signed while both chains still need the change: the
// same change without the spare's burn, with a fee, and by the spare.
const withoutBurn = await signChange({
  by: main,
  kind: "root",
  leaveOut: 1,
  target: first
})
const withFee = await signChange({
  by: main,
  fields: { maxFeePerGas: 1n },
  kind: "root",
  target: first
})
const bySpare = await signChange({ by: spare, kind: "device", target: first })
// Written first, then sent: the row's proof is the zero-fee operation.
store(first, removal)
const before = await chainB.test.snapshot()
for (const chain of chains)
  expectSettled(
    await relay("target 1", chain, { operations: [removal] }),
    "operation",
    `the removal on chain ${chain.chainId}`
  )
await expectTarget(first)
for (const chain of chains) await expectRemovalKeysSpent(chain, spare, first)
await expectUnfunded("the first target")

// Chain B as it stood before: the stored proof alone, no operation named.
await chainB.test.revert({ id: before })
if (
  (await inLineOn(chainB, first)) ||
  (await versionOn(chainB, first)) !== 0n ||
  (await approvalKeyOn(chainB, spare)) !== 0n
)
  fail("chain B was not put back.")
// 4. What is refused there first, with nothing sent.
await expectNothingSent(async () => {
  expectRefused(
    await relay("removed passkey", chainB, { install: [spare] }),
    "passkey_removed",
    "the removed spare's installation"
  )
  expectRefused(
    await relay("no burn", chainB, { operations: [withoutBurn] }),
    "not_this_chains_change",
    "the removal without its burn"
  )
  // A change the account pays for, and it holds nothing: the whole prefund
  // is short, and nothing is simulated.
  const unfunded = await relay("fee", chainB, { operations: [withFee] })
  expectRefused(unfunded, "account_unfunded", "an operation with a fee")
  if (
    !("shortfallWei" in unfunded) ||
    unfunded.shortfallWei !==
      getSliceWalletReplayablePrefund(withFee.userOperation)
  )
    fail("the shortfall is not the whole prefund of an account with nothing.")
  // A guardian's proposal, on its recovery request's own key.
  const requestKey = getSliceWalletRecoveryNonceKey({
    permissionId: recoveryMethod.permissionId,
    requestKey: 1n
  })
  expectRefused(
    await relay("proposal", chainB, {
      operations: [
        {
          ...removal,
          userOperation: {
            ...removal.userOperation,
            callData: encodeKernelCalls([
              buildRecoveryProposalCall({
                callData: encodeKernelCalls(
                  buildRecoveryRotationCalls(
                    {
                      credential: spare.credential,
                      salt: createSliceWalletRootSalt()
                    },
                    { chainId: chainB.chainId }
                  )
                ),
                nonce: (requestKey << 64n) | 1n,
                permissionId: recoveryMethod.permissionId
              })
            ]),
            nonce: requestKey << 64n
          }
        }
      ]
    }),
    "not_admitted",
    "a guardian's proposal"
  )
  expectRefused(
    await relay("removed signer", chainB, { operations: [bySpare] }),
    "signer_removed",
    "an operation of the removed spare"
  )
})
expectSettled(
  await relay("target 1, stored proof", chainB),
  "operation",
  "the stored proof on chain B"
)
await expectTarget(first)
await expectRemovalKeysSpent(chainB, spare, first)
await expectUnfunded("the stored proof")
for (const chain of chains) {
  const settled = await expectNothingSent(() => relay("current", chain))
  if (settled.status !== "current")
    fail(`chain ${chain.chainId} is ${settled.status} at its target.`)
}
console.log(
  "✓ a removal signed once with no fee reached both chains through the relayer, and chain B again from the stored proof alone; a removed passkey's installation and operation, a change lacking a call the chain needs, an operation with a fee its account can't pay and a recovery proposal were refused with nothing sent"
)

// 5. The phone removes a second passkey: the account's second target.
const second = await addDevice(0x13)
const listed = [
  ...first.removed,
  {
    credentialIdHash: second.credential.credentialIdHash,
    version: 2
  }
]
// Each chain's state decides which removals it still needs, never its
// version: one read of each, through a scope that covers every entry.
const listing = parseSliceWalletAccountTarget({
  ...first,
  removed: listed,
  version: 2
})
const kept = selectSliceWalletAccountTargetRemoved({
  chains: await Promise.all(
    chains.map(async (chain) => ({
      chainId: chain.chainId,
      state: await stateFor(chain, listing)
    }))
  ),
  removed: listed
})
if (!("removed" in kept)) fail("the second removal is held back.")
const next = parseSliceWalletAccountTarget({
  ...first,
  removed: "removed" in kept ? kept.removed : [],
  version: 2
})
if (next.removed.length !== 1)
  fail("a removal every chain took is still listed.")
const byPhone = await signChange({ by: phone, kind: "device", target: next })
store(next, byPhone)
// Chain A holds the phone only by its approval: it is installed first.
expectSettled(
  await relay("target 2", chainA, { operations: [byPhone] }),
  "install,operation",
  "the phone's change on chain A"
)
expectSettled(
  await relay("target 2", chainB, { operations: [byPhone] }),
  "operation",
  "the phone's change on chain B"
)
await expectTarget(next)
for (const chain of chains) {
  if (!(await deviceOn(chain, phone)).installed)
    fail(`chain ${chain.chainId} doesn't hold the phone.`)
  await expectRemovalKeysSpent(chain, second, next)
}
await expectUnfunded("the second target")
console.log(
  "✓ a device signed the next removal once with no fee: the relayer installed it first where it was only approved, and both chains' state is in line with the second target"
)

// 6. The one-prompt stop, on a second account whose chains stand
// differently. Every helper above acts for it from here on.
/** Makes the account `by` creates the one every helper acts for. */
const actFor = async (by: Passkey) => {
  account = await accountOf(by)
  creationRow = creationRowOf(by)
  rows = [{ approvals: [], credential: by.credential, removed: false }]
  row = null
}
const owner = await newPasskey(0xb5)
await actFor(owner)
/** The account's creation on a chain, sent as anyone may send it. */
const createOn = async (chain: Chain) => {
  const creation =
    (await getSliceWalletRelayCreation({
      account,
      chainId: chain.chainId,
      credentials: [creationRow]
    })) ?? fail("the registry's row doesn't derive the stop's account.")
  await chain.client.waitForTransactionReceipt({
    hash: await chain.walletOf(broadcaster).sendTransaction({
      data: creation.call.factoryData,
      to: creation.call.factory
    })
  })
  return creation
}
const { permissionId } =
  (await createOn(chainA)).recovery ?? fail("the account has no recovery.")
if (!(await hasCode(chainA)) || (await hasCode(chainB)))
  fail("the stop's account should have code on chain A alone.")

/** EntryPoint's next sequence on one of the account's keys. */
const sequenceOn = async ({ client }: Chain, key: bigint) =>
  (await client.readContract({
    abi: entryPoint09Abi,
    address: sliceWalletEntryPoint.address,
    args: [account, key],
    functionName: "getNonce"
  })) & 0xffff_ffff_ffff_ffffn
const expectSequences = async (
  what: string,
  key: bigint,
  expected: readonly [bigint, bigint]
) => {
  const stand = await Promise.all(chains.map((chain) => sequenceOn(chain, key)))
  if (stand.join() !== expected.join())
    fail(`${what} stands at ${stand.join()}, not ${expected.join()}.`)
}
/** `handleOps` of one operation, as anyone holding its bytes sends it. */
const handleOpsOf = (
  { chainId }: Chain,
  userOperation: SliceWalletReplayableUserOperation
) =>
  ({
    abi: entryPoint09Abi,
    address: sliceWalletEntryPoint.address,
    args: [
      [
        toPackedUserOperation(
          toSliceWalletReplayableViemUserOperation({
            ...userOperation,
            signature: adaptSliceWalletReplayableSignature({
              chainId,
              signature: userOperation.signature
            })
          })
        )
      ],
      broadcaster.address
    ],
    functionName: "handleOps"
  }) as const
/** What a chain ran before the relayer came: sent by Anvil's first account. */
const sendOperation = async (
  chain: Chain,
  userOperation: SliceWalletReplayableUserOperation
) => {
  const receipt = await chain.client.waitForTransactionReceipt({
    hash: await chain
      .walletOf(broadcaster)
      .writeContract({ ...handleOpsOf(chain, userOperation), gas: 6_000_000n })
  })
  if (receipt.status !== "success")
    fail(`an operation reverted on chain ${chain.chainId}.`)
}
/** Fails unless EntryPoint refuses the operation there for its nonce. */
const expectNonceRefused = async (
  chain: Chain,
  userOperation: SliceWalletReplayableUserOperation,
  what: string
) => {
  const refusal = await chain.client
    .simulateContract({
      ...handleOpsOf(chain, userOperation),
      account: broadcaster.address,
      gas: 6_000_000n
    })
    .then(
      () => null,
      (error: unknown) =>
        error instanceof Error ? error.message : String(error)
    )
  if (refusal === null || !refusal.includes("AA25"))
    fail(
      `${what} should be refused for its nonce on chain ${chain.chainId}: ${refusal ?? "it would run"}.`
    )
}
/** An operation of the account, signed once for every chain. */
const signedBy = async (
  by: Passkey,
  kind: "device" | "root",
  unsigned: SliceWalletReplayableUserOperation
): Promise<SliceWalletReplayableUserOperation> => {
  return {
    ...unsigned,
    signature: await replayableSignatureOf(
      by,
      kind,
      getSliceWalletReplayableOperationHash(unsigned)
    )
  }
}
/** The one-prompt stop of a request: one passkey prompt, for every chain. */
const signStop = async ({
  by,
  kind,
  request,
  sequence = 0n
}: {
  by: Passkey
  kind: "device" | "root"
  request: SliceWalletRecoveryStopRequest
  sequence?: bigint
}): Promise<SliceWalletRecoveryStop> => {
  const signer: SliceWalletAccountTargetSigner =
    kind === "root"
      ? {
          ...by.credential,
          configuration: await rootConfigurationOf(by),
          kind: "root"
        }
      : { ...by.credential, kind: "device" }
  const { userOperation } = buildSliceWalletRecoveryStop({
    account,
    gas: sliceWalletRelayLimits.signedGas,
    request,
    sequence,
    signer
  })
  return {
    request,
    sequence,
    signer,
    userOperation: await signedBy(by, kind, userOperation)
  }
}
const asOperation = ({
  signer,
  userOperation
}: Pick<
  SliceWalletRecoveryStop,
  "signer" | "userOperation"
>): SliceWalletRelayOperationRequest => ({
  chainIds: chains.map(({ chainId }) => chainId),
  signer,
  userOperation
})
/** A stop as it is stored beside the account's target: plain JSON. */
const entryOf = ({ signer, userOperation }: SliceWalletRecoveryStop) => {
  const wire = serializeSliceWalletAccountTargetProof({
    chainId: null,
    signer,
    userOperation
  })
  return JSON.parse(
    JSON.stringify({ signer: wire.signer, userOperation: wire.userOperation })
  ) as unknown
}
/** The account's stored stops, read back and verified with no chain. */
const entries: unknown[] = []
const storedStops = () =>
  getSliceWalletRelayStoredStops({ account, entries, idOrigin })

const signerModule = sliceWalletKernelAddresses.weightedSigner
/**
 * A recovery request the guardian signs on a request key from sequence
 * `start`: its proposal there, and the execution it proposes at the next.
 */
const guardianRequest = async (
  request: SliceWalletRecoveryStopRequest,
  start: bigint
) => {
  const key = getSliceWalletRecoveryNonceKey(request)
  const configuration = await readSliceWalletRecoveryConfigurationHash({
    account,
    client: chainA.client,
    permissionId: request.permissionId,
    signerModule
  })
  const sign = async (operation: { callData: Hex; nonce: bigint }) => {
    const [group] = prepareSliceWalletRecoveryExecution({
      account,
      chainIds: [chainA.chainId],
      proposal: operation
    })
    if (group === undefined) return fail("no recovery operation.")
    const finalizationTypedData = getSliceWalletRecoveryFinalizationTypedData({
      configuration,
      replayable: true,
      signerModule,
      userOperationHash: group.hash
    })
    return attachSliceWalletRecoverySignature({
      signerSignature: await encodeSliceWalletRecoveryGuardianSignature({
        approvalTypedData: getSliceWalletRecoveryApprovalTypedData({
          configuration,
          operation: { ...operation, sender: account },
          permissionId: request.permissionId,
          signerModule
        }),
        approvals: [],
        finalization: {
          approval: encodeSliceWalletSecp256k1Approval(
            await broadcaster.signTypedData(finalizationTypedData)
          ),
          guardian: broadcaster.address
        },
        finalizationTypedData,
        recoveryGuardians
      }),
      userOperation: group.userOperation
    })
  }
  const execution = {
    callData: encodeKernelCalls(
      buildRecoveryRotationCalls(
        { credential: main.credential, salt: createSliceWalletRootSalt() },
        { chainId: chainA.chainId }
      )
    ),
    nonce: (key << 64n) | (start + 1n)
  }
  return {
    execution: await sign(execution),
    proposal: await sign({
      callData: encodeKernelCalls([
        buildRecoveryProposalCall({
          ...execution,
          permissionId: request.permissionId
        })
      ]),
      nonce: (key << 64n) | start
    })
  }
}
const pastTheDelay = async (chain: Chain) => {
  await chain.test.increaseTime({ seconds: 3 * 86_400 + 3_600 })
  await chain.test.mine({ blocks: 1 })
}

const firstRequest = { permissionId, requestKey: 0x51cen }
const firstKey = getSliceWalletRecoveryNonceKey(firstRequest)
const changeKey = getKernelReplayableRootNonceKey()
const ownerStopKey = getSliceWalletRecoveryStopNonceKey({
  requestKey: firstRequest.requestKey,
  signer: { ...owner.credential, kind: "root" }
})
// Signed once, before any chain is chosen: chain B has no account yet.
const firstStop = await signStop({
  by: owner,
  kind: "root",
  request: firstRequest
})
await expectNothingSent(async () =>
  expectRefused(
    await relay("stop, no code", chainB, {
      operations: [asOperation(firstStop)]
    }),
    "no_code",
    "a stop where the account has no code"
  )
)
if (await hasCode(chainB)) fail("a stop deployed the account.")

// Chain B: created through KernelFactory, and nothing more.
await createOn(chainB)
// Chain A: two changes of the main passkey, a phone, a pending proposal.
for (const sequence of [0n, 1n])
  await sendOperation(
    chainA,
    await signedBy(owner, "root", {
      callData: encodeKernelCalls([
        {
          data: encodeFunctionData({
            abi: entryPoint09Abi,
            args: [0xc0ffeen],
            functionName: "incrementNonce"
          }),
          to: sliceWalletEntryPoint.address,
          value: 0n
        }
      ]),
      ...sliceWalletRelayLimits.signedGas,
      maxFeePerGas: 0n,
      maxPriorityFeePerGas: 0n,
      nonce: (changeKey << 64n) | sequence,
      sender: account,
      signature: "0x"
    })
  )
const handset = await addDevice(0x21, owner)
expectSettled(
  await relay("stop: phone", chainA, { install: [handset] }),
  "install",
  "the phone's installation on chain A"
)
const firstAttempt = await guardianRequest(firstRequest, 0n)
await sendOperation(chainA, firstAttempt.proposal)
await expectSequences("the main passkey's change key", changeKey, [2n, 0n])
await expectSequences("the request's key", firstKey, [1n, 0n])
await expectSequences("the stop's key", ownerStopKey, [0n, 0n])
if (
  !(await deviceOn(chainA, handset)).installed ||
  (await deviceOn(chainB, handset)).installed
)
  fail("the phone should be installed on chain A alone.")
await expectUnfunded("the stop's setup")
let untouched = await chainB.test.snapshot()

// 7. The one signed stop, on both chains as they stand.
for (const chain of chains)
  expectSettled(
    await relay("stop 1", chain, { operations: [asOperation(firstStop)] }),
    "operation",
    `the stop on chain ${chain.chainId}`
  )
await expectSequences("the stopped request's key", firstKey, [3n, 2n])
await expectSequences("the stop's key", ownerStopKey, [1n, 1n])
await expectSequences("the main passkey's change key", changeKey, [2n, 0n])
await expectNonceRefused(chainB, firstAttempt.proposal, "the proposal")
await pastTheDelay(chainA)
await expectNonceRefused(chainA, firstAttempt.execution, "the execution")
await expectUnfunded("the first stop")
for (const chain of chains) {
  const settled = await expectNothingSent(() =>
    relay("stop 1 again", chain, { operations: [asOperation(firstStop)] })
  )
  if (settled.status !== "current")
    fail(`chain ${chain.chainId} is ${settled.status} after its stop.`)
}
console.log(
  "✓ one stop, signed once before chain B had the account, ended a recovery request on a chain where its proposal was pending and the signer had made two changes, and on a chain that had run nothing; the proposal and the execution are refused for good, and no chain was deployed for it"
)

// 8. The stop as it is stored, on chain B as it stood before.
entries.push(entryOf(firstStop))
if (storedStops().length !== 1) fail("the stored stop does not read back.")
await chainB.test.revert({ id: untouched })
untouched = await chainB.test.snapshot()
await expectSequences("the request's key, put back", firstKey, [3n, 0n])
expectSettled(
  await relay("stop 1, stored", chainB, { stops: storedStops() }),
  "operation",
  "the stored stop on chain B"
)
await expectSequences("the stopped request's key", firstKey, [3n, 2n])
await expectSequences("the stop's key", ownerStopKey, [1n, 1n])
await expectUnfunded("the stored stop")
for (const chain of chains) {
  const settled = await expectNothingSent(() =>
    relay("stored stops again", chain, { stops: storedStops() })
  )
  if (settled.status !== "current")
    fail(`chain ${chain.chainId} is ${settled.status} with its stops sent.`)
}
console.log(
  "✓ the stored stop, read back and verified with no chain, ended the request on a chain it had missed, with no signature and no operation in the request"
)

// 9. A second request, stopped by the phone.
const secondRequest = { permissionId, requestKey: 0x51cfn }
const secondKey = getSliceWalletRecoveryNonceKey(secondRequest)
const handsetStop = await signStop({
  by: handset,
  kind: "device",
  request: secondRequest
})
expectSettled(
  await relay("stop 2", chainA, { operations: [asOperation(handsetStop)] }),
  "operation",
  "the phone's stop on chain A"
)
// Chain B holds the phone only by its approval: it is handed in first.
expectSettled(
  await relay("stop 2", chainB, { operations: [asOperation(handsetStop)] }),
  "install,operation",
  "the phone's stop on chain B"
)
await expectSequences("the second request's key", secondKey, [2n, 2n])
if (!(await deviceOn(chainB, handset)).installed)
  fail("chain B doesn't hold the phone.")
entries.push(entryOf(handsetStop))
await expectUnfunded("the second stop")
console.log(
  "✓ a device stopped a second request with one signature: the relayer handed its approval in first where it was only approved"
)

// 10. The first request, signed again from where its key stands on chain A.
const secondAttempt = await guardianRequest(firstRequest, 3n)
await sendOperation(chainA, secondAttempt.proposal)
if ((await sequenceOn(chainA, firstKey)) !== 4n)
  fail("the request signed again did not propose on chain A.")
const laterStop = await signStop({
  by: owner,
  kind: "root",
  request: firstRequest,
  sequence: 1n
})
expectSettled(
  await relay("stop 1b", chainA, { operations: [asOperation(laterStop)] }),
  "operation",
  "the second stop on chain A"
)
if (
  (await sequenceOn(chainA, firstKey)) !== 6n ||
  (await sequenceOn(chainA, ownerStopKey)) !== 2n
)
  fail("the second stop did not end the request signed again on chain A.")
await pastTheDelay(chainA)
await expectNonceRefused(chainA, secondAttempt.execution, "the execution")
// Chain B as it stood before step 7: the first stop never reached it.
await chainB.test.revert({ id: untouched })
await expectNothingSent(async () =>
  expectRefused(
    await relay("stop 1b, early", chainB, {
      operations: [asOperation(laterStop)]
    }),
    "nonce_mismatch",
    "the second stop before the first"
  )
)
expectSettled(
  await relay("stop 1, stored again", chainB, { stops: storedStops() }),
  "operation",
  "the stored first stop on chain B"
)
expectSettled(
  await relay("stop 1b", chainB, { operations: [asOperation(laterStop)] }),
  "operation",
  "the second stop on chain B"
)
await expectSequences("the request's key", firstKey, [6n, 4n])
await expectSequences("the stop's key", ownerStopKey, [2n, 2n])
await expectNonceRefused(chainB, secondAttempt.proposal, "the second proposal")
await expectUnfunded("the second stop of the first request")
console.log(
  "✓ a request signed again on a stopped key took a second stop at the stop key's next sequence; a chain the first stop had missed took the stored first stop, then the second"
)

// 11. What is refused, with nothing sent.
const thirdRequest = { permissionId, requestKey: 0x51d0n }
const ownerSigner: SliceWalletAccountTargetSigner = {
  ...owner.credential,
  configuration: await rootConfigurationOf(owner),
  kind: "root"
}
const burn = buildRecoveryRequestBurnCalls(thirdRequest)[0] ?? fail("no burn.")
const thirdStop = buildSliceWalletRecoveryStop({
  account,
  gas: sliceWalletRelayLimits.signedGas,
  request: thirdRequest,
  sequence: 0n,
  signer: ownerSigner
}).userOperation
const widened = async (fields: Partial<SliceWalletReplayableUserOperation>) =>
  asOperation({
    signer: ownerSigner,
    userOperation: await signedBy(owner, "root", { ...thirdStop, ...fields })
  })
const lost = await addDevice(0x22, owner)
// As the registry marks a passkey the account removed.
for (const candidate of rows)
  if (
    candidate.credential.credentialIdHash === lost.credential.credentialIdHash
  )
    candidate.removed = true
await expectNothingSent(async () => {
  for (const [reason, what, operation] of [
    [
      "not_admitted",
      "three burns",
      await widened({
        callData: encodeKernelCalls([burn, burn, burn])
      })
    ],
    [
      "not_admitted",
      "a cancel beside the burns",
      await widened({
        callData: encodeKernelCalls([
          buildRecoveryCancelCall({
            account,
            callData: secondAttempt.execution.callData,
            nonce: secondAttempt.execution.nonce,
            permissionId
          }),
          burn,
          burn
        ])
      })
    ],
    [
      "not_admitted",
      "a nonce key that is not the burned request's",
      await widened({
        nonce:
          getSliceWalletRecoveryStopNonceKey({
            requestKey: 0x51d1n,
            signer: { ...owner.credential, kind: "root" }
          }) << 64n
      })
    ],
    // A fee is a change's alone: on a stop's key it is no kind the relayer
    // sends, before anyone asks whether the account could pay it.
    ["not_admitted", "a stop with a fee", await widened({ maxFeePerGas: 1n })],
    [
      "signer_removed",
      "a stop of a removed passkey",
      asOperation(
        await signStop({ by: lost, kind: "device", request: thirdRequest })
      )
    ]
  ] as const)
    for (const chain of chains)
      expectRefused(
        await relay(what, chain, { operations: [operation] }),
        reason,
        what
      )
})
await expectSequences(
  "a request nobody stopped",
  getSliceWalletRecoveryNonceKey(thirdRequest),
  [0n, 0n]
)
await expectUnfunded("the refusals")
console.log(
  "✓ three burns, a cancel beside the burns, a nonce key that is not the request's, a fee and a removed passkey's stop were refused with nothing sent"
)

// 12. Accounts that pay for their own operations: the only ones funded.
/** The relayer's fees on a chain now, read as it reads them. */
const feesOn = async ({ chainId, node }: Chain) => {
  const priced = await readSliceWalletRelayFees(node, chainId)
  return priced.status === "priced"
    ? priced
    : fail(`chain ${chainId}'s fees can't be read.`)
}
/**
 * Makes the account `by` creates the one every helper acts for, created on
 * both chains and funded there: its recovery method.
 */
const payerOf = async (by: Passkey) => {
  await actFor(by)
  const [recovery] = await Promise.all(
    chains.map(async (chain) => {
      const creation = await createOn(chain)
      await chain.test.setBalance({
        address: account,
        value: parseEther("0.01")
      })
      return creation.recovery
    })
  )
  return recovery ?? fail("the payer's account has no recovery.")
}
/**
 * A change of `calls` the account pays for, on the main passkey's change key
 * at `sequence`, priced as Slice ID prices one: each chain's quote from the
 * relayer's reads of it, the fixed budgets of a change of that many calls
 * with Slice's margin, and each field the most either chain asks. One
 * signature for both.
 */
const paidChangeOf = async (
  by: Passkey,
  calls: readonly SliceWalletRecoveryCall[],
  sequence: bigint
) => {
  const callData = encodeKernelCalls(calls)
  const gas = combineSliceWalletRotationGas(
    await Promise.all(
      chains.map(async (chain) => {
        const { chainId } = chain
        const priced = await feesOn(chain)
        const quote =
          getSliceWalletRelayQuote({
            baseFeePerGas: priced.baseFeePerGas,
            chainId,
            // Anvil charges nothing for a transaction's data, whatever chain
            // id it serves, and holds no oracle to ask.
            dataFeePerByteWei: 0n,
            maxPriorityFeePerGas: priced.tip
          }) ?? fail(`chain ${chainId} has no quote.`)
        return (
          getSliceWalletRelayOperationGas({
            ...getSliceWalletAccountChangeGas({
              callCount: calls.length,
              chainId
            }),
            chainId,
            quote,
            size: getSliceWalletRelayOperationSize({
              callData,
              signature: getSliceWalletRootDummySignature(chainId)
            })
          }) ?? fail(`chain ${chainId} can't price the change.`)
        )
      })
    )
  )
  return asOperation({
    signer: {
      ...by.credential,
      configuration: await rootConfigurationOf(by),
      kind: "root"
    },
    userOperation: await signedBy(by, "root", {
      ...gas,
      callData,
      nonce: (changeKey << 64n) | sequence,
      sender: account,
      signature: "0x"
    })
  })
}

// The stop of a request the account pays for: its two burns, as a change.
const payer = await newPasskey(0xc5)
const payerRequest = {
  permissionId: (await payerOf(payer)).permissionId,
  requestKey: 0x5ce1n
}
const paidStop = await paidChangeOf(
  payer,
  buildRecoveryRequestBurnCalls(payerRequest),
  0n
)
for (const chain of chains) {
  const { chainId } = chain
  const relayerBalance = () =>
    chain.client.getBalance({ address: sender.address })
  const [held, relayerHeld] = await Promise.all([
    fundsOn(chain, account),
    relayerBalance()
  ])
  // As production relays: Slice pays for nothing there.
  const relayed = await relay("paid stop", chain, {
    operations: [paidStop],
    sponsored: false
  })
  expectSettled(relayed, "operation", `the paid stop on chain ${chainId}`)
  const sent =
    (relayed.status === "settled" ? relayed.steps[0] : undefined) ??
    fail("no transaction.")
  const [left, relayerLeft] = await Promise.all([
    fundsOn(chain, account),
    relayerBalance()
  ])
  // EntryPoint took the prefund and refunded what the operation didn't use.
  const paid = held.balance + held.deposit - (left.balance + left.deposit)
  if (sent.repaidWei === 0n || paid !== sent.repaidWei)
    fail(
      `on chain ${chainId} the account paid ${paid} wei, not its operation's actualGasCost of ${sent.repaidWei}.`
    )
  // The relayer paid for the transaction, and EntryPoint repaid it.
  if (
    relayerLeft - relayerHeld !== sent.repaidWei - sent.costWei ||
    relayerLeft < relayerHeld
  )
    fail(
      `on chain ${chainId} the relayer went from ${relayerHeld} to ${relayerLeft} wei, paying ${sent.costWei} and repaid ${sent.repaidWei}.`
    )
}
await expectSequences(
  "the paid stop's request key",
  getSliceWalletRecoveryNonceKey(payerRequest),
  [2n, 2n]
)
console.log(
  "✓ a stop the account pays for, priced from each chain's quote and the fixed budgets of its two calls and signed once, ran on both chains: each took exactly its actualGasCost from the account's ETH and deposit, and EntryPoint repaid the relayer at least what it paid"
)

// 13. One batch on each chain, cut and run before it is sent as the
// relayer runs its queue: two payers' next stops, and between them a third
// payer's change whose call reverts.
const payerNext = await paidChangeOf(
  payer,
  buildRecoveryRequestBurnCalls({ ...payerRequest, requestKey: 0x5ce2n }),
  1n
)
const other = await newPasskey(0xc6)
const otherStop = await paidChangeOf(
  other,
  buildRecoveryRequestBurnCalls({
    permissionId: (await payerOf(other)).permissionId,
    requestKey: 0x5ce1n
  }),
  0n
)
// The cancel of a proposal no chain holds for the account: TimelockPolicy
// reverts it, and EntryPoint would still charge the account.
const third = await newPasskey(0xc7)
const thirdRecovery = await payerOf(third)
const revertingChange = await paidChangeOf(
  third,
  [
    buildRecoveryCancelCall({
      account,
      callData: secondAttempt.execution.callData,
      nonce: secondAttempt.execution.nonce,
      permissionId: thirdRecovery.permissionId
    })
  ],
  0n
)
for (const chain of chains) {
  const { chainId, client } = chain
  const priced = await feesOn(chain)
  const queue = [payerNext, revertingChange, otherStop].map(
    ({ userOperation }) => ({
      account: userOperation.sender,
      gas: getSliceWalletRelayOperationBatchGas(userOperation),
      hash: getSliceWalletReplayableEntryPointHash({ chainId, userOperation }),
      ready: true,
      repaid: true,
      userOperation
    })
  )
  const cut = cutSliceWalletRelayBatch({
    chainId,
    maxFeePerGas: priced.fees.maxFeePerGas,
    queue
  })
  const batch = queue.filter(({ hash }) => cut.includes(hash))
  if (batch.length !== queue.length)
    fail(`chain ${chainId}'s batch was cut without an operation.`)
  const run = await dryRunSliceWalletRelayBatch({
    beneficiary: sender.address,
    chainId,
    client,
    operations: batch,
    price: { baseFeePerGas: priced.baseFeePerGas, ...priced.fees }
  })
  const [dropped, ...more] = run.dropped
  if (
    dropped?.operation !== queue[1] ||
    dropped.refusal.reason !== "calls_reverted" ||
    more.length > 0
  )
    fail(
      `chain ${chainId}'s dry run should leave out the reverting change alone, and left out ${run.dropped.map(({ refusal }) => refusal.reason).join(", ") || "nothing"}.`
    )
  const kept = run.kept.map(({ operation }) => operation.userOperation)
  if (
    kept.length !== 2 ||
    kept[0] !== payerNext.userOperation ||
    kept[1] !== otherStop.userOperation ||
    run.worth?.covered !== true
  )
    fail(`chain ${chainId}'s dry run kept another batch than the two stops.`)
  // What the relayer signs: the batch its dry run ran, with its gas limit.
  const { gasLimit } = run
  const data = run.data ?? fail(`chain ${chainId}'s dry run kept no batch.`)
  if (
    gasLimit !==
    getSliceWalletRelayBatchGasLimit({ l1Gas: 0n, userOperations: kept })
  )
    fail(`chain ${chainId}'s batch is sent with another gas limit.`)
  const receipt = await client.waitForTransactionReceipt({
    hash: await chain.walletOf(sender).sendTransaction({
      data,
      gas: gasLimit,
      ...priced.fees,
      to: sliceWalletEntryPoint.address,
      value: 0n
    })
  })
  // Every event the batch emitted is a stop that ran: the change left out
  // has none, so EntryPoint charged its account nothing.
  const events = readSliceWalletUserOperationEvents(receipt.logs)
  const ran = events.map(({ sender: from, success }) =>
    success ? from.toLowerCase() : "reverted"
  )
  if (
    receipt.status !== "success" ||
    ran.join() !== kept.map(({ sender: from }) => from.toLowerCase()).join()
  )
    fail(
      `chain ${chainId}'s batch did not run exactly both stops in one transaction.`
    )
  const sent = {
    costWei: receipt.gasUsed * receipt.effectiveGasPrice,
    gasLimit,
    gasUsed: receipt.gasUsed,
    kind: "batch",
    repaidWei: repaidBy(events),
    simulatedGas: run.gasUsed
  }
  if (sent.repaidWei < sent.costWei)
    fail(`chain ${chainId}'s batch repaid the relayer less than it cost.`)
  ledger.push({ ...sent, chainId, relay: "two payers' stops" })
}
console.log(
  "✓ two accounts' stops went in one handleOps on each chain, cut and run first as the relayer runs its queue: the dry run left out a change whose call reverts, which the batch carried no event of, and the batch repaid the relayer at least what it cost"
)

// 14. What each transaction took and cost the relayer, and what EntryPoint
// repaid it.
const wide = (value: bigint | number | string, width: number) =>
  String(value).padStart(width)
console.log(
  `\n${"relay".padEnd(24)}${"chain".padStart(7)}  ${"step".padEnd(10)}${wide("simulated", 11)}${wide("limit", 11)}${wide("used", 11)}${wide("cost (wei)", 20)}${wide("repaid (wei)", 20)}`
)
for (const entry of ledger)
  console.log(
    `${entry.relay.padEnd(24)}${wide(entry.chainId, 7)}  ${entry.kind.padEnd(10)}${wide(entry.simulatedGas, 11)}${wide(entry.gasLimit, 11)}${wide(entry.gasUsed, 11)}${wide(entry.costWei, 20)}${wide(entry.repaidWei, 20)}`
  )
for (const { chainId } of chains) {
  const entries = ledger.filter((entry) => entry.chainId === chainId)
  const sum = (field: "costWei" | "repaidWei") =>
    entries.reduce((total, entry) => total + entry[field], 0n)
  console.log(
    `chain ${chainId}: ${sum("costWei")} wei over ${entries.length} transactions, ${sum("repaidWei")} wei repaid`
  )
}
/** The most gas each kind of transaction used, for the relay's limits. */
const most = (kind: string) =>
  ledger
    .filter((entry) => entry.kind === kind)
    .reduce((top, { gasUsed }) => (gasUsed > top ? gasUsed : top), 0n)
const limits = sliceWalletRelayLimits
for (const [kind, cap] of [
  ["batch", limits.batchGas],
  ["deploy", limits.deploymentGas],
  ["install", limits.installationGas],
  ["operation", limits.transactionGas]
] as const)
  if (most(kind) * 3n > cap * 2n)
    fail(
      `a ${kind} used ${most(kind)} gas: its cap of ${cap} is under 1.5 times that.`
    )
console.log(
  JSON.stringify(
    {
      account,
      chains: chains.map(({ chainId }) => chainId),
      mostGas: {
        batch: most("batch").toString(),
        deploy: most("deploy").toString(),
        install: most("install").toString(),
        operation: most("operation").toString()
      },
      sender: sender.address,
      transactions: ledger.length
    },
    null,
    2
  )
)
