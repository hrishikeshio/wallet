#!/usr/bin/env bun

/**
 * A second passkey added to an account on two chains and its first passkey
 * removed, each change with one passkey prompt for both chains: each chain's
 * own operation, bound to it with its own fees and deploying the account
 * there, and the change's catch-up copy, all under one approval. A message
 * the first passkey signed before the addition still verifies after it, on
 * both chains, and stops verifying once that passkey is removed.
 */

import {
  createPublicClient,
  createWalletClient,
  defineChain,
  type Hex,
  hashMessage,
  http,
  isAddressEqual,
  parseAbi,
  parseErc6492Signature,
  parseEther,
  parseEventLogs
} from "viem"
import {
  entryPoint09Abi,
  toPackedUserOperation
} from "viem/account-abstraction"
import { privateKeyToAccount } from "viem/accounts"
import { getSliceWalletAccountTargetScope } from "../src/accountTarget"
import { applySliceWalletAccountTargetChange } from "../src/accountTargetCalls"
import { generateSliceWalletP256KeyPair } from "../src/p256"
import { readSliceWalletRoot } from "../src/protocol/authorization"
import {
  type SliceWalletAccountTarget,
  type SliceWalletAccountTargetUserOperation,
  sliceWalletEntryPoint
} from "../src/protocol/index"
import { getSliceWalletP256SignerId } from "../src/protocol/p256Server"
import { readSliceWalletRootOperationsSignature } from "../src/protocol/weightedOperations"
import {
  getSliceWalletRootInstallHash,
  sliceWalletRootCreationSalt
} from "../src/protocol/weightedRoot"
import {
  createSliceWalletRelayNode,
  readSliceWalletRelayFees
} from "../src/relay/node"
import { getSliceWalletRelayQuote } from "../src/relay/quote"
import {
  createSliceWalletLocalRootSigner,
  createSliceWalletRegisteredKernelAccount
} from "../src/rootValidator"
import {
  getSliceWalletAccountChangeApproval,
  prepareSliceWalletAccountChange,
  signSliceWalletAccountChange
} from "../src/rotation/change"
import { getSliceWalletAccountCreation } from "../src/rotation/creation"
import { readSliceWalletAccountState } from "../src/rotation/state"
import {
  assertTestPasskey,
  signTestPasskeyApproval
} from "../src/test/passkeyApproval"

// Anvil's first account funds the account and sends its operations to
// EntryPoint: it holds none of the account's keys.
const broadcaster = privateKeyToAccount(
  "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
)
const idOrigin = "https://id.slice.so"
const magicValue = "0x1626ba7e"
const isValidSignatureAbi = parseAbi([
  "function isValidSignature(bytes32 hash, bytes signature) view returns (bytes4)"
])

const fail = (message: string): never => {
  throw new Error(`Passkey e2e: ${message}`)
}

// The runner starts both chains on ports the system assigns.
const urlArgument = (index: number) =>
  process.argv[index] ??
  fail("run scripts/run-wallet-two-chain-e2e.sh, which passes both RPC URLs.")

const connect = async (chainId: number, rpcUrl: string) => {
  const chain = defineChain({
    contracts: {
      multicall3: { address: "0xcA11bde05977b3631167028862bE2a173976CA11" }
    },
    id: chainId,
    name: `Slice passkeys Anvil ${chainId}`,
    nativeCurrency: { decimals: 18, name: "Ether", symbol: "ETH" },
    rpcUrls: { default: { http: [rpcUrl] } }
  })
  const client = createPublicClient({ chain, transport: http(rpcUrl) })
  if ((await client.getChainId()) !== chainId)
    fail(`the RPC for ${chainId} serves another chain.`)
  return {
    chainId,
    client,
    node: createSliceWalletRelayNode({ url: rpcUrl }),
    wallet: createWalletClient({
      account: broadcaster,
      chain,
      transport: http(rpcUrl)
    })
  }
}
type Chain = Awaited<ReturnType<typeof connect>>

const chains = [
  await connect(31_337, urlArgument(2)),
  await connect(10, urlArgument(3))
] as const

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

const first = await newPasskey(0xb1)
const second = await newPasskey(0xb2)
const creation = getSliceWalletAccountCreation({
  chainId: chains[0].chainId,
  credential: first.credential,
  index: 0n
})
const { account } = creation
const settings = { owners: [first.credential], recovery: null }
const installHash = getSliceWalletRootInstallHash({
  owners: [first.credential],
  salt: sliceWalletRootCreationSalt
})

/**
 * Every passkey prompt the changes take, counted as the distinct approvals
 * their operations carry: one each.
 */
let prompts = 0

/** `passkey`'s account on `chain`, signing with its own key. */
const accountOf = (chain: Chain, passkey: Passkey) =>
  createSliceWalletRegisteredKernelAccount({
    address: account,
    chainId: chain.chainId,
    client: chain.client,
    credential: passkey.credential,
    rootSigner: createSliceWalletLocalRootSigner({
      chainId: chain.chainId,
      client: chain.client,
      publicKey: passkey.credential.publicKey,
      rootInstallHash: installHash,
      sign: (challenge) =>
        assertTestPasskey({ challenge, key: passkey.key, origin: idOrigin })
    })
  })

/** Whether the deployed account takes `signature`, out of any wrapper, for `message`. */
const verifies = async (chain: Chain, message: string, signature: Hex) => {
  const inner = parseErc6492Signature(signature).signature
  return (
    (await chain.client.readContract({
      abi: isValidSignatureAbi,
      address: account,
      args: [hashMessage(message), inner],
      functionName: "isValidSignature"
    })) === magicValue
  )
}

const ownersOn = async (chain: Chain) =>
  (
    await readSliceWalletRoot({
      account,
      chainId: chain.chainId,
      client: chain.client,
      owners: [first, second].map(({ credential }) =>
        getSliceWalletP256SignerId(credential.publicKey)
      )
    })
  ).owners

let target: SliceWalletAccountTarget | null = null

/**
 * One change `by` signs once: each chain's own operation, priced at the
 * chain's quote, and the copy, under one approval. Each chain's operation
 * is sent to EntryPoint there, and must run.
 */
const change = async (
  by: Passkey,
  given: Parameters<typeof applySliceWalletAccountTargetChange>[0]["change"]
) => {
  const next = applySliceWalletAccountTargetChange({
    account,
    change: given,
    creation: settings,
    current: target
  })
  const scope = getSliceWalletAccountTargetScope({
    passkeys: [first.credential, second.credential],
    target: next
  })
  const priced = await Promise.all(
    chains.map(async (chain) => {
      const fees = await readSliceWalletRelayFees(chain.node, chain.chainId)
      if (fees.status !== "priced") return fail("a chain can't be priced.")
      return {
        chainId: chain.chainId,
        quote:
          getSliceWalletRelayQuote({
            baseFeePerGas: fees.baseFeePerGas,
            chainId: chain.chainId,
            dataFeePerByteWei: 0n,
            maxPriorityFeePerGas: fees.tip
          }) ?? fail("a chain can't be quoted."),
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
    creation: { ...settings, call: creation },
    previous: target ?? settings,
    signer: by.credential,
    target: next
  })
  if (prepared.operations.length !== chains.length)
    fail(`a chain has no operation: ${JSON.stringify(prepared.skipped)}.`)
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
    approval: await signTestPasskeyApproval({
      challenge: approval.challenge,
      key: by.key,
      origin: idOrigin,
      publicKey: by.credential.publicKey
    }),
    operations,
    proofs: approval.proofs,
    proposals: approval.proposals,
    root: approval.root
  })
  // Each operation, both chains' and the copy, carries the approval of one
  // root: the one prompt.
  prompts += new Set(
    signed.map(
      ({ userOperation }) =>
        readSliceWalletRootOperationsSignature(userOperation.signature)
          ?.approvals ?? fail("an operation isn't signed under one approval.")
    )
  ).size
  for (const chain of chains) {
    const own = signed.find(({ chainId }) => chainId === chain.chainId)
    if (own === undefined) return fail("a chain's operation went missing.")
    const receipt = await chain.client.waitForTransactionReceipt({
      hash: await chain.wallet.writeContract({
        abi: entryPoint09Abi,
        address: sliceWalletEntryPoint.address,
        args: [
          [toPackedUserOperation({ ...own.userOperation })],
          broadcaster.address
        ],
        functionName: "handleOps",
        gas: 3_000_000n
      })
    })
    const [event] = parseEventLogs({
      abi: entryPoint09Abi,
      eventName: "UserOperationEvent",
      logs: receipt.logs
    })
    if (event === undefined || !event.args.success)
      fail(`the change didn't run on chain ${chain.chainId}.`)
  }
  target = next
}

// 1. The account has no code on either chain, and ETH to pay its changes.
for (const chain of chains) {
  if ((await chain.client.getCode({ address: account })) !== undefined)
    fail(`the account has code on chain ${chain.chainId} already.`)
  await chain.client.waitForTransactionReceipt({
    hash: await chain.wallet.sendTransaction({
      to: account,
      value: parseEther("0.05")
    })
  })
}

// 2. The first passkey signs a message on each chain before the change.
const message = "Signed in before the second passkey was added"
const signedBefore = new Map<number, Hex>()
for (const chain of chains)
  signedBefore.set(
    chain.chainId,
    await (await accountOf(chain, first)).signMessage({ message })
  )

// 3. The second passkey is added on both chains, with one prompt.
await change(first, { kind: "add", passkey: second.credential })
if (prompts !== 1) fail(`the addition took ${prompts} prompts.`)
for (const chain of chains) {
  const owners = await ownersOn(chain)
  if (
    owners.length !== 2 ||
    !owners.some((owner) =>
      isAddressEqual(
        owner,
        getSliceWalletP256SignerId(second.credential.publicKey)
      )
    )
  )
    fail(`chain ${chain.chainId} doesn't hold both passkeys.`)
  const before =
    signedBefore.get(chain.chainId) ?? fail("a signature is missing.")
  if (!(await verifies(chain, message, before)))
    fail(`the first passkey's message no longer verifies on ${chain.chainId}.`)
  const bySecond = await (await accountOf(chain, second)).signMessage({
    message
  })
  if (!(await verifies(chain, message, bySecond)))
    fail(`the second passkey's message doesn't verify on ${chain.chainId}.`)
}
console.log(
  "Passkey e2e: the second passkey is an owner on both chains, after one prompt; the first passkey's message still verifies."
)

// 4. The second passkey removes the first, with one prompt.
await change(second, { kind: "remove", passkey: first.credential })
if (prompts !== 2) fail(`the removal took ${prompts - 1} prompts.`)
for (const chain of chains) {
  const owners = await ownersOn(chain)
  if (
    owners.length !== 1 ||
    !isAddressEqual(
      owners[0] ?? "0x",
      getSliceWalletP256SignerId(second.credential.publicKey)
    )
  )
    fail(`chain ${chain.chainId} still holds the first passkey.`)
  const before =
    signedBefore.get(chain.chainId) ?? fail("a signature is missing.")
  if (await verifies(chain, message, before))
    fail(`the removed passkey's message still verifies on ${chain.chainId}.`)
}
console.log(
  "Passkey e2e: the first passkey is removed on both chains, after one prompt; its message no longer verifies."
)
