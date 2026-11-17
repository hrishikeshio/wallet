#!/usr/bin/env bun

/**
 * Device approvals end to end on two chains with Slice's Kernel v4 contracts
 * (zerodevapp/kernel c960b42) and an Alto bundler each. The main passkey
 * signs one approval of a device passkey, with no chain in it, and the
 * device installs itself with the first operation it sends on each chain.
 * Every operation is built, signed and decided by the SDK alone, and sent
 * through the chain's bundler.
 *
 *   bun --conditions=development scripts/device-approval-two-chain-e2e.ts \
 *     <rpcA> <rpcB> <bundlerA> <bundlerB>
 *
 * Both RPCs serve Anvil seeded by SeedKernel. Chain A is local development
 * (31337), whose manifest names Slice's Staker: the account has no code
 * there, and the device's first operation deploys it. Chain B is chain 10,
 * where anyone created the account through KernelFactory beforehand.
 *
 * 1. A phone. One approval, kept as the registry and the device keep it and
 *    verified with no chain. It installs the phone on chain B, where the
 *    account stands, and on chain A, in the operation that deploys the
 *    account. The phone's second operation on each chain is a plain one.
 * 2. A tablet whose approval is burned on chain B before it is used (the
 *    phone, a device like any other, burns it): the tablet cannot act there,
 *    Kernel refuses the enabling operation all the same, and chain A, where
 *    nothing was burned, would still take the approval.
 * 3. A laptop whose approval a stranger hands to the account. On chain B it
 *    happens after the laptop signed its enabling operation: the bundler
 *    refuses that operation, and the one the laptop prepares next is a plain
 *    one. On chain A it happens before the laptop does anything: its first
 *    operation is a plain one.
 * 0. Before any of it: the phone, holding only its approval, signs a grant
 *    as a sign-in does, with its own account's `signTypedData`. Its ERC-1271
 *    signature rides in an ERC-6492 wrapper whose preparation hands the
 *    account the approval. On both chains that goes through Slice's
 *    bootstrap factory, compressed, after the account's creation; on chain
 *    B, where the account has code, the account itself takes it too. viem's `verifyHash`, which the Slice API calls, accepts
 *    both with nothing sent, and a verifier reads the phone's passkey from
 *    the bytes alone (`parseSliceWalletAccountSignature`). The proofs keep
 *    verifying once the phone is installed; the tablet's is refused where
 *    its approval was burned, and its account signs none there. The main
 *    passkey signs the same grant as the account's root: each chain accepts
 *    it, and `verifySliceWalletRootSignature` tells with no chain read that
 *    the root's key signed it and no other.
 * 4. A watch, and what Slice's relays make of all of the above. Every
 *    operation of this script reaches its bundler through the relay's own
 *    handler (`handleSliceBundlerRequest`) under the admission the Slice
 *    API's public wallet bundler applies
 *    (`isAcceptedSliceWalletSenderUserOperation`), reading the sender from
 *    the chain as the API does. The enabling operations that ran above were
 *    all admitted. Operations the root really approved and Kernel would run,
 *    but that install more than one device permission or spend an approval
 *    on the app grants' key, are refused before the bundler sees them. The
 *    sponsorship policy (`isAcceptedSliceUserOperation`) takes the watch's
 *    enabling operation with an account change in it, on both chains, and
 *    the same change from the installed watch not: an installed
 *    permission's nonce tells nothing of its policy.
 * 5. The account's target. A scooter that holds only its approval removes
 *    the laptop (installed on both chains) and a spare (never used). Its
 *    first operation installs itself, uninstalls the laptop and burns all
 *    seven unused approval keys. A later read permits the markers alone.
 *    The enabling operation is sponsorable; the installed scooter's final
 *    operation is admitted without sponsorship and proves the target.
 *    Both chains' markers and state are read back. An operation at a version
 *    a chain already holds is then included and changes nothing.
 * 6. Changes signed in Kernel's replayable mode, through the target, sent
 *    by an account that holds none of the account's keys (`handleOps`).
 *    - The main passkey removes a passkey one chain holds and the other
 *      never took: each chain's calls come from its own state, so they are
 *      two operations and two signatures. Either one is the row's proof.
 *    - A device both chains hold removes another they both hold: the calls
 *      are the same, and one signature serves both chains.
 *    - A removed passkey, still held by a chain its removal missed, signs a
 *      target of its own there. The rule applies it to no chain where that
 *      passkey has no say.
 *    - A chain two targets behind is brought to the latest one by the next
 *      passkey that acts there: the calls ride in its own operation.
 *    - An older target under a new signature is included and changes
 *      nothing.
 *    - A replayable operation is every chain's: a stranger sends the batch
 *      built for a chain that needed the markers alone to a chain that
 *      needed more. That chain is marked and reads as not in line; the
 *      builder gives what is missing with no markers, and one more
 *      signature brings it in line.
 *    - A device makes itself the main passkey. On the chain it reaches its
 *      own operation replaces the root. On the other a device applies the
 *      rest with the markers and leaves the root, a removal the chain's
 *      state calls for among it though its markers stand at the entry's
 *      version; the new main passkey then sets the root with no markers.
 */

import {
  type Address,
  createPublicClient,
  createWalletClient,
  custom,
  decodeFunctionData,
  defineChain,
  encodeFunctionData,
  type Hex,
  hashTypedData,
  http,
  isAddressEqual,
  parseAbi,
  parseEventLogs,
  zeroAddress
} from "viem"
import {
  createBundlerClient,
  entryPoint09Abi,
  getUserOperationHash,
  toPackedUserOperation,
  type UserOperation
} from "viem/account-abstraction"
import { privateKeyToAccount, toAccount } from "viem/accounts"
import {
  buildSliceWalletAccountTargetCalls,
  getSliceWalletAccountTargetAuthority,
  getSliceWalletAccountTargetMarkers,
  getSliceWalletAccountTargetScope,
  holdsSliceWalletAccountTarget,
  resolveSliceWalletAccountTargetAction,
  selectSliceWalletAccountTargetRemoved
} from "../src/accountTarget"
import {
  createSliceWalletDeviceKernelAccount,
  SliceWalletDeviceUnavailableError
} from "../src/deviceAccount"
import {
  buildSliceWalletDeviceApprovalTypedData,
  getSliceWalletDeviceApprovalChallenge,
  parseSliceWalletDeviceApproval,
  serializeSliceWalletDeviceApproval,
  verifySliceWalletDeviceApproval
} from "../src/deviceApproval"
import { buildSliceWalletDeviceSignInProof } from "../src/deviceSignInProof"
import {
  buildSliceWalletDeviceApprovalBurnCalls,
  isSliceWalletDeviceApprovalSpentRejection,
  readSliceWalletDeviceState,
  resolveSliceWalletDeviceAction
} from "../src/deviceState"
import { toSliceWalletDeviceSigner } from "../src/deviceValidator"
import { handleSliceBundlerRequest } from "../src/execution/utils/sliceBundler"
import { getSliceWalletExecutionSafetyEnvelope } from "../src/executionSafety"
import { encodeKernelCalls } from "../src/kernel/execution"
import { signKernelPermissionTypedData } from "../src/kernel/signatures"
import {
  encodeSliceWalletSyntheticWebAuthnSignature,
  generateSliceWalletP256KeyPair
} from "../src/p256"
import {
  encodeSliceWalletDeviceSignInProof,
  parseSliceWalletAccountSignature
} from "../src/protocol/accountSignature"
import {
  buildSliceWalletAccountTargetProof,
  hashSliceWalletAccountTarget,
  parseSliceWalletAccountTarget,
  parseSliceWalletAccountTargetProof,
  serializeSliceWalletAccountTargetProof,
  verifySliceWalletAccountTargetProof
} from "../src/protocol/accountTarget"
import {
  buildSliceWalletAccountTargetMarkerCalls,
  getSliceWalletAccountTargetKey,
  readSliceWalletAccountTargetMarkers
} from "../src/protocol/accountTargetMarkers"
import { verifySliceWalletRootSignature } from "../src/protocol/authorization"
import {
  getSliceWalletDeviceInstallNonceKey,
  getSliceWalletDevicePermissionData
} from "../src/protocol/devicePermission"
import {
  createSliceSenderAccountFetch,
  isAcceptedSliceUserOperation,
  isAcceptedSliceWalletSenderUserOperation,
  parseSliceWalletDeviceEnablingUserOperation
} from "../src/protocol/execution"
import {
  buildRecoveryPermissionInitConfig,
  createSliceWalletRecoveryKeyGuardians,
  getSliceWalletChainPolicy,
  sliceWalletEntryPoint,
  sliceWalletKernelAddresses
} from "../src/protocol/index"
import {
  buildKernelInstallTypedData,
  decodeKernelNonce,
  encodeKernelEnableSignature,
  encodeKernelInstallPackagesCall,
  encodeKernelPermissionSignature,
  getKernelPermissionInstalls,
  getKernelPermissionNonceKey,
  kernelAccountAbi,
  kernelFactoryAbi,
  kernelInstallByApprovalAbi,
  kernelValidationManagementAbi,
  resolveSliceWalletDeployment
} from "../src/protocol/kernel"
import type {
  SliceWalletAccountTarget,
  SliceWalletAccountTargetCall,
  SliceWalletAccountTargetRow
} from "../src/protocol/types/accountTarget"
import {
  createSliceWalletRootSalt,
  getSliceWalletRootConfigurationHash,
  getSliceWalletRootMessageApprovalHash,
  getSliceWalletRootOperationApprovalHash,
  isSliceWalletRootOwner,
  sliceWalletRootCreationSalt,
  toSliceWalletRootConfiguration
} from "../src/protocol/weightedRoot"
import {
  createSliceWalletLocalRootSigner,
  createSliceWalletRegisteredKernelAccount,
  getSliceWalletRoot
} from "../src/rootValidator"
import { prepareSliceWalletAccountChange } from "../src/rotation/change"
import { getSliceWalletAccountCreation } from "../src/rotation/creation"
import {
  adaptSliceWalletReplayableSignature,
  encodeSliceWalletChangeCallData,
  getSliceWalletReplayableOperationHash,
  getSliceWalletRotationNonceKey
} from "../src/rotation/operation"
import { createSliceWalletEoaRotationPayer } from "../src/rotation/payers"
import { readSliceWalletAccountState } from "../src/rotation/state"
import {
  assertTestPasskey,
  signTestPasskeyApproval
} from "../src/test/passkeyApproval"
import type { SliceWalletDeviceApproval } from "../src/types/device"
import type { SliceWalletReplayableUserOperation } from "../src/types/rotation"

// Anvil's first account funds the account and creates it on chain B; its
// fifth is the stranger. Neither holds any of the account's keys.
const broadcaster = privateKeyToAccount(
  "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
)
const stranger = privateKeyToAccount(
  "0x47e179ec197488593b187f80a00eb0da91f1b9d0b13f8733639f19c30a34926a"
)
const recipient = "0x0000000000000000000000000000000000008128" as const
const idOrigin = "http://localhost"
const depositValue = 50_000_000_000_000_000n

const fail = (message: string): never => {
  throw new Error(`Device approval e2e: ${message}`)
}

// The runner starts both chains and bundlers on ports the system assigns: no
// port is known beforehand to fall back to.
const urlArgument = (index: number) =>
  process.argv[index] ??
  fail(
    "run scripts/run-wallet-two-chain-e2e.sh, which passes the RPC and bundler URLs."
  )

const connect = async (chainId: number, rpcUrl: string, bundlerUrl: string) => {
  const chain = defineChain({
    contracts: {
      multicall3: { address: "0xcA11bde05977b3631167028862bE2a173976CA11" }
    },
    id: chainId,
    name: `Slice Wallet Anvil ${chainId}`,
    nativeCurrency: { decimals: 18, name: "Ether", symbol: "ETH" },
    rpcUrls: { default: { http: [rpcUrl] } }
  })
  const client = createPublicClient({ chain, transport: http(rpcUrl) })
  if ((await client.getChainId()) !== chainId)
    fail(`the RPC for ${chainId} serves another chain.`)
  const walletOf = (account: typeof broadcaster) =>
    createWalletClient({ account, chain, transport: http(rpcUrl) })
  return { bundlerUrl, chain, chainId, client, rpcUrl, walletOf }
}
type Target = Awaited<ReturnType<typeof connect>>

/** What the relay made of each operation it was handed, in order. */
const relayed: {
  /** The public wallet bundler's admission. */
  accepted: boolean
  chainId: number
  /** The operation read as a device's enabling one, when it is. */
  enabling: ReturnType<typeof parseSliceWalletDeviceEnablingUserOperation>
  method: string
  nonce: Hex
  /** The sponsorship policy's answer for the same operation. */
  sponsorable: boolean
}[] = []

/**
 * Slice's relay in front of a chain's bundler: the handler Slice ID's
 * Worker and the API forward through, under the admission of the API's
 * public wallet bundler, with the sender read from the chain. A refusal
 * comes back as the relay answers it, a bundler's error as the bundler
 * worded it.
 */
const relay = (target: Target) => {
  const fetchSenderAccount = createSliceSenderAccountFetch({
    rpcUrl: target.rpcUrl
  })
  return custom({
    async request({ method, params }) {
      const response = await handleSliceBundlerRequest(
        new Request("http://localhost/relay", {
          body: JSON.stringify({ id: 1, jsonrpc: "2.0", method, params }),
          method: "POST"
        }),
        {
          authorizeUserOperation: async (input) => {
            const accepted = await isAcceptedSliceWalletSenderUserOperation({
              ...input,
              acceptedChainIds: [target.chainId],
              fetchSenderAccount
            })
            relayed.push({
              accepted,
              chainId: target.chainId,
              enabling: parseSliceWalletDeviceEnablingUserOperation(
                input.userOperation
              ),
              method,
              nonce: input.userOperation.nonce,
              sponsorable: await isAcceptedSliceUserOperation({
                ...input,
                acceptedChainIds: [target.chainId],
                fetchSenderAccount,
                requireVerifiedSender: true
              })
            })
            return accepted
          },
          bundlerRpcUrl: target.bundlerUrl,
          chainId: target.chainId
        }
      )
      const body = (await response.json()) as {
        error?: { code: number; data?: unknown; message: string }
        result?: unknown
      }
      if (body.error !== undefined)
        throw Object.assign(new Error(body.error.message), {
          code: body.error.code,
          data: body.error.data
        })
      return body.result
    }
  })
}

const undeployedChain = await connect(31_337, urlArgument(2), urlArgument(4))
const deployedChain = await connect(10, urlArgument(3), urlArgument(5))
const chains = [undeployedChain, deployedChain] as const

/**
 * An operation's fees: twice what the chain suggests, as viem takes them,
 * kept within the gas envelope the device account signs under. Anvil's
 * suggested tip follows the tips its last blocks paid, which this run's own
 * operations raise past chain 10's envelope.
 */
const feesOn = async ({ chainId, client }: Target) => {
  const envelope = getSliceWalletExecutionSafetyEnvelope(chainId)
  const fees = await client.estimateFeesPerGas()
  const least = (left: bigint, right: bigint) => (left < right ? left : right)
  return {
    maxFeePerGas: least(2n * fees.maxFeePerGas, envelope.maxFeePerGas),
    maxPriorityFeePerGas: least(
      2n * fees.maxPriorityFeePerGas,
      envelope.maxPriorityFeePerGas
    )
  }
}

type Passkey = Awaited<ReturnType<typeof generateSliceWalletP256KeyPair>>

/** A passkey's assertion over `challenge`, as a browser's authenticator gives it. */
const assertionOf = (key: Passkey, challenge: Hex) =>
  encodeSliceWalletSyntheticWebAuthnSignature({
    chainId: 31_337,
    challenge,
    key: key.privateKey,
    origin: idOrigin,
    rpId: new URL(idOrigin).hostname,
    usePrecompiled: false
  })

/** A passkey's packed root approval of `challenge`, as the weighted modules take it. */
const rootApprovalOf = (key: Passkey, challenge: Hex) =>
  signTestPasskeyApproval({
    challenge,
    key: key.privateKey,
    origin: idOrigin,
    publicKey: key.publicKeyHex
  })

// The account: created with a main passkey and a recovery key.
const rootKey = await generateSliceWalletP256KeyPair()
const rootCredential = {
  credentialIdHash: `0x${"a5".repeat(32)}`,
  publicKey: rootKey.publicKeyHex
} as const
/** The root its creation installs: the main passkey under the creation salt. */
const creationConfiguration = getSliceWalletRootConfigurationHash({
  publicKey: rootKey.publicKeyHex,
  salt: sliceWalletRootCreationSalt
})
const recoveryGuardians = createSliceWalletRecoveryKeyGuardians(
  broadcaster.address
)
const { initConfig, permissionId: recoveryPermissionId } =
  await buildRecoveryPermissionInitConfig({
    chainId: deployedChain.chainId,
    recoveryGuardians
  })
// The root's own account, only to derive the address and the creation: the
// main passkey signs approvals here and no operation.
const rootAccounts = await Promise.all(
  chains.map(({ chainId, client }) =>
    createSliceWalletRegisteredKernelAccount({
      chainId,
      client,
      credential: rootCredential,
      initConfig
    })
  )
)
const account: Address = rootAccounts[0]?.address ?? fail("no account.")
if (!rootAccounts.every(({ address }) => isAddressEqual(address, account)))
  fail("the account's address differs between the chains.")

for (const [index, { chainId, client, walletOf }] of chains.entries()) {
  const wallet = walletOf(broadcaster)
  if (chainId === deployedChain.chainId) {
    // Anyone creates the account: KernelFactory checks no caller.
    await client.waitForTransactionReceipt({
      hash: await wallet.writeContract({
        abi: kernelFactoryAbi,
        address: sliceWalletKernelAddresses.factory,
        args: [
          rootAccounts[index]?.initialPackages ?? fail("no creation."),
          0n
        ],
        functionName: "deploy"
      })
    })
  }
  await client.waitForTransactionReceipt({
    hash: await wallet.writeContract({
      abi: entryPoint09Abi,
      address: sliceWalletEntryPoint.address,
      args: [account],
      functionName: "depositTo",
      value: depositValue
    })
  })
  const code = await client.getCode({ address: account })
  const deployed = code !== undefined && code !== "0x"
  if (deployed !== (chainId === deployedChain.chainId))
    fail(`the account ${deployed ? "has" : "has no"} code on chain ${chainId}.`)
}

/**
 * A device passkey: its credential, the main passkey's one approval of it
 * (signed here, kept as JSON and read back, as the device keeps its copy)
 * and its account on each chain.
 */
const addDevice = async (id: number) => {
  const key = await generateSliceWalletP256KeyPair()
  const credential = {
    credentialIdHash: `0x${id.toString(16).padStart(64, "0")}`,
    publicKey: key.publicKeyHex
  } as const
  const permission = getSliceWalletDevicePermissionData(credential)
  const typedData = buildSliceWalletDeviceApprovalTypedData({
    account,
    credential
  })
  if (typedData.domain.chainId !== undefined)
    fail("the approval's typed data names a chain.")
  // The main passkey signs it under the root its creation installs, the one
  // every chain holds while it stays the main passkey.
  const signed: SliceWalletDeviceApproval = {
    configuration: creationConfiguration,
    index: 0,
    root: rootCredential,
    signature: await rootApprovalOf(
      rootKey,
      getSliceWalletDeviceApprovalChallenge({
        account,
        approvalIndex: 0,
        configuration: creationConfiguration,
        credential
      })
    )
  }
  const approval = parseSliceWalletDeviceApproval(
    JSON.parse(JSON.stringify(serializeSliceWalletDeviceApproval(signed)))
  )
  // What the registry checks before it keeps one, with no chain to ask.
  if (
    !verifySliceWalletDeviceApproval({
      account,
      approval,
      credential,
      idOrigin,
      rootCredential
    })
  )
    fail("the root's approval doesn't verify.")
  const signer = toSliceWalletDeviceSigner({
    account: toAccount({
      address: zeroAddress,
      signMessage: ({ message }) =>
        typeof message === "string" || typeof message.raw !== "string"
          ? fail("a device signs a hash.")
          : assertionOf(key, message.raw),
      signTransaction: async () => fail("a device signs no transaction."),
      signTypedData: async () => fail("a device signs no typed data here.")
    }),
    credential
  })
  const on = async (target: Target, given: { approval?: typeof approval }) => {
    const deviceAccount = await createSliceWalletDeviceKernelAccount({
      account,
      accountIndex: 0n,
      ...given,
      chainId: target.chainId,
      client: target.client,
      credential,
      initConfig,
      rootCredential,
      signer
    })
    return {
      bundler: createBundlerClient({
        account: deviceAccount,
        chain: target.chain,
        client: target.client,
        transport: relay(target),
        userOperation: { estimateFeesPerGas: () => feesOn(target) }
      }),
      deviceAccount
    }
  }
  const stateOn = (target: Target) =>
    readSliceWalletDeviceState({ account, client: target.client, credential })
  const actionOn = async (target: Target) =>
    resolveSliceWalletDeviceAction({
      approval,
      creationRoot: rootCredential,
      state: await stateOn(target)
    })
  return {
    actionOn,
    approval,
    credential,
    installNonce:
      getSliceWalletDeviceInstallNonceKey({ permissionId: permission.id }) <<
      64n,
    key,
    on,
    packages: getKernelPermissionInstalls(permission),
    permission,
    signer,
    stateOn
  }
}
type Device = Awaited<ReturnType<typeof addDevice>>

/** The mode byte of an included operation's nonce (a bundler answers it as hex). */
const modeOf = ({ nonce }: { nonce: bigint | Hex }) =>
  decodeKernelNonce(BigInt(nonce)).validationMode

/** Sends one of the device's operations through the bundler; its mode byte. */
const send = async (
  target: Target,
  device: Device,
  calls: readonly { data?: Hex; to: Address; value?: bigint }[] = [
    { data: "0x", to: recipient, value: 0n }
  ],
  given: { approval?: SliceWalletDeviceApproval } = {
    approval: device.approval
  }
) => {
  const { bundler } = await device.on(target, given)
  const receipt = await bundler.waitForUserOperationReceipt({
    hash: await bundler.sendUserOperation({ calls: [...calls] })
  })
  if (!receipt.success)
    fail(`an operation's calls reverted on chain ${target.chainId}.`)
  return { mode: modeOf(receipt), receipt }
}

const expectAction = async (
  target: Target,
  device: Device,
  expected: string
) => {
  const action = await device.actionOn(target)
  const got = action.mode === "unavailable" ? action.reason : action.mode
  if (got !== expected)
    fail(
      `a device should be ${expected} on chain ${target.chainId}, and is ${got}.`
    )
}

/**
 * A sign-in grant's typed data, as a verifier hashes it: what the account
 * signs with ERC-1271. Any contents do here; the types are a grant's.
 */
const grantOn = (target: Target) =>
  ({
    domain: {
      chainId: target.chainId,
      name: "ERC-8128 Delegation",
      verifyingContract: recipient,
      version: "1"
    },
    message: {
      audienceScopes: [{ audience: "https://app.example", scopes: ["base"] }],
      delegate: "urn:ietf:params:oauth:jwk-thumbprint:sha-256:device",
      id: `0x${"11".repeat(32)}`,
      issuer: `eip155:${target.chainId}:${account.toLowerCase()}`
    },
    primaryType: "Delegation",
    types: {
      AudienceScope: [
        { name: "audience", type: "string" },
        { name: "scopes", type: "string[]" }
      ],
      Delegation: [
        { name: "issuer", type: "string" },
        { name: "delegate", type: "string" },
        { name: "audienceScopes", type: "AudienceScope[]" },
        { name: "id", type: "bytes32" }
      ]
    }
  }) as const

/** How the account is created: what a proof through the helper repeats. */
const creation = getSliceWalletAccountCreation({
  account,
  chainId: undeployedChain.chainId,
  credential: rootCredential,
  index: 0n,
  initConfig
})
const [creationPackages, creationIndex] = decodeFunctionData({
  abi: kernelFactoryAbi,
  data: creation.factoryData
}).args

type SignIn = { hash: Hex; proof: Hex }

/**
 * A device's signature of a grant, as its own account gives it. Where the
 * chain does not hold the device it is a sign-in proof: the device's
 * ERC-1271 signature (Kernel's `TypedDataSign`, as an installed device
 * signs) inside an ERC-6492 wrapper whose preparation hands the account the
 * root's approval of it. A verifier runs the preparation in simulation:
 * nothing is sent.
 */
const signIn = async (target: Target, device: Device): Promise<SignIn> => {
  const grant = grantOn(target)
  const { deviceAccount } = await device.on(target, {
    approval: device.approval
  })
  return {
    hash: hashTypedData(grant),
    proof: await deviceAccount.signTypedData(grant)
  }
}

/**
 * A sign-in proof from the builder, in the layout asked for: around the
 * device's own signature of the chain's grant, or around `signedBy`'s under
 * the device's permission id.
 */
const proofOn = async (
  target: Target,
  device: Device,
  layout: "account" | "helper",
  signedBy: Pick<Device, "signer"> = device
): Promise<SignIn> => {
  const grant = grantOn(target)
  return {
    hash: hashTypedData(grant),
    proof: buildSliceWalletDeviceSignInProof({
      account,
      approval: device.approval,
      chainId: target.chainId,
      ...(layout === "helper" ? { creation } : {}),
      credential: device.credential,
      signature: await signKernelPermissionTypedData({
        account,
        chainId: target.chainId,
        permission: { ...device.permission, signer: signedBy.signer },
        source: grant as never
      })
    })
  }
}

/** What a verifier answers: viem's `verifyHash`, as the Slice API calls it. */
const verifies = (target: Target, { hash, proof }: SignIn) =>
  target.client.verifyHash({ address: account, hash, signature: proof })

/**
 * The layout of a sign-in proof, as a verifier reads it from the bytes
 * alone, once they name the device's passkey and its approval.
 */
const layoutOf = ({ proof }: SignIn, device: Device) => {
  const read = parseSliceWalletAccountSignature({ account, signature: proof })
  if (
    read?.kind !== "device" ||
    read.proof === null ||
    read.permissionId !== device.permission.id ||
    read.proof.credential.publicKey !==
      device.credential.publicKey.toLowerCase() ||
    read.proof.credential.credentialIdHash !==
      device.credential.credentialIdHash ||
    read.proof.approvalSignature !== device.approval.signature ||
    read.proof.installNonce !== device.installNonce
  )
    return fail("a sign-in proof doesn't read as its device's.")
  return read.proof.layout
}

// 0. A phone that holds only its approval signs in, with no transaction.
const phone = await addDevice(0x11)
// The seed deploys the bootstrap factory at its pinned address on every
// chain it seeds, and both chains' manifests name it.
const helper = sliceWalletKernelAddresses.erc6492BootstrapFactory
for (const { chainId, client } of chains) {
  const code = await client.getCode({ address: helper })
  if (code === undefined || code === "0x")
    fail(`the bootstrap factory has no code on chain ${chainId}.`)
}
if (
  resolveSliceWalletDeployment({ chainId: undeployedChain.chainId })
    .erc6492BootstrapFactory !== helper ||
  resolveSliceWalletDeployment({ chainId: deployedChain.chainId })
    .erc6492BootstrapFactory !== helper
)
  fail("the manifests don't name the bootstrap factory as this run expects.")
// The main passkey signs a grant as the account's root, and a verifier with
// no chain tells whose signature it is from the key alone.
{
  const erc1271 = parseAbi([
    "function isValidSignature(bytes32 hash, bytes signature) view returns (bytes4)"
  ])
  for (const target of chains) {
    const grant = grantOn(target)
    const hash = hashTypedData(grant)
    const rootAccount = await createSliceWalletRegisteredKernelAccount({
      chainId: target.chainId,
      client: target.client,
      credential: rootCredential,
      initConfig,
      rootSigner: createSliceWalletLocalRootSigner({
        chainId: target.chainId,
        client: target.client,
        publicKey: rootKey.publicKeyHex,
        sign: (challenge) =>
          assertTestPasskey({
            challenge,
            key: rootKey.privateKey,
            origin: idOrigin
          })
      })
    })
    const signature = await rootAccount.signTypedData(grant)
    // The chain's word, as the Slice API asks it: through the ERC-6492
    // wrapper where the account has no code, and of Kernel itself where it
    // has.
    if (
      !(await target.client.verifyHash({ address: account, hash, signature }))
    )
      fail(`chain ${target.chainId} refuses the root's signature of a grant.`)
    const read = parseSliceWalletAccountSignature({ account, signature })
    // Out of its wrapper, as the account itself is asked.
    const inner =
      read?.kind === "root"
        ? read.signature
        : fail("the root's signature doesn't read as the root's.")
    const deployed = target.chainId === deployedChain.chainId
    if ((inner === signature.toLowerCase()) !== deployed)
      fail(
        `the root's signature on chain ${target.chainId} is ${deployed ? "wrapped" : "bare"}.`
      )
    if (
      deployed &&
      (await target.client.readContract({
        abi: erc1271,
        address: account,
        args: [hash, inner],
        functionName: "isValidSignature"
      })) !== "0x1626ba7e"
    )
      fail("Kernel refuses the root's signature out of its wrapper.")
    // With no chain: the root's key signed it, and no other key did.
    const offline = (
      given: Partial<Parameters<typeof verifySliceWalletRootSignature>[0]>
    ) =>
      verifySliceWalletRootSignature({
        account,
        chainId: target.chainId,
        // The root the account was created with.
        configuration: getSliceWalletRootConfigurationHash({
          publicKey: rootCredential.publicKey,
          salt: sliceWalletRootCreationSalt
        }),
        hash,
        idOrigin,
        publicKey: rootCredential.publicKey,
        signature: inner,
        ...given
      })
    if (!offline({}))
      fail(`the root's signature on chain ${target.chainId} fails offline.`)
    for (const [name, given] of [
      [
        "another passkey of the account",
        { publicKey: phone.credential.publicKey }
      ],
      ["another chain", { chainId: target.chainId + 1 }],
      [
        "another grant",
        {
          hash: hashTypedData(
            grantOn(
              undeployedChain === target ? deployedChain : undeployedChain
            )
          )
        }
      ],
      ["another account", { account: recipient }],
      ["another origin", { idOrigin: "http://elsewhere.localhost" }]
    ] as const)
      if (offline(given))
        fail(`the root's signature verifies offline for ${name}.`)
    // A wrapper is the caller's to open.
    if (!deployed && offline({ signature }))
      fail("a signature still in its ERC-6492 wrapper verified offline.")
  }
  const code = await undeployedChain.client.getCode({ address: account })
  if (code !== undefined && code !== "0x")
    fail("verifying the root's signature deployed the account.")
  console.log(
    "✓ the main passkey's signature of a grant, which each chain accepts (Kernel itself where the account has code, through the ERC-6492 wrapper where it has none), verifies with no chain read for the root's key alone: not for another passkey of the account, another chain, grant, account or origin"
  )
}
const phoneProofs = {
  // Chain B, where the account has code: still through the helper, as on
  // every chain whose manifest names it.
  deployed: await signIn(deployedChain, phone),
  // The account's own layout from the builder: the account takes it.
  deployedBuilt: await proofOn(deployedChain, phone, "account"),
  // The helper's layout for chain B, as the encoder writes it.
  deployedThroughHelper: {
    hash: hashTypedData(grantOn(deployedChain)),
    proof: encodeSliceWalletDeviceSignInProof({
      account,
      approvalIndex: phone.approval.index,
      approvalSignature: phone.approval.signature,
      creation: { index: creationIndex, packages: creationPackages },
      credential: phone.credential,
      signature: await signKernelPermissionTypedData({
        account,
        chainId: deployedChain.chainId,
        permission: { ...phone.permission, signer: phone.signer },
        source: grantOn(deployedChain) as never
      })
    })
  },
  // Chain A, where it has none: through the helper, after its creation.
  undeployed: await signIn(undeployedChain, phone)
}
{
  for (const [name, target, proof, layout] of [
    [
      "no code, the account's own",
      undeployedChain,
      phoneProofs.undeployed,
      "helper"
    ],
    ["code, the account's own", deployedChain, phoneProofs.deployed, "helper"],
    [
      "code, the builder's",
      deployedChain,
      phoneProofs.deployedBuilt,
      "account"
    ],
    [
      "code, the encoder's through the helper",
      deployedChain,
      phoneProofs.deployedThroughHelper,
      "helper"
    ]
  ] as const) {
    if (layoutOf(proof, phone) !== layout)
      fail(`a device's sign-in proof isn't in the ${layout} layout (${name}).`)
    if (!(await verifies(target, proof)))
      fail(`a device's sign-in proof doesn't verify (${name}).`)
    console.log(
      `  sign-in proof (${name}, ${layout} layout): ${(proof.proof.length - 2) / 2} bytes`
    )
  }
  // The builder writes the helper's layout on chain B too, where the
  // account has code, and the chain takes it.
  const built = await proofOn(deployedChain, phone, "helper")
  if (
    layoutOf(built, phone) !== "helper" ||
    !(await verifies(deployedChain, built))
  )
    fail("the builder's proof through the helper doesn't verify on chain B.")
  // Nothing was sent: the account has no code on chain A and holds no phone
  // on chain B.
  const code = await undeployedChain.client.getCode({ address: account })
  if (code !== undefined && code !== "0x")
    fail("verifying a sign-in proof deployed the account.")
  if ((await phone.stateOn(deployedChain)).installed)
    fail("verifying a sign-in proof installed the device.")
  // Another passkey's signature inside the phone's proof proves nothing,
  // in either layout.
  const other = await addDevice(0x1f)
  for (const [target, layout] of [
    [deployedChain, "account"],
    [undeployedChain, "helper"]
  ] as const)
    if (await verifies(target, await proofOn(target, phone, layout, other)))
      fail("another passkey signed in through the phone's approval.")
  // A proof for one chain's grant is no proof of another's.
  if (
    await verifies(deployedChain, {
      hash: phoneProofs.undeployed.hash,
      proof: phoneProofs.deployed.proof
    })
  )
    fail("a sign-in proof verified for another grant.")
  console.log(
    "✓ a device that holds only its approval signed a grant with its own account, which viem's verifyHash accepts through the bootstrap factory where the account has no code and where it stands without the device, where the account itself takes it too; nothing was sent to either chain"
  )
}

// 1. A phone installs itself on both chains from the one approval.
{
  await expectAction(deployedChain, phone, "enable")
  await expectAction(undeployedChain, phone, "enable")

  // Chain B: the account stands. The first operation enables.
  const first = await send(deployedChain, phone)
  if (first.mode !== 0x0c)
    fail(`the phone's first operation on chain B ran in mode ${first.mode}.`)
  const installed = await phone.stateOn(deployedChain)
  if (
    !installed.installed ||
    installed.installNonce !== phone.installNonce + 1n
  )
    fail("the phone isn't installed on chain B with its approval spent.")

  // Chain A: no code. The same approval, in the operation that deploys.
  const deploying = await send(undeployedChain, phone)
  if (deploying.mode !== 0x0c)
    fail(
      `the phone's first operation on chain A ran in mode ${deploying.mode}.`
    )
  const [deployment] = parseEventLogs({
    abi: entryPoint09Abi,
    eventName: "AccountDeployed",
    logs: deploying.receipt.receipt.logs
  })
  const staker = getSliceWalletChainPolicy(undeployedChain.chainId).contracts
    .sliceStaker.address
  if (
    deployment === undefined ||
    staker === null ||
    !isAddressEqual(deployment.args.sender, account) ||
    !isAddressEqual(deployment.args.factory, staker)
  )
    fail("the phone's operation didn't deploy the account through the Staker.")
  if (!(await phone.stateOn(undeployedChain)).installed)
    fail("the phone isn't installed on chain A.")

  // The second use on each chain is a plain operation, of the same account.
  for (const target of chains) {
    await expectAction(target, phone, "plain")
    const second = await send(target, phone)
    if (second.mode !== 0x00)
      fail(
        `the phone's second operation on chain ${target.chainId} ran in mode ${second.mode}.`
      )
  }
  // The proofs it signed before still verify now that it is installed and
  // its approval spent: the account accepts the signature without the
  // preparation, which would revert.
  for (const [target, proof] of [
    [undeployedChain, phoneProofs.undeployed],
    [deployedChain, phoneProofs.deployed],
    [deployedChain, phoneProofs.deployedBuilt],
    [deployedChain, phoneProofs.deployedThroughHelper]
  ] as const)
    if (!(await verifies(target, proof)))
      fail("a sign-in proof stopped verifying once its device was installed.")
  // And the phone now signs for the account as any installed device: its
  // own signature, in no wrapper.
  for (const target of chains) {
    const installed = await signIn(target, phone)
    const read = parseSliceWalletAccountSignature({
      account,
      signature: installed.proof
    })
    if (read?.kind !== "device" || read.proof !== null)
      fail("an installed device still signed with a sign-in proof.")
    if (!(await verifies(target, installed)))
      fail("an installed device's own signature doesn't verify.")
  }
  console.log(
    "✓ one approval installed a device on a chain where the account stood and on one its first operation deployed it; its next operations were plain, and the grants it signed before still verify"
  )
}

// 2. A tablet whose approval is burned on chain B before it is used.
const tablet = await addDevice(0x12)
{
  const burn = buildSliceWalletDeviceApprovalBurnCalls({
    account,
    state: await tablet.stateOn(deployedChain)
  })
  if (burn.length !== 1) fail("an unused approval takes one call to burn.")
  // The phone removes it: an installed device changes the account.
  await send(deployedChain, phone, burn)
  const burned = await tablet.stateOn(deployedChain)
  if (
    burned.installed ||
    burned.installNonce !== tablet.installNonce + 1n ||
    buildSliceWalletDeviceApprovalBurnCalls({ account, state: burned })
      .length !== 0
  )
    fail("the tablet's approval isn't burned on chain B.")
  await expectAction(deployedChain, tablet, "approval_spent")

  // Its account refuses before it signs anything.
  const { bundler } = await tablet.on(deployedChain, {
    approval: tablet.approval
  })
  const refusal = await bundler
    .sendUserOperation({ calls: [{ data: "0x", to: recipient, value: 0n }] })
    .then(
      () => null,
      (error: Error) => error
    )
  const unavailable = (() => {
    for (
      let current: unknown = refusal;
      current instanceof Error;
      current = current.cause
    )
      if (current instanceof SliceWalletDeviceUnavailableError) return current
    return null
  })()
  if (unavailable?.reason !== "approval_spent")
    fail(`the tablet's account didn't refuse a burned approval: ${refusal}`)

  // And Kernel refuses the enabling operation itself, built by hand.
  const unsigned = {
    callData: encodeKernelCalls([{ data: "0x", to: recipient, value: 0n }]),
    callGasLimit: 300_000n,
    ...(await feesOn(deployedChain)),
    nonce:
      getKernelPermissionNonceKey({
        enable: true,
        enableReplayable: true,
        permissionId: tablet.permission.id
      }) << 64n,
    preVerificationGas: 200_000n,
    sender: account,
    signature: "0x",
    verificationGasLimit: 1_500_000n
  } satisfies UserOperation<"0.9">
  const enabling = {
    ...unsigned,
    signature: encodeKernelEnableSignature({
      enableSignature: tablet.approval.signature,
      installNonce: tablet.installNonce,
      packages: tablet.packages,
      userOperationSignature: encodeKernelPermissionSignature({
        policySignatures: ["0x"],
        signerSignature: await assertionOf(
          tablet.key,
          getUserOperationHash({
            chainId: deployedChain.chainId,
            entryPointAddress: sliceWalletEntryPoint.address,
            entryPointVersion: "0.9",
            userOperation: unsigned
          })
        )
      })
    })
  } satisfies UserOperation<"0.9">
  const simulate = (target: Target, userOperation: UserOperation<"0.9">) =>
    target.client
      .simulateContract({
        abi: entryPoint09Abi,
        account: broadcaster.address,
        address: sliceWalletEntryPoint.address,
        args: [[toPackedUserOperation(userOperation)], broadcaster.address],
        functionName: "handleOps",
        gas: 7_000_000n
      })
      .then(
        () => null,
        (error: Error) => error.message
      )
  const kernelRefusal = await simulate(deployedChain, enabling)
  // Kernel's InvalidNonce(), reverting the operation's validation.
  if (
    kernelRefusal === null ||
    !kernelRefusal.includes("AA23") ||
    !kernelRefusal.toLowerCase().includes("756688fe")
  )
    fail(
      `a burned approval's operation was not refused for AA23: ${kernelRefusal}`
    )

  // The burn is chain B's alone: chain A never saw it.
  await expectAction(undeployedChain, tablet, "enable")
  // Its account signs no grant where its approval was burned, and a proof
  // built from that approval all the same fails there, and only there.
  const refusedToSign = await signIn(deployedChain, tablet).then(
    () => null,
    (error: unknown) => error
  )
  if (
    !(refusedToSign instanceof SliceWalletDeviceUnavailableError) ||
    refusedToSign.reason !== "approval_spent"
  )
    fail(
      `the tablet's account signed in with a burned approval: ${refusedToSign}`
    )
  if (
    await verifies(
      deployedChain,
      await proofOn(deployedChain, tablet, "account")
    )
  )
    fail("a burned approval still signed in on chain B.")
  // Chain A now has the account's code and not the tablet: its account still
  // goes through the helper, and the account itself would take the approval.
  const elsewhere = await signIn(undeployedChain, tablet)
  if (layoutOf(elsewhere, tablet) !== "helper")
    fail("the tablet's sign-in proof on chain A isn't through the helper.")
  for (const proof of [
    elsewhere,
    await proofOn(undeployedChain, tablet, "account")
  ])
    if (!(await verifies(undeployedChain, proof)))
      fail("the tablet's approval no longer signs in on chain A.")
  console.log(
    "✓ an approval burned on one chain can't be used there, to act or to sign in: its account refuses before signing and Kernel refuses its operation; the other chain is untouched"
  )
}

// 3. A laptop whose approval a stranger hands to the account first.
const laptop = await addDevice(0x13)
{
  const handIn = async (target: Target) => {
    await target.client.waitForTransactionReceipt({
      hash: await target.walletOf(stranger).writeContract({
        abi: kernelInstallByApprovalAbi,
        address: account,
        args: [
          true,
          laptop.installNonce,
          [...laptop.packages],
          laptop.approval.signature
        ],
        functionName: "installModule"
      })
    })
  }

  // Chain B: after the laptop signed its enabling operation.
  const { bundler, deviceAccount } = await laptop.on(deployedChain, {
    approval: laptop.approval
  })
  const prepared = await bundler.prepareUserOperation({
    calls: [{ data: "0x", to: recipient, value: 0n }]
  })
  if (decodeKernelNonce(prepared.nonce).validationMode !== 0x0c)
    fail("the laptop's first operation on chain B isn't an enabling one.")
  const signature = await deviceAccount.signUserOperation(prepared)
  await handIn(deployedChain)
  const rejection = await bundler
    .sendUserOperation({ ...prepared, signature })
    .then(
      () => null,
      (error: Error) => error
    )
  if (rejection === null)
    fail("an enabling operation ran after its approval was handed in.")
  if (!isSliceWalletDeviceApprovalSpentRejection(rejection))
    fail(
      `the bundler's refusal isn't recognized as a spent approval: ${rejection}`
    )
  // The caller prepares the operation again, with the same account.
  await expectAction(deployedChain, laptop, "plain")
  const retried = await bundler.waitForUserOperationReceipt({
    hash: await bundler.sendUserOperation({
      calls: [{ data: "0x", to: recipient, value: 0n }]
    })
  })
  if (!retried.success || modeOf(retried) !== 0x00)
    fail("the laptop's next operation on chain B wasn't a plain one that ran.")

  // Chain A: before the laptop does anything there.
  await expectAction(undeployedChain, laptop, "enable")
  await handIn(undeployedChain)
  await expectAction(undeployedChain, laptop, "plain")
  const first = await send(undeployedChain, laptop)
  if (first.mode !== 0x00)
    fail(`the laptop's first operation on chain A ran in mode ${first.mode}.`)
  // It needs no approval at hand to keep acting there.
  const later = await send(undeployedChain, laptop, undefined, {})
  if (later.mode !== 0x00) fail("the laptop's later operation wasn't plain.")
  console.log(
    "✓ an approval handed in by a stranger left the device able to act: a plain operation, at once where it was handed in first, after one refusal where it was handed in mid-flight"
  )
}

// 4. A watch, and what Slice's relays made of every operation above.
const watch = await addDevice(0x14)
{
  // Every enabling operation that reached a bundler was read as exactly one
  // device's, and admitted; no operation of the account was refused.
  const sent = relayed.filter(
    ({ method }) => method === "eth_sendUserOperation"
  )
  const enabling = sent.filter(
    ({ nonce }) => decodeKernelNonce(BigInt(nonce)).validationMode === 0x0c
  )
  if (enabling.length < 3)
    fail(`only ${enabling.length} enabling operations went through the relay.`)
  if (!relayed.every(({ accepted }) => accepted))
    fail("the relay refused one of the account's own operations.")
  const known = [phone, tablet, laptop].map(({ permission }) =>
    permission.id.toLowerCase()
  )
  if (
    !enabling.every(
      (operation) =>
        operation.enabling !== null &&
        known.includes(operation.enabling.permissionId.toLowerCase())
    )
  )
    fail("an enabling operation wasn't read as one of the devices'.")
  // None of them carried an account change: nothing a sponsor takes.
  if (relayed.some(({ sponsorable }) => sponsorable))
    fail("the sponsorship policy took an operation with no Slice intent.")

  // What the root really approved, and Kernel would run, but no relay
  // carries: mode 0x0c is one device permission, on that device's own key.
  const refusedByRelay = async (
    target: Target,
    name: string,
    payload: { installNonce: bigint; packages: Device["packages"] }
  ) => {
    const { bundler, deviceAccount } = await watch.on(target, {
      approval: watch.approval
    })
    const prepared = await bundler.prepareUserOperation({
      calls: [{ data: "0x", to: recipient, value: 0n }]
    })
    const own = parseSliceWalletDeviceEnablingUserOperation({
      nonce: prepared.nonce,
      signature: await deviceAccount.signUserOperation(prepared)
    })
    if (own === null) fail("the watch's own enabling operation isn't one.")
    const approvalOfMore = await rootApprovalOf(
      rootKey,
      getSliceWalletRootMessageApprovalHash({
        configuration: creationConfiguration,
        hash: hashTypedData(
          buildKernelInstallTypedData({
            account,
            nonce: payload.installNonce,
            packages: payload.packages
          })
        ),
        validator: sliceWalletKernelAddresses.weightedValidator
      })
    )
    const before = relayed.length
    const rejection = await bundler
      .sendUserOperation({
        ...prepared,
        signature: encodeKernelEnableSignature({
          enableSignature: approvalOfMore,
          installNonce: payload.installNonce,
          packages: payload.packages,
          userOperationSignature: own?.userOperationSignature ?? "0x"
        })
      })
      .then(
        () => null,
        (error: Error) => error
      )
    const [seen] = relayed.slice(before)
    if (
      rejection === null ||
      !`${rejection}`.includes("Not an accepted Slice operation") ||
      seen === undefined ||
      seen.accepted ||
      seen.enabling !== null
    )
      fail(`the relay carried ${name} on chain ${target.chainId}: ${rejection}`)
    if ((await watch.stateOn(target)).installed)
      fail(`${name} installed the watch on chain ${target.chainId}.`)
  }
  const second = await addDevice(0x15)
  for (const target of chains) {
    await refusedByRelay(target, "two device permissions under one approval", {
      installNonce: watch.installNonce,
      packages: [...watch.packages, ...second.packages]
    })
    await refusedByRelay(target, "an approval on the app grants' key", {
      // The next nonce of key 0, where the root approves app grants.
      installNonce: await target.client.readContract({
        abi: kernelAccountAbi,
        address: account,
        args: [0n],
        functionName: "nonce"
      }),
      packages: watch.packages
    })
  }
  if ((await second.stateOn(deployedChain)).installed)
    fail("a second device was installed beside the watch.")

  // An account change in the enabling operation itself: the watch moves the
  // app grants' install nonce on, as an account that ends its open grants.
  const accountChange = (sequence: bigint) => [
    {
      data: encodeFunctionData({
        abi: kernelValidationManagementAbi,
        args: [0n, sequence],
        functionName: "setNonce"
      }),
      to: account,
      value: 0n
    }
  ]
  const judged = async (target: Target, sequence: bigint) => {
    const before = relayed.length
    const { mode } = await send(target, watch, accountChange(sequence))
    const seen = relayed
      .slice(before)
      .find(({ method }) => method === "eth_sendUserOperation")
    if (seen === undefined) fail("the relay saw no operation.")
    return { mode, sponsorable: seen?.sponsorable === true }
  }
  for (const target of chains) {
    await expectAction(target, watch, "enable")
    const first = await judged(target, 1n)
    if (first.mode !== 0x0c || !first.sponsorable)
      fail(
        `the watch's enabling operation with an account change on chain ${target.chainId} ran in mode ${first.mode}, sponsorable: ${first.sponsorable}.`
      )
    // The same change from the installed watch: a permission's nonce alone
    // tells no relay that its policy is DevicePolicy.
    const later = await judged(target, 2n)
    if (later.mode !== 0x00 || later.sponsorable)
      fail(
        `the watch's plain account change on chain ${target.chainId} ran in mode ${later.mode}, sponsorable: ${later.sponsorable}.`
      )
  }
  console.log(
    "✓ Slice's relay admitted every enabling operation that ran and refused, before the bundler, two device permissions under one approval and an approval on the app grants' key; the sponsorship policy took an enabling operation carrying an account change, and not the same change from the installed device"
  )
}

// 5. The account's target: a change names it, and each chain records it.
const scooter = await addDevice(0x16)
/** The account's row, as the registry keeps it: its latest target and proof. */
let stored: SliceWalletAccountTargetRow | undefined
{
  // Approved, and never used: its approval is unused on both chains.
  const spare = await addDevice(0x17)
  const recovery = { permissionId: recoveryPermissionId, recoveryGuardians }
  // The account's first target: its root and recovery as they stand, and
  // two passkeys removed.
  const target = parseSliceWalletAccountTarget({
    account,
    recovery,
    removed: [laptop, spare].map(({ credential }) => ({
      credentialIdHash: credential.credentialIdHash,
      version: 1
    })),
    root: rootCredential,
    rootSalt: sliceWalletRootCreationSalt,
    version: 1
  })
  const targetHash = hashSliceWalletAccountTarget(target)
  const acting = {
    approvals: [scooter.approval],
    credential: scooter.credential
  }
  /** The one read of a chain a passkey makes before it applies the target. */
  const stateOn = ({ chainId, client }: Target) =>
    readSliceWalletAccountState({
      account,
      chainId,
      client,
      scope: getSliceWalletAccountTargetScope({
        passkeys: [acting],
        recoveryMethods: [recovery],
        target
      })
    })
  /** A chain's markers, by the device's state read and by the account's. */
  const markersOn = async (chain: Target) => {
    const byDevice = (
      await readSliceWalletDeviceState({
        account,
        accountTarget: { hash: targetHash },
        client: chain.client,
        credential: scooter.credential
      })
    ).accountTarget
    const byAccount = getSliceWalletAccountTargetMarkers({
      state: await stateOn(chain),
      targetHash
    })
    if (
      byDevice === undefined ||
      byDevice.floor !== byAccount.floor ||
      byDevice.holdsTarget !== byAccount.holdsTarget ||
      byDevice.version !== byAccount.version
    )
      fail(`the two reads of chain ${chain.chainId}'s markers differ.`)
    return byAccount
  }
  const expectMarkers = async (chain: Target, version: bigint) => {
    const markers = await markersOn(chain)
    if (
      markers.floor !== 0n ||
      markers.version !== version ||
      markers.holdsTarget !== (version === 1n)
    )
      fail(
        `chain ${chain.chainId} holds version ${markers.version} (this target: ${markers.holdsTarget}), not ${version}.`
      )
  }
  const setNonceKeyOf = (call: { data?: Hex }) => {
    try {
      const decoded = decodeFunctionData({
        abi: kernelValidationManagementAbi,
        data: call.data ?? "0x"
      })
      return decoded.functionName === "setNonce" ? decoded.args[0] : null
    } catch {
      return null
    }
  }

  /**
   * The scooter's first operation on a chain: it installs the scooter and
   * brings the chain to the target, with the calls the SDK builds from the
   * chain's own state. Answers the operation as signed.
   */
  const bring = async (chain: Target) => {
    await expectMarkers(chain, 0n)
    const state = await stateOn(chain)
    if (
      getSliceWalletAccountTargetAuthority({
        account,
        approvals: acting.approvals,
        creationRoot: rootCredential,
        credential: scooter.credential,
        idOrigin,
        state
      }) !== "approved"
    )
      fail(`the scooter's approval gives it no say on chain ${chain.chainId}.`)
    const pending = buildSliceWalletAccountTargetCalls({
      chainId: chain.chainId,
      recoveryMethods: [recovery],
      state,
      target
    })
    // Two uninstalls and seven unused approval keys need a plain operation
    // first; the markers follow only after the next read shows them applied.
    const [plain, ...more] = pending.operations
    if (
      pending.final ||
      plain === undefined ||
      more.length > 0 ||
      plain.length !== 9 ||
      pending.calls.length !== 9 ||
      setNonceKeyOf(plain[5] ?? {}) !== spare.installNonce >> 64n
    )
      fail(
        `chain ${chain.chainId}'s plain removal isn't what its state calls for.`
      )
    const plainBefore = relayed.length
    if ((await send(chain, scooter, plain)).mode !== 0x0c)
      fail("the first plain removal did not install its acting passkey.")
    const plainSeen = relayed
      .slice(plainBefore)
      .find(({ method }) => method === "eth_sendUserOperation")
    if (
      plainSeen === undefined ||
      !plainSeen.accepted ||
      !plainSeen.sponsorable
    )
      fail("the enabling removal was not admitted and sponsorable.")
    await expectMarkers(chain, 0n)
    const built = buildSliceWalletAccountTargetCalls({
      chainId: chain.chainId,
      recoveryMethods: [recovery],
      state: await stateOn(chain),
      target
    })
    const [calls, ...later] = built.operations
    if (
      !built.final ||
      calls === undefined ||
      later.length > 0 ||
      calls.length !== 2 ||
      built.calls.length !== 0
    )
      fail("a later read did not leave the markers alone.")
    const { bundler, deviceAccount } = await scooter.on(chain, {
      approval: scooter.approval
    })
    const prepared = await bundler.prepareUserOperation({ calls: [...calls] })
    const signed = {
      ...prepared,
      signature: await deviceAccount.signUserOperation(prepared)
    }
    const before = relayed.length
    const receipt = await bundler.waitForUserOperationReceipt({
      hash: await bundler.sendUserOperation(signed)
    })
    if (!receipt.success || modeOf(receipt) !== 0x00)
      fail(`the scooter's change didn't run on chain ${chain.chainId}.`)
    const seen = relayed
      .slice(before)
      .find(({ method }) => method === "eth_sendUserOperation")
    if (seen === undefined || !seen.accepted || seen.sponsorable)
      fail(
        `the relay or the sponsorship policy refused a change with the target's markers and an approval's burn on chain ${chain.chainId}.`
      )

    await expectMarkers(chain, 1n)
    const burned = await spare.stateOn(chain)
    if (
      !(await scooter.stateOn(chain)).installed ||
      (await laptop.stateOn(chain)).installed ||
      burned.installNonce !== spare.installNonce + 1n
    )
      fail(`chain ${chain.chainId} isn't in the target's settings.`)
    await expectAction(chain, spare, "approval_spent")
    // The proof, as the registry and a browser keep it: read back from JSON.
    const proof = parseSliceWalletAccountTargetProof(
      JSON.parse(
        JSON.stringify(
          serializeSliceWalletAccountTargetProof(
            buildSliceWalletAccountTargetProof({
              chainId: chain.chainId,
              signer: { ...scooter.credential, kind: "device" },
              userOperation: signed
            })
          )
        )
      )
    )
    const named = readSliceWalletAccountTargetMarkers({
      account,
      callData: proof.userOperation.callData
    })
    if (
      named?.version !== 1 ||
      named.targetKey !== getSliceWalletAccountTargetKey(targetHash)
    )
      fail("the change's calldata doesn't name the target.")
    if (!verifySliceWalletAccountTargetProof({ idOrigin, proof, target }))
      fail(
        `the operation Kernel ran on chain ${chain.chainId} doesn't prove the target.`
      )
    // It proves this target alone, and for the passkey that signed it.
    if (
      verifySliceWalletAccountTargetProof({
        idOrigin,
        proof,
        target: { ...target, removed: [] }
      }) ||
      verifySliceWalletAccountTargetProof({
        idOrigin,
        proof: {
          ...proof,
          signer: { ...proof.signer, publicKey: spare.credential.publicKey }
        },
        target
      })
    )
      fail("the proof serves another target or another passkey.")
    return proof
  }

  // Chain B first: nothing names the target yet, the scooter writes it.
  const proof = await bring(deployedChain)
  // Chain A: the row decides. Its signer, the scooter, has a say there by
  // its approval, which chain A's root signed and nobody used.
  const row = { proof, target }
  stored = row
  const decide = async (chain: Target) =>
    resolveSliceWalletAccountTargetAction({
      acting,
      creationRoot: rootCredential,
      idOrigin,
      row,
      signerApprovals: [scooter.approval],
      state: await stateOn(chain)
    })
  const first = await decide(undeployedChain)
  if (!first.apply)
    fail(`the scooter doesn't apply the target on chain A: ${first.reason}.`)
  // Without its approval, the signer would have no say there.
  const unapproved = resolveSliceWalletAccountTargetAction({
    acting,
    creationRoot: rootCredential,
    idOrigin,
    row,
    state: await stateOn(undeployedChain)
  })
  if (unapproved.apply || unapproved.reason !== "signer_without_authority")
    fail("a target applied on a chain where its signer has no say.")
  await bring(undeployedChain)

  // Both chains hold the target: the rule and the builder leave them alone.
  for (const chain of chains) {
    const decision = await decide(chain)
    if (
      decision.apply ||
      decision.reason !== "not_above_version" ||
      !decision.inLine
    )
      fail(`chain ${chain.chainId} isn't read as in line with the target.`)
    const built = buildSliceWalletAccountTargetCalls({
      chainId: chain.chainId,
      recoveryMethods: [recovery],
      state: await stateOn(chain),
      target
    })
    if (!built.marked || built.operations.length !== 0)
      fail("calls were built for a chain that is in line.")
  }

  // A change at the version the chain already holds: another target under
  // the same version, with a device's install beside its markers.
  const newcomer = await addDevice(0x18)
  const change = (version: number) => [
    {
      data: encodeKernelInstallPackagesCall(newcomer.packages),
      to: account,
      value: 0n
    },
    ...buildSliceWalletAccountTargetMarkerCalls({
      account,
      targetHash: hashSliceWalletAccountTarget({
        ...target,
        removed: [],
        version
      }),
      version
    })
  ]
  for (const chain of chains) {
    const { bundler } = await scooter.on(chain, {
      approval: scooter.approval
    })
    // Its gas, from the same change one version later, which would run: a
    // bundler estimates no operation whose calls revert.
    const gas = await bundler.prepareUserOperation({ calls: change(2) })
    const receipt = await bundler.waitForUserOperationReceipt({
      hash: await bundler.sendUserOperation({
        callGasLimit: gas.callGasLimit,
        calls: change(1),
        preVerificationGas: gas.preVerificationGas,
        verificationGasLimit: gas.verificationGasLimit
      })
    })
    // Included and charged, its nonce spent, and nothing it called ran.
    if (receipt.success)
      fail(`a change at chain ${chain.chainId}'s own version ran.`)
    if ((await newcomer.stateOn(chain)).installed)
      fail(`a stale change installed a device on chain ${chain.chainId}.`)
    await expectMarkers(chain, 1n)
    const other = (
      await readSliceWalletDeviceState({
        account,
        accountTarget: {
          hash: hashSliceWalletAccountTarget({ ...target, removed: [] })
        },
        client: chain.client,
        credential: scooter.credential
      })
    ).accountTarget
    if (other?.holdsTarget !== false || other.version !== 1n)
      fail(`chain ${chain.chainId} took a second target at version 1.`)
  }
  console.log(
    "✓ each chain removed the installed device and burned all seven unused approval keys in a plain enabling operation, then a later read permitted the target's markers; both operations were admitted, only the enabling one was sponsorable, and the final operation proved the target; both marker reads agree and a change at the held version changed nothing"
  )
}

// 6. Replayable changes through the target.
{
  const recovery = { permissionId: recoveryPermissionId, recoveryGuardians }
  /** What the account is created with: how a reader knows its first root. */
  const created = { recovery, root: rootCredential }
  // One set of gas fields for every replayable operation here, within both
  // chains' envelopes: whoever sends it pays the chain, not a bundler.
  const gas = {
    callGasLimit: 1_500_000n,
    maxFeePerGas: 2_000_000_000n,
    maxPriorityFeePerGas: 1_000_000_000n,
    preVerificationGas: 300_000n,
    verificationGasLimit: 2_000_000n
  }
  type Signer = {
    approvals: SliceWalletDeviceApproval[]
    credential: { credentialIdHash: Hex; publicKey: Hex }
    key: Passkey
    kind: "device" | "root"
  }
  const main: Signer = {
    approvals: [],
    credential: rootCredential,
    key: rootKey,
    kind: "root"
  }
  const signerOf = (device: Device): Signer => ({
    approvals: [device.approval],
    credential: device.credential,
    key: device.key,
    kind: "device"
  })
  /** The EntryPoint key a passkey signs its replayable changes on. */
  const keyOf = (signer: Signer) =>
    getSliceWalletRotationNonceKey(
      signer.kind === "root"
        ? { kind: "root" }
        : {
            kind: "permission",
            permissionId: getSliceWalletDevicePermissionData(signer.credential)
              .id
          }
    )

  /** One read of a chain: what the target touches and what `passkeys` hold. */
  const stateOn = (
    chain: Target,
    target: SliceWalletAccountTarget,
    passkeys: Pick<Signer, "approvals" | "credential">[] = []
  ) =>
    readSliceWalletAccountState({
      account,
      chainId: chain.chainId,
      client: chain.client,
      scope: getSliceWalletAccountTargetScope({
        passkeys: passkeys.map(({ approvals, credential }) => ({
          approvals,
          credential
        })),
        recoveryMethods: [recovery],
        target
      })
    })
  /**
   * Where a chain stands against a target: what its markers say, and
   * whether its state shows every field applied. Only the state says the
   * chain is in line.
   */
  const standingOn = async (
    chain: Target,
    target: SliceWalletAccountTarget
  ) => {
    const state = await stateOn(chain, target)
    const markers = getSliceWalletAccountTargetMarkers({
      state,
      targetHash: hashSliceWalletAccountTarget(target)
    })
    if (markers.floor !== 0n)
      fail(`chain ${chain.chainId}'s install-nonce floor was raised.`)
    return {
      inLine: holdsSliceWalletAccountTarget({
        creation: created,
        recoveryMethods: [recovery],
        state,
        target
      }),
      marked: markers.holdsTarget === true,
      version: Number(markers.version)
    }
  }
  const expectStanding = async (
    chain: Target,
    target: SliceWalletAccountTarget,
    expected: Awaited<ReturnType<typeof standingOn>>
  ) => {
    const got = await standingOn(chain, target)
    if (
      got.inLine !== expected.inLine ||
      got.marked !== expected.marked ||
      got.version !== expected.version
    )
      fail(
        `chain ${chain.chainId} stands at ${JSON.stringify(got)} against version ${target.version}, not ${JSON.stringify(expected)}.`
      )
  }
  /** Marked with the target, and every field of it applied. */
  const expectHolds = (chain: Target, target: SliceWalletAccountTarget) =>
    expectStanding(chain, target, {
      inLine: true,
      marked: true,
      version: target.version
    })

  /**
   * The next target: the row's with `change`, and the removed passkeys the
   * home chains still need, which each chain's state says.
   */
  const nextTarget = async (
    row: SliceWalletAccountTargetRow,
    change: {
      recovery?: null
      removed?: Device[]
      root?: Signer["credential"]
    }
  ) => {
    const version = row.target.version + 1
    const listed = parseSliceWalletAccountTarget({
      ...row.target,
      removed: [
        ...row.target.removed,
        ...(change.removed ?? []).map(({ credential }) => ({
          credentialIdHash: credential.credentialIdHash,
          version
        }))
      ],
      version
    })
    const kept = selectSliceWalletAccountTargetRemoved({
      chains: await Promise.all(
        chains.map(async (chain) => ({
          chainId: chain.chainId,
          state: await stateOn(chain, listed)
        }))
      ),
      removed: listed.removed
    })
    if ("heldBy" in kept) return fail("the removed list is full.")
    return parseSliceWalletAccountTarget({
      ...listed,
      ...(change.recovery === null ? { recovery: null } : {}),
      // A new main passkey takes a new salt; the same one keeps its own.
      ...(change.root === undefined
        ? {}
        : { root: change.root, rootSalt: createSliceWalletRootSalt() }),
      removed: kept.removed
    })
  }

  /**
   * One chain's part of a change `signer` sends: what that chain's own
   * state calls for, as the builder answers it, and the signer's next nonce
   * there on its replayable key.
   */
  const planOn = async (
    chain: Target,
    target: SliceWalletAccountTarget,
    signer: Signer,
    own: SliceWalletAccountTargetCall[] = []
  ) => {
    const state = await stateOn(chain, target, [signer])
    const built = buildSliceWalletAccountTargetCalls({
      acting: signer.credential,
      chainId: chain.chainId,
      creation: created,
      own,
      recoveryMethods: [recovery],
      state,
      target
    })
    const [calls = [], ...more] = built.operations
    if (more.length > 0 || !built.final)
      return fail(`chain ${chain.chainId}'s change takes more than a batch.`)
    const key = keyOf(signer)
    const sequence = state.nonces.get(key)
    if (sequence === undefined) return fail("a signer's key wasn't read.")
    const nonce = (key << 64n) | sequence
    return {
      built,
      // Empty where the chain needs nothing sent.
      callData:
        calls.length === 0
          ? null
          : encodeSliceWalletChangeCallData({ calls, nonce }),
      calls,
      chain,
      nonce,
      // Without the passkey's own calls and the two markers.
      steps: built.calls.length
    }
  }
  type Plan = Awaited<ReturnType<typeof planOn>>
  /** Whether a batch ends with the target's two markers. */
  const endsWithMarkers = ({ built, calls }: Plan) =>
    calls.length >= 2 &&
    calls.at(-2)?.data === built.markers[0].data &&
    calls.at(-1)?.data === built.markers[1].data

  let prompts = 0
  /** The configuration each root signature was made under, for its proof. */
  const rootConfigurationOfSignature = new Map<Hex, Hex>()
  /**
   * A passkey's one signature of a replayable operation's hash, as Kernel
   * reads it: a device's assertion, or the root's packed approval under the
   * root configuration `chain` holds.
   */
  const signatureOf = async (signer: Signer, hash: Hex, chain?: Target) => {
    prompts += 1
    if (signer.kind === "root") {
      if (chain === undefined) return fail("a root signature needs its chain.")
      const { configuration } = await getSliceWalletRoot({
        account,
        chainId: chain.chainId,
        client: chain.client
      })
      const signedUnder = toSliceWalletRootConfiguration({
        publicKey: signer.credential.publicKey,
        read: configuration
      })
      const signature = await rootApprovalOf(
        signer.key,
        getSliceWalletRootOperationApprovalHash({
          chainId: chain.chainId,
          configuration: signedUnder,
          replayable: true,
          userOperationHash: hash,
          validator: sliceWalletKernelAddresses.weightedValidator
        })
      )
      rootConfigurationOfSignature.set(signature, signedUnder)
      return signature
    }
    return encodeKernelPermissionSignature({
      policySignatures: ["0x"],
      signerSignature: await assertionOf(signer.key, hash)
    })
  }
  /**
   * A chain's operation as the app prepares and signs one: the SDK's
   * preparer, for that chain's gas group.
   */
  const signFor = async (
    signer: Signer,
    plan: Pick<Plan, "calls" | "chain" | "nonce">
  ): Promise<SliceWalletReplayableUserOperation> => {
    const [group, ...others] = await prepareSliceWalletAccountChange({
      account,
      calls: plan.calls,
      chainIds: [plan.chain.chainId],
      estimateGas: async () => gas,
      nonce: plan.nonce
    })
    if (group === undefined || others.length > 0)
      return fail("one chain is one gas group.")
    return {
      ...group.userOperation,
      signature: await signatureOf(signer, group.hash, plan.chain)
    }
  }
  /**
   * Sends a signed replayable operation on a chain as anyone may: `handleOps`
   * from an account that holds none of the account's keys. Whether the
   * P-256 precompile checks the passkey is the chain's, outside the hash.
   */
  const sendOn = (
    chain: Target,
    userOperation: SliceWalletReplayableUserOperation,
    payer = broadcaster
  ) =>
    createSliceWalletEoaRotationPayer({
      account,
      chainId: chain.chainId,
      client: chain.client,
      walletClient: chain.walletOf(payer)
    }).submit({
      ...userOperation,
      signature: adaptSliceWalletReplayableSignature({
        chainId: chain.chainId,
        signature: userOperation.signature
      })
    })
  const ranOn = async (
    chain: Target,
    userOperation: SliceWalletReplayableUserOperation
  ) => {
    if (!(await sendOn(chain, userOperation)).success)
      fail(`a change's calls reverted on chain ${chain.chainId}.`)
  }

  /** Send oversized changes as plain batches before preparing their markers. */
  const applyPlainSteps = async (
    chain: Target,
    target: SliceWalletAccountTarget,
    signer: Signer
  ) => {
    const state = await stateOn(chain, target, [signer])
    const built = buildSliceWalletAccountTargetCalls({
      acting: signer.credential,
      chainId: chain.chainId,
      creation: created,
      recoveryMethods: [recovery],
      state,
      target
    })
    if (
      built.final ||
      built.calls.length !== 12 ||
      built.operations.length !== 2 ||
      built.operations[0]?.length !== 9 ||
      built.operations[1]?.length !== 3
    )
      fail("the oversized removal was not split into plain batches.")
    for (const calls of built.operations) {
      if (
        calls.some((call) =>
          built.markers.some((marker) => marker.data === call.data)
        )
      )
        fail("a plain removal batch contained a target marker.")
      const sequence = (await stateOn(chain, target, [signer])).nonces.get(
        keyOf(signer)
      )
      if (sequence === undefined) return fail("a signer's key wasn't read.")
      await ranOn(
        chain,
        await signFor(signer, {
          calls,
          chain,
          nonce: (keyOf(signer) << 64n) | sequence
        })
      )
    }
    if ((await standingOn(chain, target)).marked)
      fail("plain removal steps wrote the target's markers.")
  }

  /** The row a change writes: its target, and one signed operation of it. */
  const rowOf = (
    signer: Signer,
    target: SliceWalletAccountTarget,
    userOperation: Parameters<
      typeof buildSliceWalletAccountTargetProof
    >[0]["userOperation"],
    chainId: number | null = null
  ): SliceWalletAccountTargetRow => {
    // As the registry and a browser keep it: read back from JSON.
    const proof = parseSliceWalletAccountTargetProof(
      JSON.parse(
        JSON.stringify(
          serializeSliceWalletAccountTargetProof(
            buildSliceWalletAccountTargetProof({
              chainId,
              signer:
                signer.kind === "root"
                  ? {
                      ...signer.credential,
                      configuration:
                        rootConfigurationOfSignature.get(
                          userOperation.signature
                        ) ?? fail("a root row's signature wasn't made here."),
                      kind: "root"
                    }
                  : { ...signer.credential, kind: "device" },
              userOperation
            })
          )
        )
      )
    )
    if (!verifySliceWalletAccountTargetProof({ idOrigin, proof, target }))
      fail(`version ${target.version}'s operation doesn't prove its target.`)
    return { proof, target }
  }
  /** What the rule answers a passkey about to act on a chain. */
  const decide = async (
    chain: Target,
    row: SliceWalletAccountTargetRow,
    acting: Signer,
    signerApprovals: SliceWalletDeviceApproval[] = []
  ) => {
    const action = resolveSliceWalletAccountTargetAction({
      acting,
      creation: created,
      creationRoot: rootCredential,
      idOrigin,
      recoveryMethods: [recovery],
      row,
      signerApprovals,
      state: await stateOn(chain, row.target, [
        acting,
        { approvals: signerApprovals, credential: row.proof.signer }
      ])
    })
    if (action.apply) return action.marked ? "apply, marked" : "apply"
    return action.reason === "not_above_version"
      ? action.inLine
        ? "in line"
        : "stale"
      : action.reason
  }
  const expectDecision = async (
    expected: string,
    ...asked: Parameters<typeof decide>
  ) => {
    const got = await decide(...asked)
    if (got !== expected)
      fail(
        `the rule says "${got}" on chain ${asked[0].chainId} for version ${asked[1].target.version}, not "${expected}".`
      )
  }
  const installed = async (chain: Target, device: Device) =>
    (await device.stateOn(chain)).installed
  const asPhone = signerOf(phone)

  const first = stored ?? fail("the account has no first target.")

  // 6.1 The main passkey removes the tablet. Chain A holds it since its
  // first operation there; on chain B its approval was burned unused.
  await expectAction(undeployedChain, tablet, "enable")
  if ((await send(undeployedChain, tablet)).mode !== 0x0c)
    fail("the tablet's first operation on chain A wasn't an enabling one.")
  const second = await nextTarget(first, { removed: [tablet] })
  // Neither chain holds anything of the first target's two removals: they
  // are listed no longer.
  if (second.removed.length !== 1) fail("the removed list kept an old entry.")
  const [onA, onB] = [
    await planOn(undeployedChain, second, main),
    await planOn(deployedChain, second, main)
  ]
  // Both chains burn the three still-unused keys; chain A also uninstalls it.
  if (onA.steps !== 5 || onB.steps !== 3 || onA.nonce !== onB.nonce)
    fail("the two chains' parts of the removal aren't what their states say.")
  if (onA.callData === onB.callData)
    fail("two chains in different states were given the same calls.")
  const signedSecond = {
    a: await signFor(main, onA),
    b: await signFor(main, onB)
  }
  // Their calls differ, so their hashes do: one signature can't serve both.
  if (
    prompts !== 2 ||
    getSliceWalletReplayableOperationHash(signedSecond.a) ===
      getSliceWalletReplayableOperationHash(signedSecond.b)
  )
    fail("one signature covered two chains' different calls.")
  // The row is written before anything is sent. Either operation proves the
  // target, and neither proves the one before it.
  const secondRow = rowOf(main, second, signedSecond.a)
  rowOf(main, second, signedSecond.b)
  if (
    verifySliceWalletAccountTargetProof({
      idOrigin,
      proof: secondRow.proof,
      target: first.target
    })
  )
    fail("a change's operation proves the target before it.")
  for (const chain of chains)
    await expectDecision("apply", chain, secondRow, asPhone)
  await ranOn(undeployedChain, signedSecond.a)
  await ranOn(deployedChain, signedSecond.b)
  for (const chain of chains) {
    await expectHolds(chain, second)
    await expectDecision("in line", chain, secondRow, asPhone)
    if (await installed(chain, tablet))
      fail(`chain ${chain.chainId} still holds the tablet.`)
  }
  console.log(
    "✓ the main passkey's replayable change set a target on two chains in different states: each chain's calls came from its own state, so it took two operations and two signatures, sent by an account with none of the account's keys; each chain's markers and state read back in line, and either signed operation proves the target with no chain read"
  )

  // 6.2 The scooter, a device both chains hold, removes the watch, which
  // both hold too: an uninstall and three burns at the same nonce, one cohort.
  const third = await nextTarget(secondRow, { removed: [watch] })
  const scooterSigner = signerOf(scooter)
  const [cohort, other] = [
    await planOn(undeployedChain, third, scooterSigner),
    await planOn(deployedChain, third, scooterSigner)
  ]
  if (
    cohort.callData === null ||
    cohort.steps !== 5 ||
    cohort.callData !== other.callData ||
    cohort.nonce !== other.nonce
  )
    fail("two chains in the same state weren't given the same calls.")
  // The SDK's preparer signs nothing for a development chain and a
  // production one together, and this run's chains are one of each.
  const together = await prepareSliceWalletAccountChange({
    account,
    calls: cohort.calls,
    chainIds: chains.map(({ chainId }) => chainId),
    estimateGas: async () => gas,
    nonce: cohort.nonce
  }).then(
    () => null,
    (error: Error) => error.message
  )
  if (together === null || !together.includes("development and production"))
    fail(`the preparer grouped a development chain with chain 10: ${together}`)
  // So the operation is put together here: Kernel's hash names no chain.
  const unsigned = {
    ...gas,
    callData: cohort.callData ?? "0x",
    nonce: cohort.nonce,
    sender: account,
    signature: "0x"
  } satisfies SliceWalletReplayableUserOperation
  const before = prompts
  const signedThird = {
    ...unsigned,
    signature: await signatureOf(
      scooterSigner,
      getSliceWalletReplayableOperationHash(unsigned)
    )
  }
  const thirdRow = rowOf(scooterSigner, third, signedThird)
  for (const chain of chains) {
    await expectDecision("apply", chain, thirdRow, asPhone, [scooter.approval])
    await ranOn(chain, signedThird)
    await expectHolds(chain, third)
    if (await installed(chain, watch))
      fail(`chain ${chain.chainId} still holds the watch.`)
  }
  if (prompts !== before + 1) fail("the device signed more than once.")
  console.log(
    "✓ a device's replayable change set the next target on both chains with one signature: their states called for the same calls at the same nonce, and the signed operation proves the target as a device's"
  )

  // 6.3 A removed passkey on a chain its removal missed. The main passkey
  // removes the drone, which both chains hold, and only chain A is reached.
  const drone = await addDevice(0x1a)
  for (const chain of chains) await send(chain, drone)
  const fourth = await nextTarget(thirdRow, { removed: [drone] })
  const signedFourth = await signFor(
    main,
    await planOn(undeployedChain, fourth, main)
  )
  const fourthRow = rowOf(main, fourth, signedFourth)
  await ranOn(undeployedChain, signedFourth)
  await expectHolds(undeployedChain, fourth)
  await expectStanding(deployedChain, fourth, {
    inLine: false,
    marked: false,
    version: 3
  })
  if (
    (await installed(undeployedChain, drone)) ||
    !(await installed(deployedChain, drone))
  )
    fail("the drone isn't removed on chain A alone.")
  // The next honest use of chain B would bring it to the fourth target.
  await expectDecision("apply", deployedChain, fourthRow, asPhone)
  // Chain B still answers to the drone, which signs a target of its own
  // there: the fourth without its removal. The registry refuses a removed
  // signer; this is the row one that colluded with it would serve.
  const fifth = parseSliceWalletAccountTarget({
    ...fourth,
    removed: fourth.removed.filter(
      ({ credentialIdHash }) =>
        credentialIdHash !== drone.credential.credentialIdHash
    ),
    version: 5
  })
  const droneSigner = signerOf(drone)
  const fifthRow = await (async () => {
    const own = await planOn(deployedChain, fifth, droneSigner)
    if (own.calls.length !== 2 || !endsWithMarkers(own))
      return fail("the drone's target takes more than its markers.")
    const { bundler, deviceAccount } = await drone.on(deployedChain, {})
    const prepared = await bundler.prepareUserOperation({
      calls: [...own.calls]
    })
    const signed = {
      ...prepared,
      signature: await deviceAccount.signUserOperation(prepared)
    }
    const receipt = await bundler.waitForUserOperationReceipt({
      hash: await bundler.sendUserOperation(signed)
    })
    if (!receipt.success) fail("the drone's own target didn't run on chain B.")
    return rowOf(droneSigner, fifth, signed, deployedChain.chainId)
  })()
  await expectHolds(deployedChain, fifth)
  // An honest device takes the row to no chain where its signer has no say:
  // chain A no longer holds the drone, and its approval is spent there.
  for (const device of [phone, scooter])
    await expectDecision(
      "signer_without_authority",
      undeployedChain,
      fifthRow,
      signerOf(device),
      [drone.approval]
    )
  await expectDecision("in line", deployedChain, fifthRow, asPhone, [
    drone.approval
  ])
  await expectHolds(undeployedChain, fourth)
  console.log(
    "✓ a removed passkey a chain still held signed a target of its own there, and the rule gave it to no device on the chain that had removed it: its signer has no say there"
  )

  // 6.4 A chain two targets behind. The main passkey removes the drone
  // again, a passkey nobody used, and the account's recovery, and again only
  // one chain is reached: chain B, which the drone's target left at 5.
  const unused = await addDevice(0x1b)
  const sixth = await nextTarget(fifthRow, {
    recovery: null,
    removed: [drone, unused]
  })
  // Chain B still holds the drone, and both chains the unused approval.
  if (sixth.removed.length !== 2 || sixth.recovery !== null)
    fail("the sixth target isn't the change the main passkey made.")
  await applyPlainSteps(deployedChain, sixth, main)
  const sixthOnB = await planOn(deployedChain, sixth, main)
  // The plain batches applied every change; the next read permits the markers.
  if (sixthOnB.steps !== 0 || sixthOnB.calls.length !== 2)
    fail("chain B's final part is not the markers alone.")
  const signedSixth = await signFor(main, sixthOnB)
  const sixthRow = rowOf(main, sixth, signedSixth)
  await ranOn(deployedChain, signedSixth)
  await expectHolds(deployedChain, sixth)
  const holdsRecovery = async (chain: Target) =>
    (await stateOn(chain, sixth)).permissions.get(
      recoveryPermissionId.toLowerCase()
    )?.installed
  if (
    (await installed(deployedChain, drone)) ||
    (await holdsRecovery(deployedChain))
  )
    fail("chain B isn't in the sixth target's settings.")
  await expectAction(deployedChain, unused, "approval_spent")
  // Chain A never took the fifth and has not seen the sixth.
  await expectStanding(undeployedChain, sixth, {
    inLine: false,
    marked: false,
    version: 4
  })
  if ((await standingOn(undeployedChain, fifth)).marked)
    fail("chain A is marked with a target it never took.")
  // The phone acts there for a reason of its own: it adds a passkey. The
  // rule says apply, and what chain A lacks rides in that one operation.
  await expectDecision("apply", undeployedChain, sixthRow, asPhone)
  const guest = await addDevice(0x1c)
  const folded = await planOn(undeployedChain, sixth, asPhone, [
    {
      data: encodeKernelInstallPackagesCall(guest.packages),
      to: account,
      value: 0n
    }
  ])
  // Four unused keys, recovery's three uninstall calls, the phone's own
  // call and the markers: exactly ten calls. Chain A removed the drone already.
  if (
    folded.steps !== 7 ||
    folded.calls.length !== 10 ||
    !endsWithMarkers(folded)
  )
    fail("chain A's part isn't the difference between it and the target.")
  const sent = relayed.length
  if ((await send(undeployedChain, phone, folded.calls)).mode !== 0x00)
    fail("the phone's operation on chain A wasn't a plain one.")
  if (
    relayed
      .slice(sent)
      .filter(({ method }) => method === "eth_sendUserOperation").length !== 1
  )
    fail("bringing chain A to the target took more than one operation.")
  await expectHolds(undeployedChain, sixth)
  // The target it skipped left no mark of its own there.
  if ((await standingOn(undeployedChain, fifth)).marked)
    fail("chain A is marked with a target it never took.")
  if (
    !(await installed(undeployedChain, guest)) ||
    (await holdsRecovery(undeployedChain))
  )
    fail("chain A isn't in the sixth target's settings.")
  await expectAction(undeployedChain, unused, "approval_spent")
  console.log(
    "✓ a chain two targets behind was brought to the latest by the next device that acted there: the rule said apply, and the calls rode in the device's own operation, one signature; the target it had skipped left no mark"
  )

  // 6.5 An older target under a new signature. Both chains hold the sixth:
  // the rule and the builder leave them alone, and an operation that names
  // the third all the same is included and changes nothing.
  const late = await addDevice(0x1d)
  for (const chain of chains) {
    await expectDecision("in line", chain, sixthRow, asPhone)
    await expectDecision("stale", chain, thirdRow, asPhone, [scooter.approval])
    const nothing = await planOn(chain, sixth, main)
    if (nothing.calls.length !== 0 || !nothing.built.marked)
      fail("calls were built for a chain that is in line.")
    const stale = await signFor(main, {
      calls: [
        {
          data: encodeKernelInstallPackagesCall(late.packages),
          to: account,
          value: 0n
        },
        ...buildSliceWalletAccountTargetMarkerCalls({
          account,
          targetHash: hashSliceWalletAccountTarget(third),
          version: third.version
        })
      ],
      chain,
      nonce: nothing.nonce
    })
    // Included and charged, its nonce spent, and nothing it called ran.
    if ((await sendOn(chain, stale)).success)
      fail(`an older target's change ran on chain ${chain.chainId}.`)
    if (await installed(chain, late))
      fail(`a stale change installed a passkey on chain ${chain.chainId}.`)
    await expectHolds(chain, sixth)
  }
  console.log(
    "✓ a replayable change that named an older target was included on each chain and changed nothing: Kernel reverted its batch at the version marker"
  )

  // The sixth change took two extra plain batches on chain B. Advance
  // chain A's replay key with two no-op operations so this next case can
  // deliberately replay the same signed nonce across different chain states.
  const [alignOnA, alignOnB] = [
    await planOn(undeployedChain, sixth, main),
    await planOn(deployedChain, sixth, main)
  ]
  if (alignOnB.nonce - alignOnA.nonce !== 2n)
    fail(
      `the split change should leave two extra root operations on chain B, got ${alignOnB.nonce - alignOnA.nonce}.`
    )
  for (let step = 0; step < 2; step++)
    await ranOn(
      undeployedChain,
      await signFor(main, {
        calls: [{ data: "0x", to: recipient, value: 0n }],
        chain: undeployedChain,
        nonce: alignOnA.nonce + BigInt(step)
      })
    )
  for (const chain of chains) await expectHolds(chain, sixth)

  // 6.6 A replayable operation is every chain's, and a chain's markers say
  // only that some batch naming the target ran there. The main passkey
  // removes the kite, which chain A holds; on chain B its approval was
  // burned unused, so chain B needs three burns and the markers.
  const kite = await addDevice(0x1e)
  await send(undeployedChain, kite)
  await send(
    deployedChain,
    phone,
    buildSliceWalletDeviceApprovalBurnCalls({
      account,
      state: await kite.stateOn(deployedChain)
    })
  )
  const seventh = await nextTarget(sixthRow, { removed: [kite] })
  const [kiteOnA, kiteOnB] = [
    await planOn(undeployedChain, seventh, main),
    await planOn(deployedChain, seventh, main)
  ]
  if (
    kiteOnA.steps !== 5 ||
    kiteOnB.steps !== 3 ||
    kiteOnA.nonce !== kiteOnB.nonce
  )
    fail(
      `the kite's removal needs five/three steps at one nonce; got ${kiteOnA.steps}/${kiteOnB.steps} steps, nonces ${kiteOnA.nonce}/${kiteOnB.nonce}.`
    )
  const signedSeventh = {
    a: await signFor(main, kiteOnA),
    b: await signFor(main, kiteOnB)
  }
  const seventhRow = rowOf(main, seventh, signedSeventh.b)
  await ranOn(deployedChain, signedSeventh.b)
  await expectHolds(deployedChain, seventh)
  // Chain B's operation is public now. A stranger sends it to chain A
  // before chain A's own: the signature is good there, at the same nonce.
  if (!(await sendOn(undeployedChain, signedSeventh.b, stranger)).success)
    fail("chain B's operation didn't run on chain A.")
  // Chain A is marked with the target and still holds the kite: the read
  // says it is not in line, whatever its markers say.
  await expectStanding(undeployedChain, seventh, {
    inLine: false,
    marked: true,
    version: 7
  })
  if (!(await installed(undeployedChain, kite)))
    fail("chain A no longer holds the kite.")
  // Its own operation, signed at the nonce the other one spent, never runs.
  const dead = await sendOn(undeployedChain, signedSeventh.a).then(
    () => null,
    (error: Error) => error.message
  )
  if (dead === null) fail("chain A's own operation ran after all.")
  // The rule still says apply, and the builder gives what is missing with
  // no markers: set again, they would revert the batch.
  await expectDecision("apply, marked", undeployedChain, seventhRow, asPhone)
  await expectDecision("apply, marked", undeployedChain, seventhRow, main)
  const repair = await planOn(undeployedChain, seventh, main)
  if (
    !repair.built.marked ||
    repair.calls.length !== 2 ||
    repair.steps !== 2 ||
    endsWithMarkers(repair) ||
    repair.calls.some(({ data }) =>
      repair.built.markers.some((marker) => marker.data === data)
    )
  )
    fail("the repair isn't the kite's uninstall alone, with no markers.")
  // One more signature, for chain A alone.
  const beforeRepair = prompts
  await ranOn(undeployedChain, await signFor(main, repair))
  if (prompts !== beforeRepair + 1) fail("the repair took more than a prompt.")
  for (const chain of chains) {
    await expectHolds(chain, seventh)
    await expectDecision("in line", chain, seventhRow, asPhone)
    if (await installed(chain, kite))
      fail(`chain ${chain.chainId} still holds the kite.`)
    if ((await planOn(chain, seventh, main)).calls.length !== 0)
      fail(`chain ${chain.chainId} is in line and was given calls.`)
  }
  console.log(
    "✓ a stranger sent the batch built for a chain that needed three approval burns and the target's markers to a chain that still held the removed passkey: that chain was marked with the target and read as not in line, its own operation at that nonce was dead, the rule said apply and the builder gave the uninstall with no markers; one more signature removed the passkey, and the chain then read in line and was given nothing more"
  )

  // 6.7 A device makes itself the main passkey, and a removal a chain's
  // markers say it took. The scooter removes the gull as the main passkey
  // removed the kite, and the same stranger marks chain A with that target:
  // chain A stands at version 8, the entry's own, and still holds the gull.
  const gull = await addDevice(0x20)
  await send(undeployedChain, gull)
  await send(
    deployedChain,
    phone,
    buildSliceWalletDeviceApprovalBurnCalls({
      account,
      state: await gull.stateOn(deployedChain)
    })
  )
  const eighth = await nextTarget(seventhRow, { removed: [gull] })
  const [gullOnA, gullOnB] = [
    await planOn(undeployedChain, eighth, scooterSigner),
    await planOn(deployedChain, eighth, scooterSigner)
  ]
  if (
    gullOnA.steps !== 5 ||
    gullOnB.steps !== 3 ||
    gullOnA.nonce !== gullOnB.nonce
  )
    fail(
      `the gull's removal needs five/three steps at one nonce; got ${gullOnA.steps}/${gullOnB.steps} steps, nonces ${gullOnA.nonce}/${gullOnB.nonce}.`
    )
  const signedEighth = await signFor(scooterSigner, gullOnB)
  const eighthRow = rowOf(scooterSigner, eighth, signedEighth)
  await ranOn(deployedChain, signedEighth)
  await expectHolds(deployedChain, eighth)
  if (!(await sendOn(undeployedChain, signedEighth, stranger)).success)
    fail("chain B's operation didn't run on chain A.")
  await expectStanding(undeployedChain, eighth, {
    inLine: false,
    marked: true,
    version: 8
  })
  // The scooter names itself the main passkey. The gull stays listed: chain
  // A's state still holds it, whatever version chain A is marked with.
  const ninth = await nextTarget(eighthRow, { root: scooter.credential })
  if (
    ninth.removed.length !== 1 ||
    ninth.removed[0]?.version !== 8 ||
    ninth.root.publicKey !== scooter.credential.publicKey.toLowerCase()
  )
    fail("the ninth target isn't the scooter's promotion with the gull.")
  // Chain B, from the scooter itself: the root's replacement, its device
  // permission's uninstall and the markers, all in one operation.
  const promotion = await planOn(deployedChain, ninth, scooterSigner)
  if (
    promotion.steps !== 4 ||
    promotion.built.rootLeft ||
    !endsWithMarkers(promotion)
  )
    fail("the scooter's promotion on chain B isn't what its state says.")
  const signedNinth = await signFor(scooterSigner, promotion)
  const ninthRow = rowOf(scooterSigner, ninth, signedNinth)
  await ranOn(deployedChain, signedNinth)
  await expectHolds(deployedChain, ninth)
  // Chain A, from the phone: a device there, while the chain's root is the
  // one the account was created with. It applies the gull's removal, which
  // the state calls for on a chain marked at the entry's version, with the
  // markers, and leaves the root to the scooter.
  await expectDecision("apply", undeployedChain, ninthRow, asPhone, [
    scooter.approval
  ])
  const others = await planOn(undeployedChain, ninth, asPhone)
  if (
    !others.built.rootLeft ||
    others.built.marked ||
    others.steps !== 2 ||
    !endsWithMarkers(others)
  )
    fail("the phone's part on chain A isn't the gull's uninstall and markers.")
  if ((await send(undeployedChain, phone, others.calls)).mode !== 0x00)
    fail("the phone's operation on chain A wasn't a plain one.")
  if (await installed(undeployedChain, gull))
    fail("chain A still holds the gull.")
  // Marked with the ninth target and behind on its root alone: a device
  // has nothing more to send there.
  await expectStanding(undeployedChain, ninth, {
    inLine: false,
    marked: true,
    version: 9
  })
  await expectDecision("apply, marked", undeployedChain, ninthRow, asPhone, [
    scooter.approval
  ])
  const nothingLeft = await planOn(undeployedChain, ninth, asPhone)
  if (nothingLeft.calls.length !== 0 || !nothingLeft.built.rootLeft)
    fail("a device was given calls for a chain behind on its root alone.")
  // The scooter, the target's root, sets the root there with no markers.
  await expectDecision(
    "apply, marked",
    undeployedChain,
    ninthRow,
    scooterSigner,
    [scooter.approval]
  )
  const rootStep = await planOn(undeployedChain, ninth, scooterSigner)
  if (
    !rootStep.built.marked ||
    rootStep.built.rootLeft ||
    rootStep.steps !== 4 ||
    rootStep.calls.length !== 4 ||
    endsWithMarkers(rootStep)
  )
    fail("the scooter's part on chain A isn't the root step alone.")
  if ((await send(undeployedChain, scooter, rootStep.calls)).mode !== 0x00)
    fail("the scooter's operation on chain A wasn't a plain one.")
  for (const chain of chains) {
    await expectHolds(chain, ninth)
    await expectDecision("in line", chain, ninthRow, asPhone)
    const { root } = await stateOn(chain, ninth)
    if (
      !isSliceWalletRootOwner({
        owner: root.owner,
        publicKey: scooter.credential.publicKey
      })
    )
      fail(`chain ${chain.chainId}'s root is not the scooter's passkey.`)
    // A later guardian recovery must leave the replaced main passkey
    // with no device authority to fall back to.
    if (await installed(chain, scooter))
      fail(
        `chain ${chain.chainId} retained the main passkey's device permission.`
      )
  }
  console.log(
    "✓ a device made itself the main passkey: on the chain it reached itself its one operation replaced the root and uninstalled its device permission; on the other a device applied the rest with the markers and left the root (a removal the chain's state called for though its markers stood at the entry's version), was then given nothing more, and the new main passkey set the root and uninstalled its device permission there with no markers; both chains read in line and hold no device permission for their main passkey"
  )
}

console.log(
  JSON.stringify(
    {
      account,
      chains: chains.map(({ chainId }) => chainId),
      devices: [phone, tablet, laptop, watch, scooter].map(
        ({ permission }) => permission.id
      ),
      relayed: relayed.length
    },
    null,
    2
  )
)
