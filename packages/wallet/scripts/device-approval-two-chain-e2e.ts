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
 *    account the approval. On chain A that goes through Slice's bootstrap
 *    factory, compressed, after the account's creation; on chain B, whose
 *    manifest names no bootstrap factory, to the account itself, which has
 *    code there. viem's `verifyHash`, which the Slice API calls, accepts
 *    both with nothing sent, and a verifier reads the phone's passkey from
 *    the bytes alone (`parseSliceWalletAccountSignature`). The proofs keep
 *    verifying once the phone is installed; the tablet's is refused where
 *    its approval was burned, and its account signs none there.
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
 *    two passkeys, the laptop (installed on both chains) and a spare (never
 *    used), and writes the account's first target. On each chain its first
 *    operation installs it and carries the change, built from that chain's
 *    own state: the laptop's uninstall, the burn of the spare's approval key
 *    and the target's two markers. The relay admits it and the sponsorship
 *    policy takes it. The operation the scooter signed on chain B is the
 *    target's proof: it verifies with no chain read, and is what lets the
 *    scooter apply the target on chain A. Each chain's markers are read back
 *    with the device's state read and with the account's. A change at the
 *    version a chain already holds is then included there and changes
 *    nothing: Kernel reverts its whole batch.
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
  resolveSliceWalletAccountTargetAction
} from "../src/accountTarget"
import {
  createSliceWalletDeviceKernelAccount,
  SliceWalletDeviceUnavailableError
} from "../src/deviceAccount"
import {
  buildSliceWalletDeviceApprovalBurnCalls,
  buildSliceWalletDeviceApprovalTypedData,
  isSliceWalletDeviceApprovalSpentRejection,
  parseSliceWalletDeviceApproval,
  readSliceWalletDeviceState,
  resolveSliceWalletDeviceAction,
  serializeSliceWalletDeviceApproval,
  verifySliceWalletDeviceApproval
} from "../src/deviceApproval"
import { buildSliceWalletDeviceSignInProof } from "../src/deviceSignInProof"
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
import { createSliceWalletRegisteredKernelAccount } from "../src/rootValidator"
import { getSliceWalletAccountCreation } from "../src/rotation/creation"
import { readSliceWalletAccountState } from "../src/rotation/state"
import type { SliceWalletDeviceApproval } from "../src/types/device"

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

// The account: created with a main passkey and a recovery key.
const rootKey = await generateSliceWalletP256KeyPair()
const rootCredential = {
  credentialIdHash: `0x${"a5".repeat(32)}`,
  publicKey: rootKey.publicKeyHex
} as const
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
  const signed: SliceWalletDeviceApproval = {
    index: 0,
    root: rootCredential,
    signature: await assertionOf(rootKey, hashTypedData(typedData))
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
// chain it seeds. Local development's manifest names it; chain 10's doesn't,
// so the SDK neither names it in a proof nor builds one through it there.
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
    .erc6492BootstrapFactory !== undefined
)
  fail("the manifests don't name the bootstrap factory as this run expects.")
const phoneProofs = {
  // Chain B, where the account has code: the account takes the approval.
  deployed: await signIn(deployedChain, phone),
  // The same layout from the builder.
  deployedBuilt: await proofOn(deployedChain, phone, "account"),
  // The helper's layout for chain B, which only the encoder writes there.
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
    ["code, the account's own", deployedChain, phoneProofs.deployed, "account"],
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
  // The builder itself refuses the helper's layout on chain B: its manifest
  // names no bootstrap factory, whatever the chain holds.
  const refused = await proofOn(deployedChain, phone, "helper").then(
    () => null,
    (error: Error) => error.message
  )
  if (refused === null || !refused.includes("No Slice bootstrap factory"))
    fail(`the builder went through the helper on chain B: ${refused}`)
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
    "✓ a device that holds only its approval signed a grant with its own account, which viem's verifyHash accepts where the account has no code (through the bootstrap factory) and where it stands without the device (to the account itself); nothing was sent to either chain"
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
    const approvalOfMore = await assertionOf(
      rootKey,
      hashTypedData(
        buildKernelInstallTypedData({
          account,
          nonce: payload.installNonce,
          packages: payload.packages
        })
      )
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
    // tells no relay that its policy is SudoPolicy.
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
      approvalIndex: 0,
      credentialIdHash: credential.credentialIdHash,
      version: 1
    })),
    root: rootCredential,
    stopped: [],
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
    const built = buildSliceWalletAccountTargetCalls({
      chainId: chain.chainId,
      recoveryMethods: [recovery],
      state,
      target
    })
    const [calls, ...more] = built.operations
    // The laptop's two uninstalls, the spare's burn, the two markers.
    if (
      calls === undefined ||
      more.length > 0 ||
      calls.length !== 5 ||
      built.calls.length !== 3 ||
      setNonceKeyOf(calls[2] ?? {}) !== spare.installNonce >> 64n
    )
      fail(`chain ${chain.chainId}'s change isn't the one its state calls for.`)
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
    if (!receipt.success || modeOf(receipt) !== 0x0c)
      fail(`the scooter's change didn't run on chain ${chain.chainId}.`)
    const seen = relayed
      .slice(before)
      .find(({ method }) => method === "eth_sendUserOperation")
    if (seen === undefined || !seen.accepted || !seen.sponsorable)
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
    const state = await stateOn(chain)
    let refused = false
    try {
      buildSliceWalletAccountTargetCalls({
        chainId: chain.chainId,
        state,
        target
      })
    } catch {
      refused = true
    }
    if (!refused) fail("calls were built for a chain that isn't behind.")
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
    "✓ a device's first operation on each chain carried a change built from that chain's state (a removed device's uninstall, an unused approval's burn, the target's two markers): the relay admitted it and the sponsorship policy took it; the signed operation proved the target with no chain read and let the device apply it on the second chain; both reads of each chain's markers agree; a change at the version a chain holds was included and changed nothing"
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
