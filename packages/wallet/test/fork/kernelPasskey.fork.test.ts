import { beforeAll, describe, expect, it } from "bun:test"
import {
  type AddProductParams,
  productsModuleAbi,
  sliceCoreAbi,
  slicerAbi
} from "@slicekit/abi"
import {
  getProductsModuleAddress,
  getSliceCoreAddress,
  sliceAnvilChain
} from "@slicekit/abi/deployments"
import { stakerAbi, timestampPolicyAbi } from "@slicekit/abi/wallet"
import {
  encodeCurrencyPriceBooleans,
  encodeProductBooleans,
  maskToHex,
  rolesToMask,
  USER_ROLE
} from "@slicekit/commerce"
import {
  buildDeviceUninstallCalls,
  buildRecoveryCancelCall,
  buildRecoveryProposalUserOperation,
  buildRecoveryRotationCalls,
  buildRecoveryUserOperation,
  createDeployedRecoveryPermissionAccount,
  createSliceWalletCeremonyKernelAccount,
  createSliceWalletDeviceKernelAccount,
  createSliceWalletPermissionAccount,
  createSliceWalletRegisteredKernelAccount,
  encodeSliceWalletSyntheticWebAuthnSignature,
  generateSliceWalletP256KeyPair,
  getRecoveryConfig,
  getRecoveryState,
  getSliceWalletCredentialIdHash,
  getSliceWalletDeviceApprovalChallenge,
  getSliceWalletRoot,
  parseSliceWalletCeremonyRootSignRequest,
  readSliceWalletDeviceState,
  type SliceWalletSignerFrameClient,
  type SliceWalletUnsignedUserOperation,
  signSliceWalletP256,
  toSliceWalletDeviceSigner
} from "@slicekit/wallet"
import {
  getSliceWalletPermissionUnavailableReason,
  SliceWalletExecutionKeyRemovedError
} from "@slicekit/wallet/execution"
import {
  encodeKernelInstallPackagesCall,
  encodeKernelPermissionSignature,
  encodeKernelPermissionUninstallCalls,
  getKernelPermissionInstallState,
  getKernelPermissionInstalls,
  getKernelPermissionNonceKey,
  getKernelPermissionValidationId,
  getKernelSelectorAllowanceSlot,
  kernelAccountAbi,
  kernelFactoryAbi,
  kernelModuleType,
  kernelPermissionExecuteSelector,
  kernelValidationInfoAbi
} from "@slicekit/wallet/kernel"
import { getSliceServiceOrigin } from "@slicekit/wallet/service-origins"
import {
  type Address,
  BaseError,
  bytesToHex,
  ContractFunctionRevertedError,
  concat,
  createPublicClient,
  createTestClient,
  createWalletClient,
  custom,
  decodeFunctionData,
  defineChain,
  encodeAbiParameters,
  encodeFunctionData,
  erc20Abi,
  getAddress,
  getTypesForEIP712Domain,
  type Hex,
  hashMessage,
  hashTypedData,
  hexToBigInt,
  hexToBytes,
  http,
  keccak256,
  pad,
  parseAbi,
  parseEther,
  parseEventLogs,
  parseGwei,
  serializeTypedData,
  sha256,
  slice,
  stringToHex,
  type TypedDataDefinition,
  zeroAddress
} from "viem"
import {
  createBundlerClient,
  entryPoint09Abi,
  entryPoint09Address,
  formatUserOperationRequest,
  getUserOperationHash,
  toPackedUserOperation,
  type UserOperation
} from "viem/account-abstraction"
import {
  generatePrivateKey,
  privateKeyToAccount,
  toAccount
} from "viem/accounts"
import { base } from "viem/chains"
import { signKernelPermissionMessage } from "../../src/kernel/signatures"
import {
  areSliceWalletPermissionRevocationCalls,
  buildRecoveryPermissionInitConfig,
  buildSliceWalletPermissionEnableTypedData,
  buildSliceWalletPermissionRevocationCalls,
  buildSliceWalletPermissionUninstallCalls,
  createErc20ApproveCallRule,
  createSliceCheckoutPolicyDescriptor,
  createSliceStoreManagementPolicyDescriptor,
  createSliceWalletRecoveryKeyGuardians,
  encodeSliceWalletPermissionInstallCall,
  getSliceWalletChainPolicy,
  getSliceWalletExecutionKeyState,
  getWalletPermissionId,
  predictSliceWalletKernelAccountAddress,
  type SliceWalletFrameSession,
  sliceKernelConfig,
  sliceWalletKernelAddresses,
  toWalletPermissionPolicies
} from "../../src/protocol/index"
import {
  hashSliceWalletSessionCoSign,
  hashSliceWalletSessionProposal
} from "../../src/protocol/server"
import type { SliceWalletProtocolValue } from "../../src/protocol/types/frame"
import type { SliceKernelPermission } from "../../src/protocol/types/kernel"
import {
  createSliceWalletRootSalt,
  getSliceWalletRootConfigurationHash,
  isSliceWalletRootOwner,
  sliceWalletRootCreationSalt
} from "../../src/protocol/weightedRoot"
import { createSliceWalletLocalRootSigner } from "../../src/rootValidator"
import {
  assertTestPasskey,
  signTestPasskeyApproval
} from "../../src/test/passkeyApproval"

const forkRpcUrl = process.env.KERNEL_PASSKEY_FORK_RPC_URL
const forkSubmitterPrivateKey =
  process.env.KERNEL_PASSKEY_FORK_SUBMITTER_PRIVATE_KEY
if (forkRpcUrl && !/^0x[0-9a-fA-F]{64}$/.test(forkSubmitterPrivateKey ?? "")) {
  throw new Error(
    "KERNEL_PASSKEY_FORK_SUBMITTER_PRIVATE_KEY must be a 32-byte hex private key."
  )
}

const runForkTests = forkRpcUrl ? describe : describe.skip
// The fork runner passes the URL of the chain it started, on a port the system
// assigned. Without one the suite is skipped and nothing connects.
const rpcUrl = forkRpcUrl ?? "http://127.0.0.1:0"
// Base's state served as Anvil's chain, like the staging fork: the SDK uses the
// development manifest, whose Slice Staker seeding deploys (Base has none
// until Slice's multisig owns one). Slice commerce addresses mirror Base.
const forkChain = defineChain({ ...base, id: sliceAnvilChain.id })
const localStaker = getSliceWalletChainPolicy(forkChain.id).contracts
  .sliceStaker.address
if (localStaker === null) throw new Error("Anvil's Slice Staker is missing.")
const submitter = privateKeyToAccount(
  forkSubmitterPrivateKey
    ? (forkSubmitterPrivateKey as Hex)
    : generatePrivateKey()
)
const recipient = "0x0000000000000000000000000000000000008128" satisfies Address
const p256Precompile =
  "0x0000000000000000000000000000000000000100" satisfies Address
const soladyP256Verifier =
  "0x000000000000D01eA45F9eFD5c54f037Fa57Ea1a" satisfies Address
let accountSeed = 0
const kernelFactoryGetAddressAbi = [
  {
    inputs: [
      {
        components: [
          { name: "moduleType", type: "uint256" },
          { name: "module", type: "address" },
          { name: "moduleData", type: "bytes" },
          { name: "internalData", type: "bytes" }
        ],
        name: "packages",
        type: "tuple[]"
      },
      { name: "nonce", type: "uint256" }
    ],
    name: "getAddress",
    outputs: [{ name: "account", type: "address" }],
    stateMutability: "view",
    type: "function"
  }
] as const
const recoveryGas = {
  callGasLimit: 800_000n,
  maxFeePerGas: parseGwei("1"),
  maxPriorityFeePerGas: parseGwei("0.1"),
  preVerificationGas: 160_000n,
  verificationGasLimit: 2_500_000n
} as const

const createForkPublicClient = () =>
  createPublicClient({ chain: forkChain, transport: http(rpcUrl) })

const createForkWalletClient = () =>
  createWalletClient({
    account: submitter,
    chain: forkChain,
    transport: http(rpcUrl)
  })

/**
 * The root's signer as Slice ID's root authority signs: the packed approval
 * of Kernel's hash under the configuration the chain holds (its creation's
 * where the account has no code).
 */
const createForkRootSigner = (
  keyPair: { privateKey: CryptoKey; publicKeyHex: Hex },
  origin = "https://id.slice.so"
) =>
  createSliceWalletLocalRootSigner({
    chainId: forkChain.id,
    client: createForkPublicClient(),
    publicKey: keyPair.publicKeyHex,
    sign: (challenge) =>
      assertTestPasskey({ challenge, key: keyPair.privateKey, origin })
  })

const createForkAccount = async () => {
  accountSeed += 1
  const keyPair = await generateSliceWalletP256KeyPair()
  const recovery = await buildRecoveryPermissionInitConfig({
    recoveryGuardians: createSliceWalletRecoveryKeyGuardians(submitter.address)
  })
  const credential = {
    credentialIdHash: sha256(
      stringToHex(`slice-kernel-v4-fork-root-${accountSeed}`)
    ),
    publicKey: keyPair.publicKeyHex
  }
  const account = await createSliceWalletRegisteredKernelAccount({
    chainId: forkChain.id,
    client: createForkPublicClient(),
    credential,
    initConfig: recovery.initConfig,
    rootSigner: createForkRootSigner(keyPair)
  })
  return { account, credential, initConfig: recovery.initConfig, keyPair }
}

type ForkAccount = Awaited<
  ReturnType<typeof createSliceWalletRegisteredKernelAccount>
>
type ForkCalls = Parameters<ForkAccount["encodeCalls"]>[0]
type OperationAccount = Pick<
  ForkAccount,
  "address" | "encodeCalls" | "getNonce" | "signUserOperation"
>

const depositToEntryPoint = async (account: Address) => {
  const hash = await createForkWalletClient().writeContract({
    abi: entryPoint09Abi,
    address: entryPoint09Address,
    args: [account],
    functionName: "depositTo",
    value: parseEther("0.08")
  })
  await createForkPublicClient().waitForTransactionReceipt({ hash })
}

const installP256PrecompileFallback = async () => {
  const client = createForkPublicClient()
  const currentCode = await client.getCode({ address: p256Precompile })
  if (currentCode !== undefined && currentCode !== "0x") return
  const bytecode = await client.getCode({ address: soladyP256Verifier })
  if (bytecode === undefined || bytecode === "0x") {
    throw new Error("Base P-256 verifier bytecode is unavailable on the fork.")
  }
  await createTestClient({
    chain: forkChain,
    mode: "anvil",
    transport: http(rpcUrl)
  }).setCode({ address: p256Precompile, bytecode })
}

const buildUserOperation = async ({
  account,
  callData,
  calls = [],
  factoryArgs = {}
}: {
  account: OperationAccount
  /** Raw account call data, signed in place of encoded `calls`. */
  callData?: Hex
  calls?: ForkCalls
  factoryArgs?: Awaited<ReturnType<ForkAccount["getFactoryArgs"]>>
}) => {
  const fees = await createForkPublicClient().estimateFeesPerGas()
  const unsigned = {
    callData: callData ?? (await account.encodeCalls(calls)),
    callGasLimit: 2_000_000n,
    ...factoryArgs,
    maxFeePerGas: fees.maxFeePerGas ?? parseGwei("1"),
    maxPriorityFeePerGas: fees.maxPriorityFeePerGas ?? parseGwei("0.1"),
    nonce: await account.getNonce(),
    preVerificationGas: 250_000n,
    sender: account.address,
    signature: "0x" as Hex,
    verificationGasLimit:
      factoryArgs.factory === undefined ? 2_000_000n : 4_000_000n
  } satisfies UserOperation<"0.9">
  return {
    ...unsigned,
    signature: await account.signUserOperation({
      ...unsigned,
      chainId: forkChain.id
    })
  } satisfies UserOperation<"0.9">
}

const submitUserOperation = async (userOperation: UserOperation<"0.9">) => {
  const userOperationHash = getUserOperationHash({
    chainId: forkChain.id,
    entryPointAddress: entryPoint09Address,
    entryPointVersion: "0.9",
    userOperation
  })
  const hash = await createForkWalletClient().writeContract({
    abi: entryPoint09Abi,
    address: entryPoint09Address,
    args: [[toPackedUserOperation(userOperation)], submitter.address],
    functionName: "handleOps",
    gas: 10_000_000n
  })
  const receipt = await createForkPublicClient().waitForTransactionReceipt({
    hash
  })
  const event = parseEventLogs({
    abi: entryPoint09Abi,
    eventName: "UserOperationEvent",
    logs: receipt.logs
  }).find((candidate) => candidate.args.userOpHash === userOperationHash)
  if (event === undefined) {
    throw new Error("Kernel v4 UserOperationEvent was not emitted.")
  }
  return event.args.success
}

const submitBundledUserOperation = async (
  userOperation: UserOperation<"0.9">
) => {
  const bundlerUrl = process.env.KERNEL_PASSKEY_FORK_BUNDLER_URL
  if (bundlerUrl === undefined) {
    throw new Error("KERNEL_PASSKEY_FORK_BUNDLER_URL is required.")
  }
  const bundlerClient = createBundlerClient({
    client: createForkPublicClient(),
    transport: http(bundlerUrl)
  })
  const hash = await bundlerClient.request(
    {
      method: "eth_sendUserOperation",
      params: [formatUserOperationRequest(userOperation), entryPoint09Address]
    },
    { retryCount: 0 }
  )
  const receipt = await bundlerClient.waitForUserOperationReceipt({
    hash,
    pollingInterval: 250,
    timeout: 60_000
  })
  // Alto tips its bundle the break-even price of the operation's declared
  // gas, above the operation's own tip, and Anvil suggests the lowest tip of
  // its latest block. The next operation would take that fee, over the
  // wallet's gas safety envelope, and its root would refuse to sign. An empty
  // block returns the suggestion to its floor.
  await createForkTestClient().mine({ blocks: 1 })
  return receipt.success
}

runForkTests("KernelUUPS v4 Base fork", () => {
  beforeAll(async () => {
    // Base deploys Solady's canary because RIP-7212 exists in production, but
    // Anvil does not emulate that precompile when it forks Base. Install the
    // pinned verifier at the precompile address before any passkey operation so
    // the fork has the same P-256 capability that the live chain advertises.
    await installP256PrecompileFallback()
    // Timelock assertions must not expire while a slower machine signs.
    await createForkTestClient().setBlockTimestampInterval({ interval: 1 })
  })

  it("seeds the exact v4 release and EntryPoint v0.9 artifacts", async () => {
    const client = createForkPublicClient()
    expect(sliceKernelConfig).toMatchObject({
      entryPoint: entryPoint09Address,
      entryPointVersion: "0.9",
      version: "4.0"
    })
    for (const address of [
      entryPoint09Address,
      sliceWalletKernelAddresses.factory,
      sliceWalletKernelAddresses.implementation,
      localStaker,
      sliceWalletKernelAddresses.weightedValidator
    ]) {
      expect(await client.getCode({ address })).not.toBe("0x")
    }
    // Seeding approves KernelFactory on the Slice Staker and stakes it.
    expect(
      await client.readContract({
        abi: stakerAbi,
        address: localStaker,
        args: [sliceWalletKernelAddresses.factory],
        functionName: "approved"
      })
    ).toBe(true)
    const stake = await client.readContract({
      abi: entryPoint09Abi,
      address: entryPoint09Address,
      args: [localStaker],
      functionName: "getDepositInfo"
    })
    expect(stake.staked).toBe(true)
    expect(stake.unstakeDelaySec).toBeGreaterThanOrEqual(86_400)
  })

  it("derives the same official KernelFactory deployment from both APIs and the Staker", async () => {
    const { account, credential } = await createForkAccount()
    const factoryAccount = await createForkPublicClient().readContract({
      abi: kernelFactoryGetAddressAbi,
      address: sliceWalletKernelAddresses.factory,
      args: [account.initialPackages, 0n],
      functionName: "getAddress"
    })
    const deployment = await account.getCounterfactualFactoryArgs()
    expect(deployment.factory?.toLowerCase()).toBe(
      sliceWalletKernelAddresses.factory.toLowerCase()
    )
    // UserOperations route the same KernelFactory call through the Staker.
    const factoryArgs = await account.getFactoryArgs()
    expect(factoryArgs.factory).toBe(localStaker)
    const staked = decodeFunctionData({
      abi: stakerAbi,
      data: factoryArgs.factoryData ?? "0x"
    })
    if (staked.functionName !== "deployWithFactory") {
      throw new Error("The Staker call does not deploy through a factory.")
    }
    const [stakedFactory, stakedData] = staked.args
    expect(stakedFactory).toBe(sliceWalletKernelAddresses.factory)
    expect(deployment.factoryData?.toLowerCase()).toBe(stakedData.toLowerCase())
    expect(
      decodeFunctionData({
        abi: kernelFactoryAbi,
        data: deployment.factoryData ?? "0x"
      }).functionName
    ).toBe("deploy")
    const predicted = await predictSliceWalletKernelAccountAddress({
      chainId: forkChain.id,
      credential,
      recoveryGuardians: createSliceWalletRecoveryKeyGuardians(
        submitter.address
      )
    })
    expect(predicted).toBe(account.address)
    expect(factoryAccount).toBe(account.address)
  })

  it("deploys and executes a passkey-root operation through EntryPoint v0.9", async () => {
    const publicClient = createForkPublicClient()
    const walletClient = createForkWalletClient()
    const { account } = await createForkAccount()
    const { factory, factoryData } = await account.getFactoryArgs()
    const recipientBalanceBefore = await publicClient.getBalance({
      address: recipient
    })

    const depositHash = await walletClient.writeContract({
      abi: entryPoint09Abi,
      address: entryPoint09Address,
      args: [account.address],
      functionName: "depositTo",
      value: parseEther("0.05")
    })
    await publicClient.waitForTransactionReceipt({ hash: depositHash })
    const fundingHash = await walletClient.sendTransaction({
      to: account.address,
      value: parseEther("0.01")
    })
    await publicClient.waitForTransactionReceipt({ hash: fundingHash })

    const fees = await publicClient.estimateFeesPerGas()
    const unsigned = {
      callData: await account.encodeCalls([
        { data: "0x", to: recipient, value: 1n }
      ]),
      callGasLimit: 500_000n,
      factory,
      factoryData,
      maxFeePerGas: fees.maxFeePerGas ?? parseGwei("1"),
      maxPriorityFeePerGas: fees.maxPriorityFeePerGas ?? parseGwei("0.1"),
      nonce: await account.getNonce(),
      preVerificationGas: 160_000n,
      sender: account.address,
      signature: "0x" as Hex,
      verificationGasLimit: 2_500_000n
    } satisfies UserOperation<"0.9">
    const userOperation = {
      ...unsigned,
      signature: await account.signUserOperation(unsigned)
    } satisfies UserOperation<"0.9">
    const adapterHash = getUserOperationHash({
      chainId: forkChain.id,
      entryPointAddress: entryPoint09Address,
      entryPointVersion: "0.9",
      userOperation
    })
    const entryPointHash = await publicClient.readContract({
      abi: entryPoint09Abi,
      address: entryPoint09Address,
      args: [toPackedUserOperation(userOperation)],
      functionName: "getUserOpHash"
    })
    expect(adapterHash).toBe(entryPointHash)
    const transactionHash = await walletClient.writeContract({
      abi: entryPoint09Abi,
      address: entryPoint09Address,
      args: [[toPackedUserOperation(userOperation)], submitter.address],
      functionName: "handleOps",
      gas: 6_000_000n
    })
    const receipt = await publicClient.waitForTransactionReceipt({
      hash: transactionHash
    })

    expect(receipt.status).toBe("success")
    expect(await publicClient.getCode({ address: account.address })).not.toBe(
      "0x"
    )
    expect(
      (await publicClient.getBalance({ address: recipient })) -
        recipientBalanceBefore
    ).toBe(1n)
  })

  it("verifies an undeployed account message through ERC-6492", async () => {
    const publicClient = createForkPublicClient()
    const { account } = await createForkAccount()
    const message = "Slice Kernel v4 delegation"
    await expect(
      publicClient.verifyMessage({
        address: account.address,
        message,
        signature: await account.signMessage({ message })
      })
    ).resolves.toBe(true)
  })

  it("enables and uninstalls a DevicePolicy device permission", async () => {
    const publicClient = createForkPublicClient()
    const {
      account: rootAccount,
      credential: rootCredential,
      initConfig,
      keyPair
    } = await createForkAccount()
    const deviceKey = await generateSliceWalletP256KeyPair()
    const deviceCredential = {
      credentialIdHash: sha256(
        stringToHex(`slice-kernel-v4-device-${accountSeed}`)
      ),
      publicKey: deviceKey.publicKeyHex
    }
    const signDeviceChallenge = (challenge: Hex) =>
      encodeSliceWalletSyntheticWebAuthnSignature({
        chainId: forkChain.id,
        challenge,
        key: deviceKey.privateKey,
        origin: "https://id.slice.so",
        rpId: "id.slice.so",
        usePrecompiled: false
      })
    const deviceSigner = toSliceWalletDeviceSigner({
      account: toAccount({
        address: zeroAddress,
        signMessage: ({ message }) =>
          signDeviceChallenge(
            typeof message === "string"
              ? hashMessage(message)
              : typeof message.raw === "string"
                ? message.raw
                : bytesToHex(message.raw)
          ),
        signTransaction: async () => {
          throw new Error("Device permissions cannot sign transactions.")
        },
        signTypedData: (typedData) =>
          signDeviceChallenge(hashTypedData(typedData))
      }),
      credential: deviceCredential
    })
    // The root approves the device once, for every chain; the device's first
    // operation carries the approval, deploys the account and installs it.
    const configuration = getSliceWalletRootConfigurationHash({
      publicKey: rootCredential.publicKey,
      salt: sliceWalletRootCreationSalt
    })
    const approval = {
      configuration,
      index: 0,
      root: rootCredential,
      signature: await signTestPasskeyApproval({
        challenge: getSliceWalletDeviceApprovalChallenge({
          account: rootAccount.address,
          approvalIndex: 0,
          configuration,
          credential: deviceCredential
        }),
        key: keyPair.privateKey,
        publicKey: keyPair.publicKeyHex
      })
    }
    const deviceAccount = await createSliceWalletDeviceKernelAccount({
      account: rootAccount.address,
      accountIndex: 0n,
      approval,
      chainId: forkChain.id,
      client: publicClient,
      credential: deviceCredential,
      initConfig,
      rootCredential,
      signer: deviceSigner
    })

    await depositToEntryPoint(rootAccount.address)
    const enableOperation = await buildUserOperation({
      account: deviceAccount,
      calls: [{ data: "0x", to: recipient, value: 0n }],
      factoryArgs: await deviceAccount.getFactoryArgs()
    })
    expect(enableOperation.nonce >> 248n).toBe(12n)
    expect(await submitUserOperation(enableOperation)).toBe(true)
    // Installed: its next operation is a plain one.
    const plainOperation = await buildUserOperation({
      account: deviceAccount,
      calls: [{ data: "0x", to: recipient, value: 0n }]
    })
    expect(plainOperation.nonce >> 248n).toBe(0n)
    expect(await submitUserOperation(plainOperation)).toBe(true)

    const uninstall = await buildDeviceUninstallCalls({
      account: rootAccount.address,
      chainId: forkChain.id,
      client: publicClient,
      credential: deviceCredential,
      signer: deviceSigner
    })
    expect(uninstall.calls).toHaveLength(2)
    expect(
      await submitUserOperation(
        await buildUserOperation({
          account: rootAccount,
          calls: uninstall.calls
        })
      )
    ).toBe(true)
    await expect(
      buildDeviceUninstallCalls({
        account: rootAccount.address,
        chainId: forkChain.id,
        client: publicClient,
        credential: deviceCredential,
        signer: deviceSigner
      })
    ).resolves.toMatchObject({ calls: [] })
  }, 240_000)

  it.each([true, false])(
    "cancels and executes root rotation through the recovery timelock (recovery at creation: %s)",
    async (recoveryAtCreation) => {
      const publicClient = createForkPublicClient()
      const rootKey = await generateSliceWalletP256KeyPair()
      const recoverySigner = privateKeyToAccount(generatePrivateKey())
      const recoveryGuardians = createSliceWalletRecoveryKeyGuardians(
        recoverySigner.address
      )
      const rootCredential = {
        credentialIdHash: sha256(
          stringToHex(`slice-kernel-v4-recovery-root-${accountSeed}`)
        ),
        publicKey: rootKey.publicKeyHex
      }
      const recoveryTimelock = { delaySec: 2, expirationSec: 120 }
      const recoveryInit = await buildRecoveryPermissionInitConfig({
        recoveryGuardians,
        recoveryTimelock
      })
      const rootAccount = await createSliceWalletRegisteredKernelAccount({
        chainId: forkChain.id,
        client: publicClient,
        credential: rootCredential,
        initConfig: recoveryAtCreation ? recoveryInit.initConfig : undefined,
        rootSigner: createForkRootSigner(rootKey)
      })
      await depositToEntryPoint(rootAccount.address)
      expect(
        await submitUserOperation(
          await buildUserOperation({
            account: rootAccount,
            calls: [{ data: "0x", to: recipient, value: 0n }],
            factoryArgs: await rootAccount.getFactoryArgs()
          })
        )
      ).toBe(true)

      if (!recoveryAtCreation) {
        expect(rootAccount.initialPackages).toHaveLength(1)
        await expect(
          getRecoveryConfig({
            account: rootAccount.address,
            client: publicClient,
            permissionId: recoveryInit.permissionId
          })
        ).resolves.toMatchObject({ initialized: false })
        expect(
          await submitUserOperation(
            await buildUserOperation({
              account: rootAccount,
              calls: [
                {
                  to: rootAccount.address,
                  value: 0n,
                  data: encodeKernelInstallPackagesCall(recoveryInit.initConfig)
                }
              ]
            })
          )
        ).toBe(true)
        await expect(
          getRecoveryConfig({
            account: rootAccount.address,
            client: publicClient,
            permissionId: recoveryInit.permissionId
          })
        ).resolves.toMatchObject({ initialized: true, delaySec: 2 })
      }
      const recoveryAccount = await createDeployedRecoveryPermissionAccount({
        accountIndex: 0n,
        address: rootAccount.address,
        chainId: forkChain.id,
        client: publicClient,
        guardian: recoverySigner,
        recoveryGuardians,
        recoveryTimelock
      })
      expect(recoveryAccount.recoveryPermissionId).toBe(
        recoveryInit.permissionId
      )
      const newRootKey = await generateSliceWalletP256KeyPair()
      const newCredential = {
        credentialIdHash: sha256(
          stringToHex(`slice-kernel-v4-recovery-new-${accountSeed}`)
        ),
        publicKey: newRootKey.publicKeyHex
      }
      const calls = buildRecoveryRotationCalls({
        credential: newCredential,
        salt: createSliceWalletRootSalt()
      })
      const callData = await recoveryAccount.encodeCalls(calls)
      const firstNonce = (await recoveryAccount.getNonce()) + 1n
      expect(
        await submitUserOperation(
          await buildRecoveryProposalUserOperation({
            account: recoveryAccount,
            callData,
            chainId: forkChain.id,
            nonce: firstNonce,
            permissionId: recoveryAccount.recoveryPermissionId
          })
        )
      ).toBe(true)
      await expect(
        getRecoveryState({
          account: rootAccount.address,
          callData,
          client: publicClient,
          nonce: firstNonce,
          permissionId: recoveryAccount.recoveryPermissionId
        })
      ).resolves.toMatchObject({ status: "pending" })

      await expect(
        submitUserOperation(
          await buildRecoveryUserOperation({
            account: recoveryAccount,
            calls,
            chainId: forkChain.id,
            gas: recoveryGas
          })
        )
      ).rejects.toThrow()
      expect(
        await submitUserOperation(
          await buildRecoveryUserOperation({
            account: rootAccount,
            calls: [
              buildRecoveryCancelCall({
                account: rootAccount.address,
                callData,
                nonce: firstNonce,
                permissionId: recoveryAccount.recoveryPermissionId
              })
            ],
            chainId: forkChain.id,
            gas: recoveryGas
          })
        )
      ).toBe(true)
      await expect(
        getRecoveryState({
          account: rootAccount.address,
          callData,
          client: publicClient,
          nonce: firstNonce,
          permissionId: recoveryAccount.recoveryPermissionId
        })
      ).resolves.toMatchObject({ status: "cancelled" })

      const secondNonce = (await recoveryAccount.getNonce()) + 1n
      expect(
        await submitUserOperation(
          await buildRecoveryProposalUserOperation({
            account: recoveryAccount,
            callData,
            chainId: forkChain.id,
            nonce: secondNonce,
            permissionId: recoveryAccount.recoveryPermissionId
          })
        )
      ).toBe(true)
      await mineAt(
        Number((await publicClient.getBlock()).timestamp) +
          recoveryTimelock.delaySec +
          1
      )
      expect(
        await submitUserOperation(
          await buildRecoveryUserOperation({
            account: recoveryAccount,
            calls,
            chainId: forkChain.id,
            gas: recoveryGas
          })
        )
      ).toBe(true)
      await expect(
        getRecoveryState({
          account: rootAccount.address,
          callData,
          client: publicClient,
          nonce: secondNonce,
          permissionId: recoveryAccount.recoveryPermissionId
        })
      ).resolves.toMatchObject({ status: "executed" })
      expect(
        isSliceWalletRootOwner({
          owner: (
            await getSliceWalletRoot({
              account: rootAccount.address,
              chainId: forkChain.id,
              client: publicClient
            })
          ).owner,
          publicKey: newCredential.publicKey
        })
      ).toBe(true)
    },
    300_000
  )

  it("estimates CosignedSessionSigner operations and enforces their call policy", async () => {
    const publicClient = createForkPublicClient()
    const {
      account: rootAccount,
      credential: rootCredential,
      keyPair
    } = await createForkAccount()
    const sessionKey = await generateSliceWalletP256KeyPair()
    const coSigner = privateKeyToAccount(generatePrivateKey())
    const productsModule = getProductsModuleAddress(forkChain.id)
    const usdc = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" satisfies Address
    const validUntil =
      Number((await publicClient.getBlock()).timestamp) + 86_400
    const policy = {
      account: rootAccount.address,
      calls: [
        createErc20ApproveCallRule({
          maximumAmount: 123n,
          spender: productsModule,
          token: usdc
        })
      ],
      chainId: forkChain.id,
      grantKind: "checkout",
      validAfter: 0,
      validUntil,
      version: 1
    } as const
    const session = {
      account: rootAccount.address,
      chainId: forkChain.id,
      checkout: {
        allowanceUsdMicros: "1000000"
      },
      coSignerAddress: coSigner.address,
      expiresAt: validUntil,
      grantKind: "checkout",
      permissionId: getWalletPermissionId(policy, sessionKey.signerId),
      policy,
      publicKey: sessionKey.publicKeyHex,
      signerId: sessionKey.signerId
    } satisfies SliceWalletFrameSession
    const enableTypedData = await buildSliceWalletPermissionEnableTypedData({
      address: rootAccount.address,
      client: publicClient,
      session
    })
    // The root approves Kernel's enable digest as a message.
    const enableSignature = await createForkRootSigner(keyPair)(
      hashTypedData(enableTypedData),
      "typed_data",
      { purpose: "typed_data", typedData: enableTypedData }
    )
    const getProposal = ({
      callData,
      nonce,
      sender
    }: {
      callData: Hex
      nonce: bigint
      sender: Address
    }) =>
      hashSliceWalletSessionProposal({
        account: sender,
        callData,
        chainId: forkChain.id,
        nonce,
        permissionId: session.permissionId,
        validUntil
      })
    const frameClient: SliceWalletSignerFrameClient = {
      destroy: () => {},
      request: async (request) => {
        if (request.method === "signSessionProposal") {
          const proposalHash = getProposal(request.params)
          return {
            proposalHash,
            signature: await signSliceWalletP256({
              key: sessionKey.privateKey,
              message: hexToBytes(proposalHash)
            })
          }
        }
        if (request.method === "signCoSignRequest") {
          const userOperationHash = getUserOperationHash({
            chainId: forkChain.id,
            entryPointAddress: entryPoint09Address,
            entryPointVersion: "0.9",
            userOperation: { ...request.params.userOperation, signature: "0x" }
          })
          const proposalHash = getProposal(request.params.userOperation)
          const signature = await signSliceWalletP256({
            key: sessionKey.privateKey,
            message: hexToBytes(proposalHash)
          })
          return {
            proofSignature: signature,
            proposalHash,
            signature,
            userOperationHash
          }
        }
        throw new Error("Unexpected signer-frame request in fork test.")
      }
    }
    const executionAccount = await createSliceWalletPermissionAccount({
      accountIndex: 0n,
      address: rootAccount.address,
      checkoutCoSigner: {
        coSign: async (input) => {
          const userOperationHash = getUserOperationHash({
            chainId: forkChain.id,
            entryPointAddress: entryPoint09Address,
            entryPointVersion: "0.9",
            userOperation: { ...input.userOperation, signature: "0x" }
          })
          const proposalHash = getProposal(input.userOperation)
          return {
            coSignature: await coSigner.sign({
              hash: hashSliceWalletSessionCoSign({
                chainId: forkChain.id,
                userOperationHash,
                validUntil: input.validUntil
              })
            }),
            proposalHash,
            currency: "USD" as const,
            remainingMicros: "999877",
            userOperationHash,
            validUntil: input.validUntil
          }
        },
        createChallenge: async () => ({
          challenge: sha256(stringToHex("slice-weighted-p256-fork")),
          challengeExpiresAt: validUntil,
          challengeIssuedAt: validUntil - 120,
          validUntil,
          windowEndExclusive: validUntil + 1,
          windowId: "lifetime",
          windowStart: 0
        })
      },
      client: publicClient,
      credential: rootCredential,
      walletPermissionId: "kernel-v4-weighted-p256",
      enableNonce: enableTypedData.message.nonce,
      enableSignature,
      frameClient,
      getCounterfactualFactoryArgs: () =>
        rootAccount.getCounterfactualFactoryArgs(),
      mode: "checkout",
      session
    })
    const approveCall = (spender: Address): ForkCalls[number] => ({
      data: encodeFunctionData({
        abi: erc20Abi,
        args: [spender, 123n],
        functionName: "approve"
      }),
      to: usdc,
      value: 0n
    })

    await depositToEntryPoint(rootAccount.address)
    expect(
      await submitUserOperation(
        await buildUserOperation({
          account: rootAccount,
          calls: [{ data: "0x", to: recipient, value: 0n }],
          factoryArgs: await rootAccount.getFactoryArgs()
        })
      )
    ).toBe(true)
    const bundlerUrl = process.env.KERNEL_PASSKEY_FORK_BUNDLER_URL
    if (bundlerUrl === undefined) {
      throw new Error("KERNEL_PASSKEY_FORK_BUNDLER_URL is required.")
    }
    const estimate = await createBundlerClient({
      client: publicClient,
      transport: http(bundlerUrl)
    }).estimateUserOperationGas({
      account: executionAccount,
      calls: [approveCall(productsModule)]
    })
    expect(estimate.verificationGasLimit).toBeGreaterThan(0n)
    expect(
      await submitUserOperation(
        await buildUserOperation({
          account: executionAccount,
          calls: [approveCall(productsModule)],
          factoryArgs: await executionAccount.getFactoryArgs()
        })
      )
    ).toBe(true)
    await expect(
      publicClient.readContract({
        abi: erc20Abi,
        address: usdc,
        args: [rootAccount.address, productsModule],
        functionName: "allowance"
      })
    ).resolves.toBe(123n)
    expect(
      await submitUserOperation(
        await buildUserOperation({
          account: executionAccount,
          calls: [approveCall(productsModule)]
        })
      )
    ).toBe(true)
    await expect(
      submitUserOperation(
        await buildUserOperation({
          account: executionAccount,
          calls: [approveCall(recipient)]
        })
      )
    ).rejects.toThrow()
  }, 300_000)

  it("permanently revokes a never-used lazy permission", async () => {
    const publicClient = createForkPublicClient()
    const {
      account: rootAccount,
      credential: rootCredential,
      keyPair
    } = await createForkAccount()
    const sessionKey = await generateSliceWalletP256KeyPair()
    const productsModule = getProductsModuleAddress(forkChain.id)
    const usdc = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" satisfies Address
    const blockTimestamp = Number((await publicClient.getBlock()).timestamp)
    const policy = {
      account: rootAccount.address,
      calls: [
        createErc20ApproveCallRule({
          maximumAmount: 321n,
          spender: productsModule,
          token: usdc
        })
      ],
      chainId: forkChain.id,
      grantKind: "generic",
      rateLimit: { count: 10, intervalSec: 60 },
      validAfter: blockTimestamp - 60,
      validUntil: blockTimestamp + 86_400,
      version: 1
    } as const
    const session = {
      account: rootAccount.address,
      chainId: forkChain.id,
      expiresAt: policy.validUntil,
      grantKind: "generic",
      permissionId: getWalletPermissionId(policy, sessionKey.signerId),
      policy,
      publicKey: sessionKey.publicKeyHex,
      signerId: sessionKey.signerId
    } satisfies SliceWalletFrameSession
    const enableTypedData = await buildSliceWalletPermissionEnableTypedData({
      address: rootAccount.address,
      client: publicClient,
      session
    })
    // The root approves Kernel's enable digest as a message.
    const enableSignature = await createForkRootSigner(keyPair)(
      hashTypedData(enableTypedData),
      "typed_data",
      { purpose: "typed_data", typedData: enableTypedData }
    )
    const frameClient: SliceWalletSignerFrameClient = {
      destroy: () => {},
      request: async (request) => {
        if (request.method !== "signScopedUserOperation") {
          throw new Error("Unexpected signer-frame request in fork test.")
        }
        const userOperationHash = getUserOperationHash({
          chainId: forkChain.id,
          entryPointAddress: entryPoint09Address,
          entryPointVersion: "0.9",
          userOperation: { ...request.params.userOperation, signature: "0x" }
        })
        return {
          proposalHash: `0x${"00".repeat(32)}` as Hex,
          signature: await encodeSliceWalletSyntheticWebAuthnSignature({
            chainId: forkChain.id,
            challenge: userOperationHash,
            key: sessionKey.privateKey,
            origin: "https://id.slice.so",
            rpId: "id.slice.so",
            usePrecompiled: false
          }),
          userOperationHash
        }
      }
    }
    const permissionAccount = await createSliceWalletPermissionAccount({
      accountIndex: 0n,
      address: rootAccount.address,
      client: publicClient,
      credential: rootCredential,
      enableNonce: enableTypedData.message.nonce,
      enableSignature,
      frameClient,
      getCounterfactualFactoryArgs: () =>
        rootAccount.getCounterfactualFactoryArgs(),
      mode: "generic",
      session
    })
    const revocation = await buildSliceWalletPermissionRevocationCalls({
      account: rootAccount.address,
      client: publicClient,
      enableNonce: enableTypedData.message.nonce,
      session
    })
    expect(revocation.revoked).toBe(false)
    expect(revocation.calls).toHaveLength(1)
    await createTestClient({
      chain: forkChain,
      mode: "anvil",
      transport: http(rpcUrl)
    }).setBalance({
      address: rootAccount.address,
      value: parseEther("10")
    })
    expect(
      await submitBundledUserOperation(
        await buildUserOperation({
          account: rootAccount,
          calls: revocation.calls,
          factoryArgs: await rootAccount.getFactoryArgs()
        })
      )
    ).toBe(true)
    await expect(
      buildSliceWalletPermissionRevocationCalls({
        account: rootAccount.address,
        client: publicClient,
        enableNonce: enableTypedData.message.nonce,
        session
      })
    ).resolves.toMatchObject({ calls: [], revoked: true })

    const secondSessionKey = await generateSliceWalletP256KeyPair()
    const secondSession = {
      ...session,
      permissionId: getWalletPermissionId(policy, secondSessionKey.signerId),
      publicKey: secondSessionKey.publicKeyHex,
      signerId: secondSessionKey.signerId
    } satisfies SliceWalletFrameSession
    const secondEnableTypedData =
      await buildSliceWalletPermissionEnableTypedData({
        address: rootAccount.address,
        client: publicClient,
        session: secondSession
      })
    expect(secondEnableTypedData.message.nonce).toBe(1n)
    const secondRevocation = await buildSliceWalletPermissionRevocationCalls({
      account: rootAccount.address,
      client: publicClient,
      enableNonce: secondEnableTypedData.message.nonce,
      session: secondSession
    })
    expect(secondRevocation).toMatchObject({ revoked: false })
    expect(secondRevocation.calls).toHaveLength(1)
    expect(
      await submitBundledUserOperation(
        await buildUserOperation({
          account: rootAccount,
          calls: secondRevocation.calls
        })
      )
    ).toBe(true)
    await expect(
      buildSliceWalletPermissionRevocationCalls({
        account: rootAccount.address,
        client: publicClient,
        enableNonce: secondEnableTypedData.message.nonce,
        session: secondSession
      })
    ).resolves.toMatchObject({ calls: [], revoked: true })
    // Its approval is burned: the key is removed before anything is signed.
    await expect(
      buildUserOperation({
        account: permissionAccount,
        calls: [
          {
            data: encodeFunctionData({
              abi: erc20Abi,
              args: [productsModule, 321n],
              functionName: "approve"
            }),
            to: usdc,
            value: 0n
          }
        ]
      })
    ).rejects.toBeInstanceOf(SliceWalletExecutionKeyRemovedError)
  }, 240_000)

  it("revokes several permissions with one root operation: their uninstalls, then the shared checkpoint", async () => {
    const publicClient = createForkPublicClient()
    const { account: rootAccount } = await createForkAccount()
    await createTestClient({
      chain: forkChain,
      mode: "anvil",
      transport: http(rpcUrl)
    }).setBalance({
      address: rootAccount.address,
      value: parseEther("10")
    })
    const productsModule = getProductsModuleAddress(forkChain.id)
    const usdc = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" satisfies Address
    const blockTimestamp = Number((await publicClient.getBlock()).timestamp)
    const policy = {
      account: rootAccount.address,
      calls: [
        createErc20ApproveCallRule({
          maximumAmount: 321n,
          spender: productsModule,
          token: usdc
        })
      ],
      chainId: forkChain.id,
      grantKind: "generic",
      rateLimit: { count: 10, intervalSec: 60 },
      validAfter: blockTimestamp - 60,
      validUntil: blockTimestamp + 86_400,
      version: 1
    } as const
    const sessionFor = async () => {
      const key = await generateSliceWalletP256KeyPair()
      return {
        account: rootAccount.address,
        chainId: forkChain.id,
        expiresAt: policy.validUntil,
        grantKind: "generic",
        permissionId: getWalletPermissionId(policy, key.signerId),
        policy,
        publicKey: key.publicKeyHex,
        signerId: key.signerId
      } satisfies SliceWalletFrameSession
    }
    // Two keys the root installs directly, as Faster checkout and a
    // connection's keys are, leaving the install nonce unspent; and one only
    // approved at that nonce, never installed.
    const [purchase, store, approved] = await Promise.all([
      sessionFor(),
      sessionFor(),
      sessionFor()
    ])
    expect(
      await submitBundledUserOperation(
        await buildUserOperation({
          account: rootAccount,
          calls: [
            encodeSliceWalletPermissionInstallCall(purchase),
            encodeSliceWalletPermissionInstallCall(store)
          ],
          factoryArgs: await rootAccount.getFactoryArgs()
        })
      )
    ).toBe(true)
    const keys = [purchase, store, approved]
    const revocationsAt = (blockNumber?: bigint) =>
      Promise.all(
        keys.map((session) =>
          buildSliceWalletPermissionRevocationCalls({
            account: rootAccount.address,
            ...(blockNumber === undefined ? {} : { blockNumber }),
            client: publicClient,
            enableNonce: 0n,
            session
          })
        )
      )
    const before = await publicClient.getBlockNumber()
    const [purchaseBefore, storeBefore, approvedBefore] =
      await revocationsAt(before)
    if (!purchaseBefore || !storeBefore || !approvedBefore)
      throw new Error("Missing revocation.")
    expect(
      [purchaseBefore, storeBefore, approvedBefore].map(
        ({ installed, needsCheckpoint, revoked }) => ({
          installed,
          needsCheckpoint,
          revoked
        })
      )
    ).toEqual([
      { installed: true, needsCheckpoint: true, revoked: false },
      { installed: true, needsCheckpoint: true, revoked: false },
      { installed: false, needsCheckpoint: true, revoked: false }
    ])
    // What Slice ID sends: each installed key's uninstall, in order, then one
    // checkpoint burning every unspent approval.
    const calls = [
      ...purchaseBefore.alternatives.uninstall,
      ...storeBefore.alternatives.uninstall,
      ...purchaseBefore.alternatives.checkpoint
    ]
    expect(
      areSliceWalletPermissionRevocationCalls({
        calls,
        revocations: [purchaseBefore, storeBefore, approvedBefore]
      })
    ).toBe(true)
    expect(
      await submitBundledUserOperation(
        await buildUserOperation({ account: rootAccount, calls })
      )
    ).toBe(true)
    // Every key is revoked by that one operation.
    expect(
      (await revocationsAt()).map(({ installed, revoked }) => ({
        installed,
        revoked
      }))
    ).toEqual([
      { installed: false, revoked: true },
      { installed: false, revoked: true },
      { installed: false, revoked: true }
    ])
  }, 240_000)

  it("executes store management only while the session holds its role", async () => {
    const publicClient = createForkPublicClient()
    const walletClient = createForkWalletClient()
    const sliceCore = getSliceCoreAddress(forkChain.id)
    const productsModule = getProductsModuleAddress(forkChain.id)
    // Base may be paused when this isolated fork starts. Slicer creation is
    // fixture setup; activate it locally so the test reaches role enforcement.
    if (
      await publicClient.readContract({
        abi: sliceCoreAbi,
        address: sliceCore,
        functionName: "paused"
      })
    ) {
      const owner = await publicClient.readContract({
        abi: sliceCoreAbi,
        address: sliceCore,
        functionName: "owner"
      })
      const testClient = createForkTestClient()
      await testClient.impersonateAccount({ address: owner })
      try {
        await testClient.setBalance({ address: owner, value: parseEther("1") })
        const hash = await createWalletClient({
          account: owner,
          chain: forkChain,
          transport: http(rpcUrl)
        }).writeContract({
          abi: sliceCoreAbi,
          address: sliceCore,
          functionName: "_togglePause"
        })
        expect(
          (await publicClient.waitForTransactionReceipt({ hash })).status
        ).toBe("success")
      } finally {
        await testClient.stopImpersonatingAccount({ address: owner })
      }
    }
    expect(
      await publicClient.readContract({
        abi: sliceCoreAbi,
        address: sliceCore,
        functionName: "paused"
      })
    ).toBe(false)
    const createSlicerHash = await walletClient.writeContract({
      abi: sliceCoreAbi,
      address: sliceCore,
      args: [
        {
          controller: submitter.address,
          currencies: [],
          minimumShares: 1n,
          payees: [
            {
              account: submitter.address,
              shares: 1_000_000,
              transfersAllowedWhileLocked: false
            }
          ],
          releaseTimelock: 0n,
          sliceCoreFlags: 0,
          slicerFlags: 0,
          transferTimelock: 0
        }
      ],
      functionName: "slice"
    })
    const createSlicerReceipt = await publicClient.waitForTransactionReceipt({
      hash: createSlicerHash
    })
    const tokenSliced = parseEventLogs({
      abi: sliceCoreAbi,
      eventName: "TokenSliced",
      logs: createSlicerReceipt.logs
    })[0]
    if (tokenSliced === undefined) {
      throw new Error("TokenSliced event was not emitted.")
    }
    const { slicerAddress, tokenId: slicerId } = tokenSliced.args
    const rootKey = await generateSliceWalletP256KeyPair()
    const credentialId = "ERITFBUWFxgZGhscHQ"
    const registeredCredential = {
      credentialIdHash: getSliceWalletCredentialIdHash(credentialId),
      publicKey: rootKey.publicKeyHex
    }
    const recovery = await buildRecoveryPermissionInitConfig({
      recoveryGuardians: createSliceWalletRecoveryKeyGuardians(
        submitter.address
      )
    })
    const rootAccount = await createSliceWalletRegisteredKernelAccount({
      chainId: forkChain.id,
      client: publicClient,
      credential: registeredCredential,
      initConfig: recovery.initConfig,
      rootSigner: createForkRootSigner(rootKey)
    })
    const sessionKey = await generateSliceWalletP256KeyPair()
    const coSigner = privateKeyToAccount(generatePrivateKey())
    const timestamp = Number((await publicClient.getBlock()).timestamp)
    const startsAt = timestamp - 60
    const validUntil = timestamp + 86_400
    const policy = createSliceStoreManagementPolicyDescriptor({
      account: rootAccount.address,
      chainId: forkChain.id,
      expiresAt: validUntil,
      startsAt
    })
    const session = {
      account: rootAccount.address,
      chainId: forkChain.id,
      coSignerAddress: coSigner.address,
      expiresAt: validUntil,
      grantKind: "management",
      permissionId: getWalletPermissionId(policy, sessionKey.signerId),
      policy,
      publicKey: sessionKey.publicKeyHex,
      signerId: sessionKey.signerId
    } satisfies SliceWalletFrameSession
    const enableTypedData = await buildSliceWalletPermissionEnableTypedData({
      address: rootAccount.address,
      client: publicClient,
      session
    })
    const getUserOperationHashOf = (
      userOperation: SliceWalletUnsignedUserOperation
    ) =>
      getUserOperationHash({
        chainId: forkChain.id,
        entryPointAddress: entryPoint09Address,
        entryPointVersion: "0.9",
        userOperation: { ...userOperation, signature: "0x" }
      })
    // The key proposes the operation until `validUntil`; Slice co-signs it.
    const propose = async ({
      callData,
      nonce,
      validUntil
    }: {
      callData: Hex
      nonce: bigint
      validUntil: number
    }) => {
      const proposalHash = hashSliceWalletSessionProposal({
        account: rootAccount.address,
        callData,
        chainId: forkChain.id,
        nonce,
        permissionId: session.permissionId,
        validUntil
      })
      return {
        proposalHash,
        signature: await signSliceWalletP256({
          key: sessionKey.privateKey,
          message: hexToBytes(proposalHash)
        })
      }
    }
    const frameClient: SliceWalletSignerFrameClient = {
      destroy: () => {},
      request: async (request) => {
        if (request.method === "signSessionProposal")
          return propose(request.params)
        if (request.method === "signManagementOperation")
          return {
            ...(await propose({
              ...request.params.userOperation,
              validUntil: request.params.validUntil
            })),
            userOperationHash: getUserOperationHashOf(
              request.params.userOperation
            )
          }
        throw new Error("Unexpected signer-frame request in fork test.")
      }
    }
    const executionAccount = await createSliceWalletPermissionAccount({
      accountIndex: 0n,
      address: rootAccount.address,
      client: publicClient,
      credential: registeredCredential,
      enableNonce: enableTypedData.message.nonce,
      enableSignature: await createForkRootSigner(rootKey)(
        hashTypedData(enableTypedData),
        "typed_data",
        { purpose: "typed_data", typedData: enableTypedData }
      ),
      frameClient,
      getCounterfactualFactoryArgs: () =>
        rootAccount.getCounterfactualFactoryArgs(),
      managementCoSigner: {
        coSign: async (input) => {
          const userOperationHash = getUserOperationHashOf(input.userOperation)
          return {
            coSignature: await coSigner.sign({
              hash: hashSliceWalletSessionCoSign({
                chainId: forkChain.id,
                userOperationHash,
                validUntil: input.validUntil
              })
            }),
            proposalHash: (
              await propose({
                ...input.userOperation,
                validUntil: input.validUntil
              })
            ).proposalHash,
            userOperationHash,
            validUntil: input.validUntil
          }
        }
      },
      mode: "management",
      session,
      walletPermissionId: "kernel-v4-store-management"
    })
    const productManagerMask = maskToHex(
      rolesToMask([USER_ROLE.ProductManager])
    )
    const setRole = async (enabled: boolean) => {
      const hash = await walletClient.writeContract({
        abi: slicerAbi,
        address: slicerAddress,
        args: [
          enabled ? productManagerMask : (`0x${"00".repeat(32)}` as Hex),
          rootAccount.address
        ],
        functionName: "setRoles"
      })
      await publicClient.waitForTransactionReceipt({ hash })
    }
    const productParams: AddProductParams["params"] = {
      actions: [],
      categoryId: 0,
      currencyPrices: [
        {
          currency: zeroAddress,
          packedBooleans: encodeCurrencyPriceBooleans(),
          value: 0n
        }
      ],
      maxUnitsPerBuyer: 10,
      packedBooleans: encodeProductBooleans(),
      pricingStrategies: [],
      productMetadata: "0x",
      productTypeId: 0,
      purchaseData: "0x",
      referralFeeProduct: 0n,
      stockUnits: 100,
      subSlicerProducts: []
    }
    const addProductCall = {
      data: encodeFunctionData({
        abi: productsModuleAbi,
        args: [slicerId, productParams, []],
        functionName: "addProduct"
      }),
      to: productsModule,
      value: 0n
    } satisfies ForkCalls[number]

    await setRole(true)
    await depositToEntryPoint(rootAccount.address)
    expect(
      await submitUserOperation(
        await buildUserOperation({
          account: executionAccount,
          calls: [addProductCall],
          factoryArgs: await executionAccount.getFactoryArgs()
        })
      )
    ).toBe(true)
    await setRole(false)
    const unauthorized = await submitUserOperation(
      await buildUserOperation({
        account: executionAccount,
        calls: [addProductCall]
      })
    ).catch(() => false)
    expect(unauthorized).toBe(false)

    await setRole(true)
    const uninstall = await buildSliceWalletPermissionUninstallCalls({
      account: rootAccount.address,
      client: publicClient,
      session
    })
    expect(uninstall.calls.length).toBeGreaterThan(1)
    expect(
      await submitUserOperation(
        await buildUserOperation({
          account: rootAccount,
          calls: uninstall.calls
        })
      )
    ).toBe(true)
    // Uninstalled, its approval spent installing it: removed before signing.
    await expect(
      buildUserOperation({
        account: executionAccount,
        calls: [addProductCall]
      })
    ).rejects.toBeInstanceOf(SliceWalletExecutionKeyRemovedError)
  }, 300_000)
})

// The fork runner builds the probe into its own directory and passes the path.
const kernelPolicyProbeArtifact =
  process.env.KERNEL_PASSKEY_FORK_POLICY_PROBE_ARTIFACT ??
  new URL(
    "../../../contracts/wallet/out/KernelPolicyProbe.sol/KernelPolicyProbe.json",
    import.meta.url
  )
const kernelPolicyProbeAbi = parseAbi([
  "function snapshots(address account) view returns ((bool policyInstalled, bool signerInstalled, bool validationInstalled)[])"
])
const kernelValidateUserOpAbi = parseAbi([
  "function validateUserOp((address sender, uint256 nonce, bytes initCode, bytes callData, bytes32 accountGasLimits, uint256 preVerificationGas, bytes32 gasFees, bytes paymasterAndData, bytes signature) userOp, bytes32 userOpHash, uint256 missingAccountFunds) payable returns (uint256 validationData)"
])
const erc1271Abi = parseAbi([
  "function isValidSignature(bytes32 hash, bytes signature) view returns (bytes4)"
])
const erc1271MagicValue = "0x1626ba7e"
const kernelExecuteUserOpSelector = "0x8dd7712f"
const kernelValidateUserOpSelector = "0x19822f7c"
const kernelUnauthorizedCallDataError = "0x8e1817ff"

const createForkTestClient = () =>
  createTestClient({ chain: forkChain, mode: "anvil", transport: http(rpcUrl) })

const deployForkAccount = async () => {
  const created = await createForkAccount()
  await depositToEntryPoint(created.account.address)
  expect(
    await submitUserOperation(
      await buildUserOperation({
        account: created.account,
        calls: [{ data: "0x", to: recipient, value: 0n }],
        factoryArgs: await created.account.getFactoryArgs()
      })
    )
  ).toBe(true)
  return created
}

/** The reason EntryPoint reports for a UserOperation it rejects in validation. */
const getHandleOpsRejection = async (userOperation: UserOperation<"0.9">) => {
  try {
    await createForkPublicClient().simulateContract({
      abi: entryPoint09Abi,
      account: submitter,
      address: entryPoint09Address,
      args: [[toPackedUserOperation(userOperation)], submitter.address],
      functionName: "handleOps",
      gas: 10_000_000n
    })
  } catch (error) {
    const reverted =
      error instanceof BaseError
        ? error.walk((cause) => cause instanceof ContractFunctionRevertedError)
        : null
    if (reverted instanceof ContractFunctionRevertedError) {
      return {
        errorName: reverted.data?.errorName,
        inner: reverted.data?.args?.[2] as Hex | undefined,
        reason: reverted.data?.args?.[1] as string | undefined
      }
    }
    throw error
  }
  throw new Error("EntryPoint accepted the UserOperation.")
}

/** ERC-1271 as verifiers apply it: a revert is an invalid signature. */
const isValidForkSignature = (account: Address, hash: Hex, signature: Hex) =>
  createForkPublicClient()
    .readContract({
      abi: erc1271Abi,
      address: account,
      args: [hash, signature],
      functionName: "isValidSignature"
    })
    .then(
      (result) => result === erc1271MagicValue,
      () => false
    )

/**
 * Slice ID's root ceremony as the window the wallet opens. It reads each
 * request with the ceremony's parser, takes the hash Slice ID signs for it (a
 * Kernel envelope's typed-data hash) and answers with one assertion of the
 * root passkey over that hash.
 */
const createRootCeremonyWindow = (keyPair: {
  privateKey: CryptoKey
  publicKeyHex: Hex
}) => {
  const origin = getSliceServiceOrigin("id")
  const rootSigner = createForkRootSigner(keyPair, origin)
  const purposes: string[] = []
  const listeners = new Set<
    (event: MessageEvent<SliceWalletProtocolValue>) => void
  >()
  const openPopup = () => {
    let closed = false
    const popup = Object.assign(Object.create(null) as WindowProxy, {
      close: () => {
        closed = true
      },
      get closed() {
        return closed
      },
      location: { href: "about:blank" },
      postMessage: (
        _message: SliceWalletProtocolValue,
        _targetOrigin: string,
        transfer: Transferable[]
      ) => {
        const port = transfer[0]
        if (!(port instanceof MessagePort)) {
          throw new Error("The ceremony channel is missing its message port.")
        }
        port.addEventListener(
          "message",
          (event: MessageEvent<SliceWalletProtocolValue>) => {
            const { nonce, request } = parseSliceWalletCeremonyRootSignRequest(
              event.data
            )
            if (request.purpose === "user_operation") {
              throw new Error("The root ceremony was asked for an operation.")
            }
            purposes.push(request.purpose)
            const hash = hashTypedData(
              request.typedData as Parameters<typeof hashTypedData>[0]
            )
            void rootSigner(hash, "typed_data", request).then((signature) =>
              port.postMessage({
                hash,
                nonce,
                signature,
                type: "slice-wallet:root-signature",
                version: 1
              })
            )
          },
          { once: true }
        )
        port.start()
      }
    })
    queueMicrotask(() => {
      for (const listener of [...listeners]) {
        listener(
          Object.assign(
            Object.create(null) as MessageEvent<SliceWalletProtocolValue>,
            {
              data: { type: "slice-wallet:ceremony-ready", version: 1 },
              origin,
              source: popup
            }
          )
        )
      }
    })
    return popup
  }
  const window = Object.assign(Object.create(null) as Window, {
    addEventListener: ((
      _type: "message",
      listener: (event: MessageEvent<SliceWalletProtocolValue>) => void
    ) => {
      listeners.add(listener)
    }) as Window["addEventListener"],
    crypto: globalThis.crypto,
    matchMedia: () => ({ matches: false }),
    navigator: { userAgent: "Mozilla/5.0 Chrome/140.0 Safari/537.36" },
    open: openPopup,
    removeEventListener: ((
      _type: "message",
      listener: (event: MessageEvent<SliceWalletProtocolValue>) => void
    ) => {
      listeners.delete(listener)
    }) as Window["removeEventListener"]
  })
  return { purposes, window }
}

/** Installs the policy probe fixture (built by the fork runner) at a fresh address. */
const installKernelPolicyProbe = async (label: string) => {
  const artifact = (await Bun.file(kernelPolicyProbeArtifact).json()) as {
    deployedBytecode: { object: Hex }
  }
  const probe = getAddress(
    slice(keccak256(stringToHex(`${label}-${accountSeed}`)), 12)
  )
  await createForkTestClient().setCode({
    address: probe,
    bytecode: artifact.deployedBytecode.object
  })
  return probe
}

const mineAt = async (timestamp: number) => {
  const testClient = createForkTestClient()
  await testClient.setNextBlockTimestamp({ timestamp: BigInt(timestamp) })
  await testClient.mine({ blocks: 1 })
}

runForkTests("Kernel v4 c960b42 hardening on Slice flows", () => {
  beforeAll(async () => {
    await installP256PrecompileFallback()
  })

  it("rejects a failed root enable signature before installing the permission", async () => {
    const publicClient = createForkPublicClient()
    const { account: rootAccount, credential: rootCredential } =
      await deployForkAccount()
    const deviceKey = await generateSliceWalletP256KeyPair()
    const forgedRootKey = await generateSliceWalletP256KeyPair()
    const deviceCredential = {
      credentialIdHash: sha256(
        stringToHex(`slice-kernel-v4-forged-enable-${accountSeed}`)
      ),
      publicKey: deviceKey.publicKeyHex
    }
    const signDeviceChallenge = (challenge: Hex) =>
      encodeSliceWalletSyntheticWebAuthnSignature({
        chainId: forkChain.id,
        challenge,
        key: deviceKey.privateKey,
        origin: "https://id.slice.so",
        rpId: "id.slice.so",
        usePrecompiled: false
      })
    const deviceSigner = toSliceWalletDeviceSigner({
      account: toAccount({
        address: zeroAddress,
        signMessage: ({ message }) =>
          signDeviceChallenge(
            typeof message === "string"
              ? hashMessage(message)
              : typeof message.raw === "string"
                ? message.raw
                : bytesToHex(message.raw)
          ),
        signTransaction: async () => {
          throw new Error("Device permissions cannot sign transactions.")
        },
        signTypedData: (typedData) =>
          signDeviceChallenge(hashTypedData(typedData))
      }),
      credential: deviceCredential
    })
    // The approval's digest is right and it names the root, but another
    // passkey signed it.
    const forgedConfiguration = getSliceWalletRootConfigurationHash({
      publicKey: rootCredential.publicKey,
      salt: sliceWalletRootCreationSalt
    })
    const forgedApproval = {
      configuration: forgedConfiguration,
      index: 0,
      root: rootCredential,
      signature: await signTestPasskeyApproval({
        challenge: getSliceWalletDeviceApprovalChallenge({
          account: rootAccount.address,
          approvalIndex: 0,
          configuration: forgedConfiguration,
          credential: deviceCredential
        }),
        key: forgedRootKey.privateKey,
        publicKey: forgedRootKey.publicKeyHex
      })
    }
    const deviceAccount = await createSliceWalletDeviceKernelAccount({
      account: rootAccount.address,
      accountIndex: 0n,
      approval: forgedApproval,
      chainId: forkChain.id,
      client: publicClient,
      credential: deviceCredential,
      rootCredential,
      signer: deviceSigner
    })
    const userOperation = await buildUserOperation({
      account: deviceAccount,
      calls: [{ data: "0x", to: recipient, value: 0n }]
    })
    expect(userOperation.nonce >> 248n).toBe(12n)
    const deviceStateBefore = await readSliceWalletDeviceState({
      account: rootAccount.address,
      client: publicClient,
      credential: deviceCredential
    })
    const devicePermission = deviceAccount.permission
    if (devicePermission === undefined) {
      throw new Error("The device account is missing its permission.")
    }
    const stateBefore = await getKernelPermissionInstallState({
      account: rootAccount.address,
      client: publicClient,
      permission: devicePermission
    })
    expect(stateBefore.installed).toBe(false)

    // EntryPoint discards a failed bundle, so call validateUserOp as it would
    // and keep the state: the forged signature must not have installed anything.
    const testClient = createForkTestClient()
    await testClient.impersonateAccount({ address: entryPoint09Address })
    await testClient.setBalance({
      address: entryPoint09Address,
      value: parseEther("1")
    })
    const validation = {
      abi: kernelValidateUserOpAbi,
      account: entryPoint09Address,
      address: rootAccount.address,
      args: [
        toPackedUserOperation(userOperation),
        getUserOperationHash({
          chainId: forkChain.id,
          entryPointAddress: entryPoint09Address,
          entryPointVersion: "0.9",
          userOperation
        }),
        0n
      ],
      functionName: "validateUserOp"
    } as const
    const { result } = await publicClient.simulateContract(validation)
    expect(result).toBe(1n)
    const hash = await createWalletClient({
      account: entryPoint09Address,
      chain: forkChain,
      transport: http(rpcUrl)
    }).writeContract({ ...validation, gas: 3_000_000n })
    await testClient.stopImpersonatingAccount({ address: entryPoint09Address })
    expect(
      (await publicClient.waitForTransactionReceipt({ hash })).status
    ).toBe("success")
    await expect(
      getKernelPermissionInstallState({
        account: rootAccount.address,
        client: publicClient,
        permission: devicePermission
      })
    ).resolves.toEqual(stateBefore)
    // Nor did it spend the device's install nonce: a true approval still works.
    await expect(
      readSliceWalletDeviceState({
        account: rootAccount.address,
        client: publicClient,
        credential: deviceCredential
      })
    ).resolves.toEqual(deviceStateBefore)
  }, 240_000)

  it("revokes permission authority before Kernel runs uninstall callbacks", async () => {
    const publicClient = createForkPublicClient()
    const { account: rootAccount } = await deployForkAccount()
    const probe = await installKernelPolicyProbe("lifecycle-probe")
    const permission = {
      id: slice(keccak256(probe), 0, 4),
      policies: [{ address: probe, data: "0x", kind: "device" }],
      signer: { address: probe, data: "0x" }
    } as const
    const validationId = getKernelPermissionValidationId(permission.id)
    const readValidation = () =>
      publicClient.readContract({
        abi: kernelValidationInfoAbi,
        address: rootAccount.address,
        args: [validationId],
        functionName: "validationInfo"
      })
    const readSelectorGrant = async (selector: Hex) =>
      hexToBigInt(
        (await publicClient.getStorageAt({
          address: rootAccount.address,
          slot: getKernelSelectorAllowanceSlot({ selector, validationId })
        })) ?? "0x0"
      )

    expect(
      await submitUserOperation(
        await buildUserOperation({
          account: rootAccount,
          calls: [
            {
              data: encodeKernelInstallPackagesCall(
                getKernelPermissionInstalls(permission)
              ),
              to: rootAccount.address,
              value: 0n
            }
          ]
        })
      )
    ).toBe(true)
    const installed = await readValidation()
    expect(installed).toMatchObject({
      installed: true,
      policies: [probe],
      scopedExecutionHook: zeroAddress,
      signer: probe
    })
    // The eight-byte signer data grants execute alone: the 20 zero bytes the
    // pre-c960b42 layout carried would also have granted selector 0x00000000.
    expect(await readSelectorGrant(kernelPermissionExecuteSelector)).toBe(
      BigInt(installed.nonce)
    )
    expect(await readSelectorGrant("0x00000000")).toBe(0n)

    expect(
      await submitUserOperation(
        await buildUserOperation({
          account: rootAccount,
          calls: encodeKernelPermissionUninstallCalls(
            rootAccount.address,
            permission
          )
        })
      )
    ).toBe(true)
    expect(
      await publicClient.readContract({
        abi: kernelPolicyProbeAbi,
        address: probe,
        args: [rootAccount.address],
        functionName: "snapshots"
      })
    ).toEqual([
      // Policy callback: the policy is gone while the signer still holds.
      {
        policyInstalled: false,
        signerInstalled: true,
        validationInstalled: true
      },
      // Signer callback: the permission no longer validates anything.
      {
        policyInstalled: false,
        signerInstalled: false,
        validationInstalled: false
      }
    ])
    await expect(readValidation()).resolves.toMatchObject({
      installed: false,
      policies: [],
      signer: zeroAddress
    })
  }, 240_000)

  it("refuses to uninstall the root validator through another module type", async () => {
    const publicClient = createForkPublicClient()
    const { account: rootAccount, credential } = await deployForkAccount()
    const uninstallAs = (moduleType: bigint) => ({
      data: encodeFunctionData({
        abi: kernelAccountAbi,
        args: [
          moduleType,
          sliceWalletKernelAddresses.weightedValidator,
          encodeAbiParameters(
            [{ type: "bytes" }, { type: "bytes" }],
            ["0x", "0x"]
          )
        ],
        functionName: "uninstallModule"
      }),
      to: rootAccount.address,
      value: 0n
    })

    // The executor path used to run the validator's onUninstall unchecked,
    // which erased the passkey and left the account without a root.
    for (const moduleType of [
      2n,
      kernelModuleType.validator,
      kernelModuleType.policy
    ]) {
      expect(
        await submitUserOperation(
          await buildUserOperation({
            account: rootAccount,
            calls: [uninstallAs(moduleType)]
          })
        )
      ).toBe(false)
    }
    expect(
      isSliceWalletRootOwner({
        owner: (
          await getSliceWalletRoot({
            account: rootAccount.address,
            chainId: forkChain.id,
            client: publicClient
          })
        ).owner,
        publicKey: credential.publicKey
      })
    ).toBe(true)
    expect(
      await submitUserOperation(
        await buildUserOperation({
          account: rootAccount,
          calls: [{ data: "0x", to: recipient, value: 0n }]
        })
      )
    ).toBe(true)
  }, 240_000)

  it("rejects nested executeUserOp and validateUserOp call data during validation", async () => {
    const { account: rootAccount } = await deployForkAccount()
    const execute = await rootAccount.encodeCalls([
      { data: "0x", to: recipient, value: 0n }
    ])
    for (const callData of [
      concat([
        kernelExecuteUserOpSelector,
        kernelExecuteUserOpSelector,
        execute
      ]),
      concat([kernelValidateUserOpSelector, execute]),
      concat([
        kernelExecuteUserOpSelector,
        kernelValidateUserOpSelector,
        execute
      ])
    ]) {
      const rejection = await getHandleOpsRejection(
        await buildUserOperation({ account: rootAccount, callData })
      )
      expect(rejection.errorName).toBe("FailedOpWithRevert")
      expect(rejection.reason).toStartWith("AA23")
      expect(rejection.inner).toBe(kernelUnauthorizedCallDataError)
    }
  }, 240_000)

  it("verifies one-byte ERC-1271 envelopes and opens permission signatures after validAfter", async () => {
    const publicClient = createForkPublicClient()
    const { account: rootAccount } = await deployForkAccount()
    const typedData = {
      domain: {
        chainId: forkChain.id,
        name: "Slice Kernel fork",
        verifyingContract: recipient,
        version: "1"
      },
      message: { value: 7n },
      primaryType: "Example",
      types: { Example: [{ name: "value", type: "uint256" }] }
    } as const
    const rootSignature = await rootAccount.signTypedData(typedData)
    expect(slice(rootSignature, 0, 1)).toBe("0x00")
    const typedDataHash = hashTypedData(typedData)
    expect(
      await isValidForkSignature(
        rootAccount.address,
        typedDataHash,
        rootSignature
      )
    ).toBe(true)
    // The pre-c960b42 two-byte mode and type prefix no longer parses.
    expect(
      await isValidForkSignature(
        rootAccount.address,
        typedDataHash,
        concat(["0x00", rootSignature])
      )
    ).toBe(false)

    const sessionKey = await generateSliceWalletP256KeyPair()
    const latest = Number((await publicClient.getBlock()).timestamp)
    const validAfter = latest + 600
    const validUntil = validAfter + 10
    const sessionPublicKey = hexToBytes(sessionKey.publicKeyHex)
    const signPermissionHash = (challenge: Hex) =>
      encodeSliceWalletSyntheticWebAuthnSignature({
        chainId: forkChain.id,
        challenge,
        key: sessionKey.privateKey,
        origin: "https://id.slice.so",
        rpId: "id.slice.so",
        usePrecompiled: false
      })
    const windowProbe = await installKernelPolicyProbe("window-probe")
    const window = encodeAbiParameters(
      [{ type: "uint48" }, { type: "uint48" }],
      [validAfter, validUntil]
    )
    const permission = {
      id: slice(keccak256(sessionKey.publicKeyHex), 0, 4),
      policies: [
        {
          address: sliceWalletKernelAddresses.timestampPolicy,
          data: window,
          kind: "timestamp"
        },
        { address: windowProbe, data: window, kind: "device" }
      ],
      signer: {
        account: toAccount({
          address: zeroAddress,
          signMessage: ({ message }) => {
            if (typeof message === "string" || typeof message.raw !== "string")
              throw new Error("Expected a raw hash.")
            return signPermissionHash(message.raw)
          },
          signTransaction: async () => {
            throw new Error("Permissions cannot sign transactions.")
          },
          signTypedData: async () => {
            throw new Error("Permissions sign Kernel hashes only.")
          }
        }),
        address: sliceWalletKernelAddresses.webAuthnSigner,
        data: encodeAbiParameters(
          [
            {
              components: [
                { name: "pubKeyX", type: "uint256" },
                { name: "pubKeyY", type: "uint256" }
              ],
              type: "tuple"
            },
            { type: "bytes32" }
          ],
          [
            {
              pubKeyX: hexToBigInt(bytesToHex(sessionPublicKey.slice(1, 33))),
              pubKeyY: hexToBigInt(bytesToHex(sessionPublicKey.slice(33, 65)))
            },
            keccak256(sessionKey.publicKeyHex)
          ]
        ),
        stubSignature: "0x"
      }
    } as const satisfies SliceKernelPermission
    expect(
      await submitUserOperation(
        await buildUserOperation({
          account: rootAccount,
          calls: [
            {
              data: encodeKernelInstallPackagesCall(
                getKernelPermissionInstalls(permission)
              ),
              to: rootAccount.address,
              value: 0n
            }
          ]
        })
      )
    ).toBe(true)
    const message = "Slice Kernel v4 permission window"
    const permissionSignature = await signKernelPermissionMessage({
      account: rootAccount.address,
      chainId: forkChain.id,
      message,
      permission
    })
    expect(slice(permissionSignature, 0, 5)).toBe(
      concat(["0x02", permission.id])
    )
    const messageHash = hashMessage(message)
    // ZeroDev's TimestampPolicy bounds UserOperations only: its ERC-1271
    // check returns no window, so the probe supplies one here.
    expect(
      await publicClient.readContract({
        abi: timestampPolicyAbi,
        account: rootAccount.address,
        address: sliceWalletKernelAddresses.timestampPolicy,
        args: [
          pad(permission.id, { dir: "right", size: 32 }),
          rootAccount.address,
          messageHash,
          "0x"
        ],
        functionName: "checkSignaturePolicy"
      })
    ).toBe(0n)
    const validAt = async (timestamp: number) => {
      await mineAt(timestamp)
      return isValidForkSignature(
        rootAccount.address,
        messageHash,
        permissionSignature
      )
    }
    // Kernel now checks ERC-1271 validity as EntryPoint v0.9 checks
    // UserOperations: (validAfter, validUntil].
    expect(await validAt(validAfter)).toBe(false)
    expect(await validAt(validAfter + 1)).toBe(true)
    expect(
      await isValidForkSignature(
        rootAccount.address,
        messageHash,
        concat(["0x00", permissionSignature])
      )
    ).toBe(false)
    expect(await validAt(validUntil)).toBe(true)
    expect(await validAt(validUntil + 1)).toBe(false)
  }, 240_000)
  it("validates what an app's personal_sign and eth_signTypedData_v4 return from the root ceremony, before and after deployment", async () => {
    const publicClient = createForkPublicClient()
    const {
      account: rootAccount,
      credential,
      initConfig,
      keyPair
    } = await createForkAccount()
    const ceremony = createRootCeremonyWindow(keyPair)
    // The account the provider signs with: Slice ID's ceremony holds the key.
    const account = await createSliceWalletCeremonyKernelAccount({
      address: rootAccount.address,
      chainId: forkChain.id,
      client: publicClient,
      credential,
      initConfig,
      window: ceremony.window
    })
    // As the provider receives them: the message's bytes, and the typed
    // data's JSON as viem's `signTypedData` serializes it.
    const message = { raw: stringToHex("Sign in to app") }
    const permit = {
      domain: {
        chainId: forkChain.id,
        name: "USD Coin",
        verifyingContract: recipient,
        version: "2"
      },
      message: {
        deadline: 2n ** 256n - 1n,
        nonce: 0n,
        owner: rootAccount.address,
        spender: submitter.address,
        value: 321n
      },
      primaryType: "Permit",
      types: {
        Permit: [
          { name: "owner", type: "address" },
          { name: "spender", type: "address" },
          { name: "value", type: "uint256" },
          { name: "nonce", type: "uint256" },
          { name: "deadline", type: "uint256" }
        ]
      }
    } as const
    const permitJson = serializeTypedData({
      ...permit,
      types: {
        EIP712Domain: getTypesForEIP712Domain({ domain: permit.domain }),
        ...permit.types
      }
    } as TypedDataDefinition)
    const sign = async () => ({
      message: await account.signMessage({ message }),
      permit: await account.signTypedData(JSON.parse(permitJson))
    })

    // Not deployed: ERC-6492 verifiers deploy the account, then ask it.
    const counterfactual = await sign()
    await expect(
      publicClient.verifyMessage({
        address: account.address,
        message,
        signature: counterfactual.message
      })
    ).resolves.toBe(true)
    await expect(
      publicClient.verifyTypedData({
        ...permit,
        address: account.address,
        signature: counterfactual.permit
      })
    ).resolves.toBe(true)

    await depositToEntryPoint(rootAccount.address)
    expect(
      await submitUserOperation(
        await buildUserOperation({
          account: rootAccount,
          calls: [{ data: "0x", to: recipient, value: 0n }],
          factoryArgs: await rootAccount.getFactoryArgs()
        })
      )
    ).toBe(true)

    // Deployed: the account's own ERC-1271, for the hash the app verifies.
    const deployed = await sign()
    expect(
      await isValidForkSignature(
        account.address,
        hashMessage(message),
        deployed.message
      )
    ).toBe(true)
    expect(
      await isValidForkSignature(
        account.address,
        hashTypedData(permit),
        deployed.permit
      )
    ).toBe(true)
    // One ceremony, so one passkey prompt, per signature: each a Kernel
    // envelope the ceremony shows the source of.
    expect(ceremony.purposes).toEqual([
      "typed_data",
      "typed_data",
      "typed_data",
      "typed_data"
    ])
  }, 240_000)
  it("finds an uninstalled checkout key removed before any bundler call; Kernel refuses its raw signature with InvalidVid", async () => {
    const publicClient = createForkPublicClient()
    const { account: rootAccount, credential: rootCredential } =
      await deployForkAccount()
    const sessionKey = await generateSliceWalletP256KeyPair()
    const coSigner = privateKeyToAccount(generatePrivateKey())
    const usdc = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" satisfies Address
    const productsModule = getProductsModuleAddress(forkChain.id)
    const blockTimestamp = Number((await publicClient.getBlock()).timestamp)
    const policy = createSliceCheckoutPolicyDescriptor({
      account: rootAccount.address,
      chainId: forkChain.id,
      expiresAt: blockTimestamp + 86_400,
      startsAt: blockTimestamp - 60
    })
    const session = {
      account: rootAccount.address,
      chainId: forkChain.id,
      checkout: {
        allowanceUsdMicros: "1000000"
      },
      coSignerAddress: coSigner.address,
      expiresAt: policy.validUntil,
      grantKind: "checkout",
      permissionId: getWalletPermissionId(policy, sessionKey.signerId),
      policy,
      publicKey: sessionKey.publicKeyHex,
      signerId: sessionKey.signerId
    } satisfies SliceWalletFrameSession
    const approve = {
      data: encodeFunctionData({
        abi: erc20Abi,
        args: [productsModule, 1n],
        functionName: "approve"
      }),
      to: usdc,
      value: 0n
    } as const

    // A payment installs the key with the root, without an enable approval;
    // the root later uninstalls it.
    const beforeInstall = await getSliceWalletExecutionKeyState({
      client: publicClient,
      session
    })
    expect(
      await submitUserOperation(
        await buildUserOperation({
          account: rootAccount,
          calls: [encodeSliceWalletPermissionInstallCall(session)]
        })
      )
    ).toBe(true)
    const afterInstall = await getSliceWalletExecutionKeyState({
      client: publicClient,
      session
    })
    // A root install spends no enable approval: the install nonce stays.
    expect(afterInstall).toEqual({
      installNonce: beforeInstall.installNonce,
      status: "installed"
    })
    const { calls: uninstall } = await buildSliceWalletPermissionUninstallCalls(
      { account: rootAccount.address, client: publicClient, session }
    )
    expect(
      await submitUserOperation(
        await buildUserOperation({ account: rootAccount, calls: uninstall })
      )
    ).toBe(true)
    await expect(
      getSliceWalletExecutionKeyState({ client: publicClient, session })
    ).resolves.toEqual({
      installNonce: beforeInstall.installNonce,
      status: "removed"
    })

    const bundlerUrl = process.env.KERNEL_PASSKEY_FORK_BUNDLER_URL
    if (bundlerUrl === undefined) {
      throw new Error("KERNEL_PASSKEY_FORK_BUNDLER_URL is required.")
    }
    const bundlerRequests: string[] = []
    const bundlerTransport = http(bundlerUrl)({ chain: forkChain })
    const bundlerClient = createBundlerClient({
      chain: forkChain,
      client: publicClient,
      transport: custom({
        request: async (request) => {
          bundlerRequests.push(request.method)
          return bundlerTransport.request(request)
        }
      })
    })
    const frameRequests: string[] = []
    const removals: unknown[] = []
    const coSignerRequests: string[] = []
    const executionAccount = await createSliceWalletPermissionAccount({
      accountIndex: 0n,
      address: rootAccount.address,
      checkoutCoSigner: {
        coSign: async () => {
          coSignerRequests.push("coSign")
          throw new Error("A removed key must not be co-signed.")
        },
        createChallenge: async () => {
          coSignerRequests.push("createChallenge")
          throw new Error("A removed key must not ask the co-signer.")
        }
      },
      client: publicClient,
      credential: rootCredential,
      walletPermissionId: "kernel-v4-removed-checkout",
      frameClient: {
        destroy: () => {},
        request: async (request) => {
          frameRequests.push(request.method)
          throw new Error("A removed key must not be signed with.")
        }
      },
      mode: "checkout",
      onExecutionKeyRemoved: (removal) => {
        removals.push(removal)
      },
      session
    })
    await expect(
      bundlerClient.sendUserOperation({
        account: executionAccount,
        calls: [approve]
      })
    ).rejects.toBeInstanceOf(SliceWalletExecutionKeyRemovedError)
    expect(bundlerRequests).toEqual([])
    expect(frameRequests).toEqual([])
    expect(coSignerRequests).toEqual([])
    expect(removals).toEqual([
      {
        permissionId: session.permissionId,
        state: { installNonce: expect.any(BigInt), status: "removed" }
      }
    ])

    // The same key's raw signature, without enable mode: Kernel no longer
    // knows its validation, and the bundler reports why.
    const fees = await publicClient.estimateFeesPerGas()
    const rawOperation = {
      callData: await rootAccount.encodeCalls([approve]),
      callGasLimit: 2_000_000n,
      maxFeePerGas: fees.maxFeePerGas ?? parseGwei("1"),
      maxPriorityFeePerGas: fees.maxPriorityFeePerGas ?? parseGwei("0.1"),
      nonce:
        getKernelPermissionNonceKey({ permissionId: session.permissionId }) <<
        64n,
      preVerificationGas: 250_000n,
      sender: rootAccount.address,
      signature: encodeKernelPermissionSignature({
        policySignatures: toWalletPermissionPolicies(policy).map(() => "0x"),
        signerSignature: `0x${"11".repeat(64)}${"22".repeat(65)}${"00".repeat(6)}`
      }),
      verificationGasLimit: 2_000_000n
    } satisfies UserOperation<"0.9">
    const rejection = await getHandleOpsRejection(rawOperation)
    expect(rejection.errorName).toBe("FailedOpWithRevert")
    expect(rejection.reason).toStartWith("AA23")
    // InvalidVid(bytes21)
    expect(rejection.inner?.slice(0, 10)).toBe("0x3ac16123")
    const estimate = await bundlerTransport
      .request({
        method: "eth_estimateUserOperationGas",
        params: [formatUserOperationRequest(rawOperation), entryPoint09Address]
      })
      .then(
        () => null,
        (error: Error) => error
      )
    expect(estimate?.message).toContain("AA23 reverted 0x3ac16123")
    expect(getSliceWalletPermissionUnavailableReason(estimate as Error)).toBe(
      "revoked"
    )
  }, 240_000)
})
