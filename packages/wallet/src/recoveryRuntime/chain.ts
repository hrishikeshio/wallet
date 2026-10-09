import {
  type Address,
  createPublicClient,
  createWalletClient,
  decodeEventLog,
  formatEther,
  type Hex,
  isAddressEqual,
  type LocalAccount,
  nonceManager,
  parseGwei,
  type WalletClient,
  zeroAddress
} from "viem"
import { entryPoint09Abi, entryPoint09Address } from "viem/account-abstraction"
import { privateKeyToAccount } from "viem/accounts"
import {
  buildRecoveryPermissionInitConfig,
  readSliceWalletRecoveryConfigurationEpoch,
  type SliceKernelInstall,
  type SliceWalletRecoveryGuardians,
  sliceRecoveryTimelockDelaySec,
  sliceRecoveryTimelockExpirationSec
} from "../protocol/index"
import { resolveSliceWalletDeployment } from "../protocol/kernel"
import {
  createRecoveryPermissionAccount,
  depositRecoveryEntryPoint,
  getRecoveryConfig,
  submitRecoveryHandleOps
} from "../recovery"
import {
  createSliceWalletRegisteredKernelAccount,
  getSliceWalletRootValidatorPublicKey
} from "../rootValidator"
import type {
  CreateSliceWalletRecoveryRuntimeParameters,
  SliceWalletRecoveryChain,
  SliceWalletRecoveryConfig,
  SliceWalletRecoveryFunding
} from "../types/recoveryRuntime"
import { createSliceWalletRecoveryWalletSigner } from "./wallet"

const recoveryGas = {
  callGasLimit: 700_000n,
  preVerificationGas: 150_000n,
  verificationGasLimit: 3_000_000n
}
const outerGas = 7_000_000n

const sameInstall = (left: SliceKernelInstall, right: SliceKernelInstall) =>
  left.moduleType === right.moduleType &&
  isAddressEqual(left.module, right.module) &&
  left.moduleData.toLowerCase() === right.moduleData.toLowerCase() &&
  left.internalData.toLowerCase() === right.internalData.toLowerCase()

/** The recovery a counterfactual account's creation would install. */
const counterfactualConfig = (installed: boolean): SliceWalletRecoveryConfig =>
  installed
    ? {
        delaySec: sliceRecoveryTimelockDelaySec,
        expirationSec: sliceRecoveryTimelockExpirationSec,
        guardian: zeroAddress,
        initialized: true
      }
    : {
        delaySec: 0,
        expirationSec: 0,
        guardian: zeroAddress,
        initialized: false
      }

/**
 * One chain a recovery rotates the root on: its reads, the recovery signer's
 * transactions there and the account's recovery permission there. The same
 * account, created the same way, lives at the same address on every chain;
 * where it has no code yet, its first recovery operation deploys it.
 */
export const connectSliceWalletRecoveryChain = async ({
  account,
  accountIndex,
  chainId,
  connect,
  factoryVersion,
  guardianAddress,
  initialConfig,
  recoveryGuardians,
  recoveryPrivateKey,
  registeredRootCredential,
  wallet
}: {
  account: Address
  accountIndex: number
  chainId: number
  connect: CreateSliceWalletRecoveryRuntimeParameters["connect"]
  factoryVersion: string
  /** The guardian that signs and pays: the recovery key, or a wallet. */
  guardianAddress: Address
  initialConfig: readonly SliceKernelInstall[]
  /** The account's guardians; the signing one must reach the threshold alone. */
  recoveryGuardians: SliceWalletRecoveryGuardians
  recoveryPrivateKey: Hex | null
  registeredRootCredential: { credentialIdHash: Hex; publicKey: Hex }
  /** The user's own wallet, when it signs and pays instead of a key. */
  wallet:
    | Parameters<typeof createSliceWalletRecoveryWalletSigner>[0]["provider"]
    | null
}): Promise<SliceWalletRecoveryChain> => {
  const network = connect(chainId)
  const publicClient = createPublicClient({
    chain: network.chain,
    transport: network.transport
  })
  if ((await publicClient.getChainId()) !== chainId) {
    throw new Error(
      `The RPC for ${network.chain.name} does not serve chain ${chainId}.`
    )
  }
  // The guardian signs every recovery operation and pays for it: the
  // recovery key in this page, or the user's own wallet.
  let recoveryEoa: LocalAccount
  let walletClient: WalletClient
  let prepareTransaction = async () => {}
  if (wallet !== null) {
    const signer = createSliceWalletRecoveryWalletSigner({
      address: guardianAddress,
      chain: network.chain,
      provider: wallet
    })
    recoveryEoa = signer.account
    walletClient = signer.walletClient
    prepareTransaction = signer.prepareTransaction
  } else {
    if (recoveryPrivateKey === null) {
      throw new Error("The recovery key is missing.")
    }
    // Sends are sequential (a deposit, then the operation); the nonce manager
    // keeps them ordered even when the RPC answers a nonce read from a cache.
    recoveryEoa = privateKeyToAccount(recoveryPrivateKey, { nonceManager })
    walletClient = createWalletClient({
      account: recoveryEoa,
      chain: network.chain,
      transport: network.transport
    })
  }
  if (!isAddressEqual(recoveryEoa.address, guardianAddress)) {
    throw new Error("The recovery signer does not match its private key.")
  }
  const recoveryInit = await buildRecoveryPermissionInitConfig({
    chainId,
    client: publicClient,
    factoryVersion,
    recoveryGuardians
  })
  const rootAccount = await createSliceWalletRegisteredKernelAccount({
    address: account,
    chainId,
    client: publicClient,
    credential: registeredRootCredential,
    factoryVersion,
    index: BigInt(accountIndex),
    initConfig: initialConfig
  })
  if (rootAccount.address.toLowerCase() !== account.toLowerCase()) {
    throw new Error("The recovery key does not derive its wallet account.")
  }
  const permissionId = recoveryInit.permissionId
  const signerModule = resolveSliceWalletDeployment({ chainId, factoryVersion })
    .manifest.contracts.weightedEcdsaSigner.address
  const recoveryAccount = await createRecoveryPermissionAccount({
    address: account,
    accountIndex: BigInt(accountIndex),
    chainId,
    client: publicClient,
    credential: registeredRootCredential,
    factoryVersion,
    // An account its first operation deploys installs the guardians then,
    // at epoch 1; a deployed one holds its current epoch.
    getConfigurationEpoch: async () => {
      const code = await publicClient.getCode({ address: account })
      return code === undefined || code === "0x"
        ? 1n
        : readSliceWalletRecoveryConfigurationEpoch({
            account,
            client: publicClient,
            permissionId,
            signerModule
          })
    },
    getCounterfactualFactoryArgs: () =>
      rootAccount.getCounterfactualFactoryArgs(),
    guardian: recoveryEoa,
    recoveryGuardians
  })
  if (recoveryAccount.recoveryPermissionId !== permissionId) {
    throw new Error("The recovery key does not match the installed permission.")
  }
  // Created with this recovery, the account installs it when it deploys.
  const createdWithRecovery = recoveryInit.initConfig.every((install) =>
    initialConfig.some((candidate) => sameInstall(candidate, install))
  )

  const readDeployed = async () => {
    const code = await publicClient.getCode({ address: account })
    return code !== undefined && code !== "0x"
  }
  const readConfig = async (deployed: boolean) =>
    deployed
      ? getRecoveryConfig({ account, client: publicClient, permissionId })
      : counterfactualConfig(createdWithRecovery)
  /** The root passkey's key; none before the account is deployed here. */
  const readRootPublicKey = async () =>
    (await readDeployed())
      ? getSliceWalletRootValidatorPublicKey({
          account,
          chainId,
          client: publicClient,
          factoryVersion
        })
      : null

  const getFunding = async (): Promise<SliceWalletRecoveryFunding> => {
    const fees = await publicClient.estimateFeesPerGas()
    const maxFeePerGas = fees.maxFeePerGas ?? parseGwei("1")
    const maxPriorityFeePerGas = fees.maxPriorityFeePerGas ?? parseGwei("0.1")
    const accountDeposit = await publicClient.readContract({
      abi: entryPoint09Abi,
      address: entryPoint09Address,
      args: [account],
      functionName: "balanceOf"
    })
    const targetDeposit =
      (recoveryGas.callGasLimit +
        recoveryGas.preVerificationGas +
        recoveryGas.verificationGasLimit) *
      maxFeePerGas *
      2n
    const depositShortfall =
      accountDeposit >= targetDeposit ? 0n : targetDeposit - accountDeposit
    const outerGasCost = outerGas * maxFeePerGas * 2n
    return {
      depositShortfall,
      maxFeePerGas,
      maxPriorityFeePerGas,
      operationGas: recoveryGas,
      requiredEoaBalance: depositShortfall + outerGasCost
    }
  }

  /** Every transaction re-checks the payer's balance and names the shortfall. */
  const fundTransaction = async () => {
    const funding = await getFunding()
    const balance = await publicClient.getBalance({
      address: recoveryEoa.address
    })
    if (balance < funding.requiredEoaBalance) {
      throw new Error(
        `Fund ${recoveryEoa.address} with at least ${formatEther(
          funding.requiredEoaBalance - balance
        )} ETH on ${network.chain.name}.`
      )
    }
    return funding
  }

  const fundDeposit = async (depositShortfall: bigint) => {
    if (depositShortfall === 0n) return
    await prepareTransaction()
    const hash = await depositRecoveryEntryPoint({
      account,
      value: depositShortfall,
      walletClient
    })
    await publicClient.waitForTransactionReceipt({
      checkReplacement: false,
      hash
    })
  }

  const toUserOperationGas = (funding: SliceWalletRecoveryFunding) => ({
    ...recoveryGas,
    maxFeePerGas: funding.maxFeePerGas,
    maxPriorityFeePerGas: funding.maxPriorityFeePerGas
  })

  const submit = async (
    userOperation: Parameters<
      typeof submitRecoveryHandleOps
    >[0]["userOperation"],
    /** Runs once the transaction is sent, before its receipt. */
    onSent?: (hash: Hex) => void
  ) => {
    await prepareTransaction()
    const hash = await submitRecoveryHandleOps({
      beneficiary: recoveryEoa.address,
      gas: outerGas,
      userOperation,
      walletClient
    })
    onSent?.(hash)
    // Receipts only: a read-only RPC may not serve transactions by hash.
    const receipt = await publicClient.waitForTransactionReceipt({
      checkReplacement: false,
      hash
    })
    if (receipt.status !== "success") {
      throw new Error("EntryPoint recovery transaction reverted.")
    }
    const operation = receipt.logs
      .map((log) => {
        try {
          return decodeEventLog({
            abi: entryPoint09Abi,
            data: log.data,
            topics: log.topics
          })
        } catch {
          return null
        }
      })
      .find((event) => event?.eventName === "UserOperationEvent")
    if (
      operation?.eventName !== "UserOperationEvent" ||
      !operation.args.success
    ) {
      throw new Error("EntryPoint recovery user operation failed.")
    }
    return hash
  }

  return {
    chain: network.chain,
    chainId,
    fundDeposit,
    fundTransaction,
    getFunding,
    permissionId,
    publicClient,
    readConfig,
    readDeployed,
    readRootPublicKey,
    recoveryAccount,
    recoveryEoa,
    submit,
    toUserOperationGas
  }
}
