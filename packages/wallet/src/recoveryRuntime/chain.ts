import {
  type Address,
  createPublicClient,
  createWalletClient,
  decodeEventLog,
  formatEther,
  isAddressEqual,
  type LocalAccount,
  parseGwei,
  zeroAddress
} from "viem"
import { entryPoint09Abi } from "viem/account-abstraction"
import {
  readSliceWalletRecoveryConfigurationEpoch,
  readSliceWalletRecoveryGuardians,
  sliceRecoveryTimelockDelaySec,
  sliceRecoveryTimelockExpirationSec
} from "../protocol/index"
import {
  getKernelEntryPointNonce,
  resolveSliceWalletDeployment,
  splitKernelNonce
} from "../protocol/kernel"
import {
  getRecoveryConfig,
  getSliceWalletRecoveryNonceKey,
  sliceWalletRecoveryOperationGas,
  submitRecoveryHandleOps
} from "../recovery"
import { getSliceWalletRootValidatorPublicKey } from "../rootValidator"
import { createSliceWalletEoaRotationPayer } from "../rotation/payers"
import type {
  CreateSliceWalletRecoveryRuntimeParameters,
  SliceWalletRecoveryChain,
  SliceWalletRecoveryConfig,
  SliceWalletRecoveryFunding
} from "../types/recoveryRuntime"

/**
 * The gas limit of every `handleOps` the payer sends: a recovery
 * operation's limits, EntryPoint's overhead, and room for a replayed change.
 */
const handleOpsGas = 7_000_000n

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
 * One chain a recovery rotates the root on: its reads, and the payer that
 * sends every transaction there from its own address. The same account,
 * created the same way, lives at the same address on every chain; where it
 * has no code yet, the payer deploys it before replaying its log.
 */
export const connectSliceWalletRecoveryChain = async ({
  account,
  chainId,
  connect,
  createdWithRecovery,
  factoryVersion,
  payer,
  permissionId
}: {
  account: Address
  chainId: number
  connect: CreateSliceWalletRecoveryRuntimeParameters["connect"]
  /** The account's creation installs recovery. */
  createdWithRecovery: boolean
  factoryVersion: string
  /** Pays every transaction: the recovery key, or the host's key. */
  payer: LocalAccount
  permissionId: `0x${string}`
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
  const walletClient = createWalletClient({
    account: payer,
    chain: network.chain,
    transport: network.transport
  })
  const deployment = resolveSliceWalletDeployment({ chainId, factoryVersion })
  const signerModule = deployment.manifest.contracts.weightedEcdsaSigner.address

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
    return {
      maxFeePerGas,
      operationGas: {
        callGasLimit: sliceWalletRecoveryOperationGas.callGasLimit,
        preVerificationGas: sliceWalletRecoveryOperationGas.preVerificationGas,
        verificationGasLimit:
          sliceWalletRecoveryOperationGas.verificationGasLimit
      },
      requiredEoaBalance: handleOpsGas * maxFeePerGas * 2n
    }
  }

  const assertFunded = async (transactions = 1) => {
    const [funding, balance] = await Promise.all([
      getFunding(),
      publicClient.getBalance({ address: payer.address })
    ])
    const required = funding.requiredEoaBalance * BigInt(transactions)
    if (balance < required) {
      throw new Error(
        `Fund ${payer.address} with at least ${formatEther(
          required - balance
        )} ETH on ${network.chain.name}.`
      )
    }
    return funding
  }

  /** A chain-bound operation (the recovered root's, on this chain alone). */
  const submit: SliceWalletRecoveryChain["submit"] = async (userOperation) => {
    const hash = await submitRecoveryHandleOps({
      beneficiary: payer.address,
      gas: handleOpsGas,
      userOperation,
      walletClient
    })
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
      !operation.args.success ||
      !isAddressEqual(operation.args.sender, account)
    ) {
      throw new Error("EntryPoint recovery user operation failed.")
    }
    return hash
  }

  return {
    assertFunded,
    chain: network.chain,
    chainId,
    getFunding,
    payer: createSliceWalletEoaRotationPayer({
      account,
      chainId,
      client: publicClient,
      gas: handleOpsGas,
      walletClient
    }),
    permissionId,
    publicClient,
    readConfig,
    readConfigurationEpoch: () =>
      readSliceWalletRecoveryConfigurationEpoch({
        account,
        client: publicClient,
        permissionId,
        signerModule
      }),
    readDeployed,
    readGuardians: () =>
      readSliceWalletRecoveryGuardians({
        account,
        client: publicClient,
        permissionId,
        signerModule
      }),
    readRecoverySequence: async () =>
      splitKernelNonce(
        await getKernelEntryPointNonce({
          account,
          client: publicClient,
          key: getSliceWalletRecoveryNonceKey(permissionId)
        })
      ).sequence,
    readRootPublicKey,
    signerModule,
    submit
  }
}
