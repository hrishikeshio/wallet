import {
  type Address,
  createPublicClient,
  createWalletClient,
  decodeEventLog,
  formatEther,
  isAddressEqual,
  type LocalAccount,
  parseGwei
} from "viem"
import { entryPoint09Abi } from "viem/account-abstraction"
import { resolveSliceWalletDeployment } from "../protocol/kernel"
import {
  sliceWalletRecoveryOperationGas,
  submitRecoveryHandleOps
} from "../recovery"
import { getSliceWalletRootValidatorPublicKey } from "../rootValidator"
import { createSliceWalletEoaRotationPayer } from "../rotation/payers"
import type {
  CreateSliceWalletRecoveryRuntimeParameters,
  SliceWalletRecoveryChain,
  SliceWalletRecoveryFunding
} from "../types/recoveryRuntime"

/**
 * The gas limit of every `handleOps` the payer sends: a recovery
 * operation's limits and EntryPoint's overhead.
 */
const handleOpsGas = 7_000_000n

/**
 * One chain a recovery rotates the root on: its reads, and the payer that
 * sends every transaction there from its own address. The same account,
 * created the same way, lives at the same address on every chain; where it
 * has no code yet, the payer deploys its authenticated creation first.
 * Nothing is read here: a chain whose RPC doesn't answer is found out by
 * its first read, and leaves the other chains alone.
 */
export const connectSliceWalletRecoveryChain = ({
  account,
  chainId,
  connect,
  factoryVersion,
  payer
}: {
  account: Address
  chainId: number
  connect: CreateSliceWalletRecoveryRuntimeParameters["connect"]
  factoryVersion: string
  /** Pays every transaction: the recovery key, or the host's key. */
  payer: LocalAccount
}): SliceWalletRecoveryChain => {
  const network = connect(chainId)
  const publicClient = createPublicClient({
    chain: network.chain,
    transport: network.transport
  })
  // Checked once it answers; a failed check is made again by the next read.
  let served: Promise<void> | null = null
  const verify = () => {
    served ??= publicClient.getChainId().then(
      (id) => {
        if (id !== chainId)
          throw new Error(
            `The RPC for ${network.chain.name} does not serve chain ${chainId}.`
          )
      },
      (error: unknown) => {
        served = null
        throw error
      }
    )
    return served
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
    publicClient,
    readDeployed,
    readRootPublicKey,
    signerModule,
    submit,
    verify
  }
}
