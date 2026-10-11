import {
  type Account,
  type Address,
  type Chain,
  decodeEventLog,
  formatEther,
  type Hex,
  hexToBigInt,
  isAddressEqual,
  type Transport,
  type WalletClient
} from "viem"
import {
  createBundlerClient,
  entryPoint09Abi,
  entryPoint09Address,
  formatUserOperationRequest,
  toPackedUserOperation
} from "viem/account-abstraction"
import {
  estimateFeesPerGas,
  getBalance,
  readContract,
  waitForTransactionReceipt
} from "viem/actions"
import { getAction } from "viem/utils"
import { assertSliceWalletExecutionSafety } from "../executionSafety"
import { resolveSliceWalletDeployment } from "../protocol/kernel"
import type { SliceWalletPublicClient } from "../types/account"
import type {
  SliceWalletAccountCreation,
  SliceWalletReplayableUserOperation,
  SliceWalletRotationPayer
} from "../types/rotation"
import { assertSliceWalletAccountCreation } from "./creation"
import {
  SliceWalletRotationRelayRequiredError,
  SliceWalletRotationUnfundedError
} from "./errors"
import {
  assertSliceWalletReplayableUserOperation,
  getSliceWalletReplayableEntryPointHash,
  getSliceWalletReplayablePrefund,
  toSliceWalletReplayableViemUserOperation
} from "./operation"

const readDeposit = (client: SliceWalletPublicClient, account: Address) =>
  getAction(
    client,
    readContract,
    "readContract"
  )({
    abi: entryPoint09Abi,
    address: entryPoint09Address,
    args: [account],
    functionName: "balanceOf"
  })

/** Raised before a payer signs anything outside what it pays for. */
export class SliceWalletRotationPayerRefusalError extends Error {
  constructor(message: string) {
    super(message)
    this.name = "SliceWalletRotationPayerRefusalError"
  }
}

/**
 * What a payer may be asked to submit: a replayable operation of its own
 * account, within the chain's gas safety envelope, so a forged operation
 * can't make it fund an outsized prefund.
 */
const assertPayableOperation = ({
  account,
  chainId,
  userOperation
}: {
  account: Address
  chainId: number
  userOperation: SliceWalletReplayableUserOperation
}) => {
  try {
    assertSliceWalletReplayableUserOperation(userOperation)
    assertSliceWalletExecutionSafety({ chainId, userOperation })
  } catch (error) {
    throw new SliceWalletRotationPayerRefusalError(
      error instanceof Error ? error.message : String(error)
    )
  }
  if (!isAddressEqual(userOperation.sender, account)) {
    throw new SliceWalletRotationPayerRefusalError(
      "The operation is for another account than the payer pays for."
    )
  }
}

/** The chain's canonical EntryPoint: the only contract a payer calls. */
const assertCanonicalEntryPoint = (chainId: number) => {
  if (
    !isAddressEqual(
      resolveSliceWalletDeployment({ chainId }).entryPoint.address,
      entryPoint09Address
    )
  ) {
    throw new SliceWalletRotationPayerRefusalError(
      `Chain ${chainId}'s EntryPoint is not the canonical v0.9 one.`
    )
  }
}

/**
 * An externally owned account pays for one account's changes: it sends
 * KernelFactory's deploy call, tops up the account's EntryPoint deposit to
 * the operation's prefund and submits `handleOps` itself, so no bundler or
 * paymaster is involved and an operation lands whatever its fees. Recovery
 * pays this way, from the recovery key or the recovery wallet. Every call it
 * signs goes to Slice's KernelFactory or the canonical EntryPoint, for
 * `account` alone: a forged creation or operation can't direct its key
 * elsewhere.
 */
export const createSliceWalletEoaRotationPayer = ({
  account,
  chainId,
  client,
  gas = 7_000_000n,
  prepareTransaction = async () => {},
  walletClient
}: {
  /** The account it pays for. */
  account: Address
  chainId: number
  client: SliceWalletPublicClient
  /** The `handleOps` transaction's gas limit. */
  gas?: bigint
  /** Readies the wallet before each transaction (e.g. switches network). */
  prepareTransaction?: () => Promise<void>
  walletClient: WalletClient<Transport, Chain, Account>
}): SliceWalletRotationPayer => {
  assertCanonicalEntryPoint(chainId)
  const payer = walletClient.account
  const confirm = async (hash: Hex) => {
    const receipt = await getAction(
      client,
      waitForTransactionReceipt,
      "waitForTransactionReceipt"
    )({ checkReplacement: false, hash })
    if (receipt.status !== "success")
      throw new Error(`Transaction ${hash} reverted on chain ${chainId}.`)
    return receipt
  }
  return {
    deploy: async (creation: SliceWalletAccountCreation) => {
      try {
        assertSliceWalletAccountCreation({ account, chainId, creation })
      } catch (error) {
        throw new SliceWalletRotationPayerRefusalError(
          error instanceof Error ? error.message : String(error)
        )
      }
      await prepareTransaction()
      await confirm(
        await walletClient.sendTransaction({
          account: payer,
          chain: walletClient.chain,
          data: creation.factoryData,
          to: creation.factory
        })
      )
    },
    submit: async (userOperation) => {
      assertPayableOperation({ account, chainId, userOperation })
      const fees = await getAction(
        client,
        estimateFeesPerGas,
        "estimateFeesPerGas"
      )({ chain: client.chain }).catch(() => null)
      const gasPrice = fees?.maxFeePerGas ?? userOperation.maxFeePerGas
      const deposit = await readDeposit(client, account)
      const prefund = getSliceWalletReplayablePrefund(userOperation)
      const shortfall = prefund > deposit ? prefund - deposit : 0n
      const required = shortfall + gas * gasPrice
      const balance = await getAction(
        client,
        getBalance,
        "getBalance"
      )({ address: payer.address })
      if (balance < required) {
        throw new SliceWalletRotationUnfundedError({
          chainId,
          message: `Fund ${payer.address} with at least ${formatEther(required - balance)} ETH on ${walletClient.chain.name}.`,
          shortfall: required - balance
        })
      }
      if (shortfall > 0n) {
        await prepareTransaction()
        await confirm(
          await walletClient.writeContract({
            abi: entryPoint09Abi,
            account: payer,
            address: entryPoint09Address,
            args: [account],
            chain: walletClient.chain,
            functionName: "depositTo",
            value: shortfall
          })
        )
      }
      await prepareTransaction()
      const receipt = await confirm(
        await walletClient.writeContract({
          abi: entryPoint09Abi,
          account: payer,
          address: entryPoint09Address,
          args: [
            [
              toPackedUserOperation(
                toSliceWalletReplayableViemUserOperation(userOperation)
              )
            ],
            payer.address
          ],
          chain: walletClient.chain,
          functionName: "handleOps",
          gas
        })
      )
      const hash = getSliceWalletReplayableEntryPointHash({
        chainId,
        userOperation
      })
      const event = receipt.logs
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
        .find(
          (decoded) =>
            decoded?.eventName === "UserOperationEvent" &&
            decoded.args.userOpHash.toLowerCase() === hash.toLowerCase()
        )
      if (event?.eventName !== "UserOperationEvent")
        throw new Error(`The operation was not included on chain ${chainId}.`)
      return {
        blockNumber: receipt.blockNumber,
        success: event.args.success,
        transactionHash: receipt.transactionHash
      }
    }
  }
}

/**
 * The account pays its own operation through a bundler, from its balance or
 * EntryPoint deposit. It can't deploy itself: initCode is part of the signed
 * hash, so a chain without code waits for a payer that can.
 */
export const createSliceWalletBundlerRotationPayer = ({
  account,
  chainId,
  client,
  transport
}: {
  /** The account that pays its own changes. */
  account: Address
  chainId: number
  client: SliceWalletPublicClient
  transport: Transport
}): SliceWalletRotationPayer => {
  assertCanonicalEntryPoint(chainId)
  const bundler = createBundlerClient({ client, transport })
  return {
    // The bundler's own record of the operation, by its hash: one request,
    // whatever the account's age. It keeps recent operations, which is what
    // a lost confirmation is.
    find: async (userOperation) => {
      assertPayableOperation({ account, chainId, userOperation })
      const receipt = await bundler.request({
        method: "eth_getUserOperationReceipt",
        params: [
          getSliceWalletReplayableEntryPointHash({ chainId, userOperation })
        ]
      })
      return receipt === null
        ? null
        : {
            blockNumber: hexToBigInt(receipt.receipt.blockNumber),
            success: receipt.success,
            transactionHash: receipt.receipt.transactionHash
          }
    },
    submit: async (userOperation) => {
      assertPayableOperation({ account, chainId, userOperation })
      // A bundler is paid through the operation's fee: one that charges
      // nothing (a recovery operation) needs a payer that sends handleOps.
      if (userOperation.maxFeePerGas === 0n)
        throw new SliceWalletRotationRelayRequiredError({
          chainId,
          message: `The entry charges no fee, so a bundler won't include it on chain ${chainId}: it needs a payer that sends handleOps itself.`
        })
      const [balance, deposit] = await Promise.all([
        getAction(
          client,
          getBalance,
          "getBalance"
        )({ address: userOperation.sender }),
        readDeposit(client, userOperation.sender)
      ])
      const prefund = getSliceWalletReplayablePrefund(userOperation)
      if (balance + deposit < prefund) {
        throw new SliceWalletRotationUnfundedError({
          chainId,
          message: `The account needs ${formatEther(prefund - balance - deposit)} more ETH on chain ${chainId} to pay this change's network fee.`,
          shortfall: prefund - balance - deposit
        })
      }
      const hash = await bundler.request({
        method: "eth_sendUserOperation",
        params: [
          formatUserOperationRequest(
            toSliceWalletReplayableViemUserOperation(userOperation)
          ),
          entryPoint09Address
        ]
      })
      const receipt = await bundler.waitForUserOperationReceipt({ hash })
      return {
        blockNumber: receipt.receipt.blockNumber,
        success: receipt.success,
        transactionHash: receipt.receipt.transactionHash
      }
    }
  }
}
