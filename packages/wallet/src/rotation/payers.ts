import {
  type Account,
  type Address,
  type Chain,
  decodeEventLog,
  formatEther,
  type Hex,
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
import type { SliceWalletPublicClient } from "../types/account"
import type {
  SliceWalletAccountCreation,
  SliceWalletRotationPayer
} from "../types/rotation"
import { SliceWalletRotationUnfundedError } from "./errors"
import {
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

/**
 * An externally owned account pays: it sends KernelFactory's deploy call,
 * tops up the account's EntryPoint deposit to the operation's prefund and
 * submits `handleOps` itself, so no bundler or paymaster is involved and an
 * operation lands whatever its fees. Recovery pays this way, from the
 * recovery key or the recovery wallet.
 */
export const createSliceWalletEoaRotationPayer = ({
  chainId,
  client,
  gas = 7_000_000n,
  prepareTransaction = async () => {},
  walletClient
}: {
  chainId: number
  client: SliceWalletPublicClient
  /** The `handleOps` transaction's gas limit. */
  gas?: bigint
  /** Readies the wallet before each transaction (e.g. switches network). */
  prepareTransaction?: () => Promise<void>
  walletClient: WalletClient<Transport, Chain, Account>
}): SliceWalletRotationPayer => {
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
      const fees = await getAction(
        client,
        estimateFeesPerGas,
        "estimateFeesPerGas"
      )({ chain: client.chain }).catch(() => null)
      const gasPrice = fees?.maxFeePerGas ?? userOperation.maxFeePerGas
      const deposit = await readDeposit(client, userOperation.sender)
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
            args: [userOperation.sender],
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
  chainId,
  client,
  transport
}: {
  chainId: number
  client: SliceWalletPublicClient
  transport: Transport
}): SliceWalletRotationPayer => {
  const bundler = createBundlerClient({ client, transport })
  return {
    submit: async (userOperation) => {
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
        success: receipt.success,
        transactionHash: receipt.receipt.transactionHash
      }
    }
  }
}
