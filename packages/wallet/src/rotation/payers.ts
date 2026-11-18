import {
  type Account,
  type Address,
  BaseError,
  type Chain,
  formatEther,
  type Hex,
  isAddressEqual,
  isHex,
  type Transport,
  toHex,
  type WalletClient
} from "viem"
import { entryPoint09Abi, entryPoint09Address } from "viem/account-abstraction"
import {
  estimateFeesPerGas,
  getBalance,
  readContract,
  waitForTransactionReceipt
} from "viem/actions"
import { getAction } from "viem/utils"
import { assertSliceWalletExecutionSafety } from "../executionSafety"
import { resolveSliceWalletDeployment } from "../protocol/kernel"
import {
  encodeSliceWalletHandleOps,
  readSliceWalletHandleOpsFailure,
  readSliceWalletUserOperationEvents
} from "../relay/batch"
import type { SliceWalletPublicClient } from "../types/account"
import type {
  SliceWalletAccountCreation,
  SliceWalletReplayableUserOperation,
  SliceWalletRotationPayer
} from "../types/rotation"
import { assertSliceWalletAccountCreation } from "./creation"
import { SliceWalletRotationUnfundedError } from "./errors"
import {
  assertSliceWalletReplayableUserOperation,
  getSliceWalletReplayableEntryPointHash,
  getSliceWalletReplayablePrefund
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

/** The revert data a failed call carries, wherever viem wrapped it. */
const revertDataOf = (error: Error): Hex | null => {
  const found =
    error instanceof BaseError
      ? error.walk(
          (cause) =>
            cause !== null &&
            typeof cause === "object" &&
            "data" in cause &&
            typeof cause.data === "string" &&
            isHex(cause.data)
        )
      : null
  return found !== null &&
    typeof found === "object" &&
    "data" in found &&
    typeof found.data === "string" &&
    isHex(found.data)
    ? found.data
    : null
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
 *
 * Before it sends `handleOps`, it runs it (`eth_call`, from the payer): an
 * operation EntryPoint would refuse is never sent, and the error names its
 * AA code.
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
      const data = encodeSliceWalletHandleOps({
        beneficiary: payer.address,
        chainId,
        userOperations: [userOperation]
      })
      // The dry run: what a node would run, before anything is signed.
      try {
        await client.request({
          method: "eth_call",
          params: [
            {
              data,
              from: payer.address,
              gas: toHex(gas),
              to: entryPoint09Address
            },
            "latest"
          ]
        })
      } catch (error) {
        // Only a revert is EntryPoint's refusal: a node that didn't answer
        // says nothing of the operation, and the error stands as it is.
        const revert = error instanceof Error ? revertDataOf(error) : null
        if (revert === null) throw error
        const failure = readSliceWalletHandleOpsFailure(revert)
        throw new SliceWalletRotationPayerRefusalError(
          failure === null
            ? `EntryPoint would refuse the operation on chain ${chainId}.`
            : `EntryPoint would refuse the operation on chain ${chainId}: ${failure.code}.`
        )
      }
      await prepareTransaction()
      const receipt = await confirm(
        await walletClient.sendTransaction({
          account: payer,
          chain: walletClient.chain,
          data,
          gas,
          to: entryPoint09Address
        })
      )
      const hash = getSliceWalletReplayableEntryPointHash({
        chainId,
        userOperation
      }).toLowerCase()
      const event = readSliceWalletUserOperationEvents(receipt.logs).find(
        ({ userOperationHash }) => userOperationHash.toLowerCase() === hash
      )
      if (event === undefined)
        throw new Error(`The operation was not included on chain ${chainId}.`)
      return {
        blockNumber: receipt.blockNumber,
        success: event.success,
        transactionHash: receipt.transactionHash
      }
    }
  }
}
