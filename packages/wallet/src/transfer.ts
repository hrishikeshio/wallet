import {
  type Address,
  concat,
  decodeEventLog,
  encodeAbiParameters,
  erc20Abi,
  getAddress,
  isAddressEqual,
  keccak256,
  maxUint256,
  stringToHex,
  zeroAddress
} from "viem"
import {
  getUserOperationHash,
  type UserOperation,
  type UserOperationReceipt
} from "viem/account-abstraction"
import {
  assertSliceWalletExecutionSafety,
  getSliceWalletUserOperationDeclaredGasCeiling
} from "./executionSafety"
import {
  getSliceWalletChainPolicy,
  sliceWalletEntryPoint
} from "./protocol/index"
import { toSliceWalletUnsignedUserOperation } from "./rootValidator"
import { getSliceWalletSendTransferCall } from "./transferCall"
import type {
  SliceWalletPreparedTransferIdentity,
  SliceWalletTransferAsset,
  SliceWalletTransferMinedReceipt,
  SliceWalletTransferToken
} from "./types/transfer"

const reviewHashParameters = [
  { name: "account", type: "address" },
  { name: "chainId", type: "uint256" },
  { name: "recipient", type: "address" },
  { name: "amount", type: "uint256" },
  { name: "gasLimit", type: "uint256" },
  { name: "maxFeePerGas", type: "uint256" },
  { name: "maxPriorityFeePerGas", type: "uint256" },
  { name: "maximumFee", type: "uint256" },
  { name: "deploysAccount", type: "bool" },
  { name: "preparedAt", type: "uint256" },
  { name: "expiresAt", type: "uint256" },
  { name: "userOperationHash", type: "bytes32" }
] as const

const parsePositiveRawAmount = (amountRaw: string) => {
  if (amountRaw.length > 78 || !/^(?:0|[1-9]\d*)$/.test(amountRaw)) {
    throw new Error("Transfer amount must be a precise base-unit value.")
  }
  const amount = BigInt(amountRaw)
  if (amount <= 0n || amount > maxUint256) {
    throw new Error("Transfer amount is outside the supported range.")
  }
  return amount
}

export const createSliceWalletTransferIdentity = ({
  account,
  amountRaw,
  chainId,
  deploysAccount,
  expiresAt,
  preparedAt,
  recipient,
  token,
  userOperation
}: {
  account: Address
  amountRaw: string
  chainId: number
  deploysAccount: boolean
  expiresAt: number
  preparedAt: number
  recipient: Address
  token?: SliceWalletTransferToken
  userOperation: UserOperation<"0.9">
}): SliceWalletPreparedTransferIdentity => {
  getSliceWalletChainPolicy(chainId)
  if (
    !Number.isSafeInteger(preparedAt) ||
    !Number.isSafeInteger(expiresAt) ||
    preparedAt < 0 ||
    expiresAt <= preparedAt
  ) {
    throw new Error("Transfer review lifetime is invalid.")
  }
  const normalizedAccount = getAddress(account)
  const normalizedRecipient = getAddress(recipient)
  if (isAddressEqual(normalizedRecipient, zeroAddress)) {
    throw new Error("Transfer recipient cannot be the zero address.")
  }
  const amount = parsePositiveRawAmount(amountRaw)
  const unsigned = toSliceWalletUnsignedUserOperation(userOperation)
  // A paymaster may pay the gas; the calls are checked below either way.
  if (!isAddressEqual(unsigned.sender, normalizedAccount)) {
    throw new Error("Transfer must be sent by the reviewed account.")
  }
  if ((unsigned.factory !== undefined) !== deploysAccount) {
    throw new Error(
      "Transfer deployment does not match the reviewed account state."
    )
  }
  // The transfer alone, or with what brings the chain to the account's
  // target folded in: nothing else is a send.
  const intent =
    getSliceWalletSendTransferCall({
      callData: unsigned.callData,
      chainId,
      sender: normalizedAccount
    })?.intent ?? null
  if (
    intent === null ||
    !isAddressEqual(intent.recipient, normalizedRecipient) ||
    intent.amountRaw !== amountRaw ||
    (token === undefined
      ? intent.asset.type !== "native"
      : intent.asset.type !== "erc20" ||
        !isAddressEqual(intent.asset.address, token.address))
  ) {
    throw new Error("Prepared operation does not match the transfer review.")
  }
  if (
    token !== undefined &&
    (!Number.isInteger(token.decimals) ||
      token.decimals < 0 ||
      token.decimals > 255 ||
      token.symbol.trim().length === 0 ||
      token.symbol.length > 128)
  )
    throw new Error("Token metadata is unavailable or unsupported.")
  const asset: SliceWalletTransferAsset =
    token === undefined
      ? { chainId, type: "native" }
      : { ...token, address: getAddress(token.address), chainId, type: "erc20" }

  const gasLimit = getSliceWalletUserOperationDeclaredGasCeiling(unsigned)
  const maximumFee = assertSliceWalletExecutionSafety({
    chainId,
    userOperation: unsigned
  }).maxPrefundWei
  const userOperationHash = getUserOperationHash({
    chainId,
    entryPointAddress: sliceWalletEntryPoint.address,
    entryPointVersion: sliceWalletEntryPoint.version,
    userOperation: { ...unsigned, signature: "0x" }
  })
  const review = {
    account: normalizedAccount,
    amountRaw: amount.toString(),
    asset,
    deploysAccount,
    fee: {
      gasLimitRaw: gasLimit.toString(),
      maxFeePerGasRaw: unsigned.maxFeePerGas.toString(),
      maxPriorityFeePerGasRaw: unsigned.maxPriorityFeePerGas.toString(),
      maximumFeeRaw: maximumFee.toString()
    },
    recipient: normalizedRecipient
  }
  const nativeReviewHash = keccak256(
    encodeAbiParameters(reviewHashParameters, [
      normalizedAccount,
      BigInt(chainId),
      normalizedRecipient,
      amount,
      gasLimit,
      unsigned.maxFeePerGas,
      unsigned.maxPriorityFeePerGas,
      maximumFee,
      deploysAccount,
      BigInt(preparedAt),
      BigInt(expiresAt),
      userOperationHash
    ])
  )
  return {
    entryPoint: sliceWalletEntryPoint.address,
    expiresAt,
    preparedAt,
    review,
    // Preserve existing native identities; token identities also bind contract
    // and decimal/symbol presentation used by the review.
    reviewHash:
      token === undefined
        ? nativeReviewHash
        : keccak256(
            concat([
              nativeReviewHash,
              keccak256(
                encodeAbiParameters(
                  [{ type: "address" }, { type: "uint8" }, { type: "bytes" }],
                  [
                    asset.type === "erc20" ? asset.address : zeroAddress,
                    token.decimals,
                    stringToHex(token.symbol)
                  ]
                )
              )
            ])
          ),
    userOperationHash,
    version: 1
  }
}

export const parseSliceWalletTransferAmount = parsePositiveRawAmount

export const reconcileSliceWalletTransferReceipt = ({
  identity,
  receipt
}: {
  identity: SliceWalletPreparedTransferIdentity
  receipt: UserOperationReceipt<"0.9">
}): SliceWalletTransferMinedReceipt => {
  if (
    !isAddressEqual(receipt.sender, identity.review.account) ||
    !isAddressEqual(receipt.entryPoint, identity.entryPoint) ||
    receipt.userOpHash.toLowerCase() !==
      identity.userOperationHash.toLowerCase()
  ) {
    throw new Error("Transfer receipt does not match the prepared operation.")
  }
  const transactionHash = receipt.receipt.transactionHash
  const succeeded = receipt.success && receipt.receipt.status === "success"
  const asset = identity.review.asset
  if (
    succeeded &&
    asset.type === "erc20" &&
    !receipt.logs.some((log) => {
      if (!isAddressEqual(log.address, asset.address)) return false
      try {
        const event = decodeEventLog({
          abi: erc20Abi,
          data: log.data,
          topics: log.topics
        })
        return (
          event.eventName === "Transfer" &&
          isAddressEqual(event.args.from, identity.review.account) &&
          isAddressEqual(event.args.to, identity.review.recipient) &&
          event.args.value.toString() === identity.review.amountRaw
        )
      } catch {
        return false
      }
    })
  ) {
    throw new Error(
      "Token transfer receipt does not include the reviewed transfer."
    )
  }
  const result: SliceWalletTransferMinedReceipt = {
    actualFeeRaw: receipt.actualGasCost.toString(),
    blockNumberRaw: receipt.receipt.blockNumber.toString(),
    ...(receipt.paymaster === undefined ||
    isAddressEqual(receipt.paymaster, zeroAddress)
      ? {}
      : { sponsored: true as const }),
    status: succeeded ? "confirmed" : "reverted",
    transactionHash,
    userOperationHash: receipt.userOpHash,
    ...(succeeded || receipt.reason === undefined
      ? {}
      : { revertReason: receipt.reason })
  }
  return result
}
