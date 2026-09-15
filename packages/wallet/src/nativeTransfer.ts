import {
  type Address,
  encodeAbiParameters,
  getAddress,
  isAddressEqual,
  keccak256,
  maxUint256,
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
  getSliceSmartAccountCalls,
  getSliceWalletChainPolicy,
  sliceWalletEntryPoint
} from "./protocol/index"
import { toSliceWalletUnsignedUserOperation } from "./rootValidator"
import type {
  SliceWalletNativeTransferMinedReceipt,
  SliceWalletPreparedNativeTransferIdentity
} from "./types"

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
    throw new Error("Native transfer amount must be a precise base-unit value.")
  }
  const amount = BigInt(amountRaw)
  if (amount <= 0n || amount > maxUint256) {
    throw new Error("Native transfer amount is outside the supported range.")
  }
  return amount
}

export const createSliceWalletNativeTransferIdentity = ({
  account,
  amountRaw,
  chainId,
  deploysAccount,
  expiresAt,
  preparedAt,
  recipient,
  userOperation
}: {
  account: Address
  amountRaw: string
  chainId: number
  deploysAccount: boolean
  expiresAt: number
  preparedAt: number
  recipient: Address
  userOperation: UserOperation<"0.9">
}): SliceWalletPreparedNativeTransferIdentity => {
  getSliceWalletChainPolicy(chainId)
  if (
    !Number.isSafeInteger(preparedAt) ||
    !Number.isSafeInteger(expiresAt) ||
    preparedAt < 0 ||
    expiresAt <= preparedAt
  ) {
    throw new Error("Native transfer review lifetime is invalid.")
  }
  const normalizedAccount = getAddress(account)
  const normalizedRecipient = getAddress(recipient)
  if (isAddressEqual(normalizedRecipient, zeroAddress)) {
    throw new Error("Native transfer recipient cannot be the zero address.")
  }
  const amount = parsePositiveRawAmount(amountRaw)
  const unsigned = toSliceWalletUnsignedUserOperation(userOperation)
  if (
    !isAddressEqual(unsigned.sender, normalizedAccount) ||
    unsigned.paymaster !== undefined ||
    unsigned.paymasterData !== undefined ||
    unsigned.paymasterPostOpGasLimit !== undefined ||
    unsigned.paymasterVerificationGasLimit !== undefined
  ) {
    throw new Error(
      "Native transfer must be self-funded by the reviewed account."
    )
  }
  if ((unsigned.factory !== undefined) !== deploysAccount) {
    throw new Error(
      "Native transfer deployment does not match the reviewed account state."
    )
  }
  const calls = getSliceSmartAccountCalls(unsigned.callData)
  const call = calls?.[0]
  if (
    calls?.length !== 1 ||
    call === undefined ||
    !isAddressEqual(call.target, normalizedRecipient) ||
    call.data !== "0x" ||
    call.value !== amount
  ) {
    throw new Error(
      "Prepared operation does not match the native transfer review."
    )
  }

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
    asset: { chainId, type: "native" as const },
    deploysAccount,
    fee: {
      gasLimitRaw: gasLimit.toString(),
      maxFeePerGasRaw: unsigned.maxFeePerGas.toString(),
      maxPriorityFeePerGasRaw: unsigned.maxPriorityFeePerGas.toString(),
      maximumFeeRaw: maximumFee.toString()
    },
    recipient: normalizedRecipient
  }
  const reviewHash = keccak256(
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
    reviewHash,
    userOperationHash,
    version: 1
  }
}

export const parseSliceWalletNativeTransferAmount = parsePositiveRawAmount

export const reconcileSliceWalletNativeTransferReceipt = ({
  identity,
  receipt
}: {
  identity: SliceWalletPreparedNativeTransferIdentity
  receipt: UserOperationReceipt<"0.9">
}): SliceWalletNativeTransferMinedReceipt => {
  if (
    !isAddressEqual(receipt.sender, identity.review.account) ||
    !isAddressEqual(receipt.entryPoint, identity.entryPoint) ||
    receipt.userOpHash.toLowerCase() !==
      identity.userOperationHash.toLowerCase()
  ) {
    throw new Error(
      "Native transfer receipt does not match the prepared operation."
    )
  }
  const transactionHash = receipt.receipt.transactionHash
  const succeeded = receipt.success && receipt.receipt.status === "success"
  const result: SliceWalletNativeTransferMinedReceipt = {
    actualFeeRaw: receipt.actualGasCost.toString(),
    blockNumberRaw: receipt.receipt.blockNumber.toString(),
    status: succeeded ? "confirmed" : "reverted",
    transactionHash,
    userOperationHash: receipt.userOpHash,
    ...(succeeded || receipt.reason === undefined
      ? {}
      : { revertReason: receipt.reason })
  }
  return result
}
