import {
  type Address,
  getAddress,
  isAddress,
  maxUint256,
  numberToHex
} from "viem"
import { sliceWalletGrantLatestEndSec } from "../protocol/index"
import type {
  SliceWalletGenericPermission,
  SliceWalletGenericPermissionRule,
  SliceWalletGrantPermissionsRequest,
  SliceWalletPermissionRequestInput
} from "../types"

const normalizeAddress = (value: Address, label: string) => {
  if (!isAddress(value)) throw new Error(`${label} must be an address.`)
  return getAddress(value).toLowerCase() as Address
}

const normalizeAmount = (value: bigint, label: string) => {
  if (value <= 0n || value > maxUint256) {
    throw new Error(`${label} must be between 1 and uint256 maximum.`)
  }
  return numberToHex(value)
}

export const nativeTransferPermission = ({
  maximumValue,
  recipient
}: {
  maximumValue: bigint
  recipient: Address
}): SliceWalletGenericPermissionRule => ({
  data: {
    maximumValue: normalizeAmount(maximumValue, "Maximum native value"),
    recipient: normalizeAddress(recipient, "Native transfer recipient"),
    template: "native-transfer"
  },
  type: "slice-call"
})

export const erc20TransferPermission = ({
  maximumAmount,
  recipient,
  token
}: {
  maximumAmount: bigint
  recipient: Address
  token: Address
}): SliceWalletGenericPermissionRule => ({
  data: {
    maximumAmount: normalizeAmount(maximumAmount, "Maximum token amount"),
    recipient: normalizeAddress(recipient, "Token recipient"),
    template: "erc20-transfer",
    token: normalizeAddress(token, "Token address")
  },
  type: "slice-call"
})

export const erc20ApprovePermission = ({
  maximumAmount,
  spender,
  token
}: {
  maximumAmount: bigint
  spender: Address
  token: Address
}): SliceWalletGenericPermissionRule => ({
  data: {
    maximumAmount: normalizeAmount(maximumAmount, "Maximum token amount"),
    spender: normalizeAddress(spender, "Token spender"),
    template: "erc20-approve",
    token: normalizeAddress(token, "Token address")
  },
  type: "slice-call"
})

export const erc20TransferFromPermission = ({
  account,
  maximumAmount,
  recipient,
  token
}: {
  account: Address
  maximumAmount: bigint
  recipient: Address
  token: Address
}): SliceWalletGenericPermissionRule => ({
  data: {
    account: normalizeAddress(account, "Token source account"),
    maximumAmount: normalizeAmount(maximumAmount, "Maximum token amount"),
    recipient: normalizeAddress(recipient, "Token recipient"),
    template: "erc20-transfer-from",
    token: normalizeAddress(token, "Token address")
  },
  type: "slice-call"
})

export const createSliceWalletPermissionRequest = (
  { expiry, rateLimit, rules }: SliceWalletPermissionRequestInput,
  now = Math.floor(Date.now() / 1_000)
): SliceWalletGrantPermissionsRequest => {
  if (
    !Number.isSafeInteger(expiry) ||
    expiry <= now ||
    expiry > sliceWalletGrantLatestEndSec
  ) {
    throw new Error(
      "Permission expiry must be in the future, and no later than year 9999."
    )
  }
  if (rules.length < 1 || rules.length > 16) {
    throw new Error("A permission request requires between 1 and 16 rules.")
  }
  if (
    !Number.isSafeInteger(rateLimit.count) ||
    rateLimit.count < 1 ||
    rateLimit.count > 100 ||
    !Number.isSafeInteger(rateLimit.intervalSec) ||
    rateLimit.intervalSec < 60 ||
    rateLimit.intervalSec > expiry - now
  ) {
    throw new Error(
      "Rate limit must use a count of 1 to 100 operations in total and an interval of 60 seconds up to the grant lifetime."
    )
  }
  const policy = {
    data: { ...rateLimit },
    type: "rate-limit" as const
  }
  return {
    expiry,
    permissions: rules.map(
      (rule): SliceWalletGenericPermission => ({
        ...rule,
        policies: [policy]
      })
    )
  }
}
