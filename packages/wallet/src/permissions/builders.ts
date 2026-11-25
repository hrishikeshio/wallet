import {
  type Address,
  getAddress,
  isAddress,
  maxUint128,
  maxUint256,
  numberToHex
} from "viem"
import { sliceWalletGrantLatestEndSec } from "../protocol/index"
import type {
  SliceWalletGenericPermission,
  SliceWalletGrantPermissionsRequest,
  SliceWalletPermissionRequestInput,
  SliceWalletSpendingLimit
} from "../types"

const normalizeAddress = (value: Address, label: string) => {
  if (!isAddress(value)) throw new Error(`${label} must be an address.`)
  return getAddress(value).toLowerCase() as Address
}

const normalizeAmount = (
  value: bigint,
  label: string,
  maximum = maxUint256
) => {
  if (value <= 0n || value > maximum) {
    throw new Error(`${label} must be more than zero and fit its limit.`)
  }
  return numberToHex(value)
}

export const nativeTransferPermission = ({
  recipient
}: {
  recipient: Address
}): SliceWalletGenericPermission => ({
  data: {
    recipient: normalizeAddress(recipient, "Native transfer recipient"),
    template: "native-transfer"
  },
  type: "slice-call"
})

export const erc20TransferPermission = ({
  recipient,
  token
}: {
  recipient: Address
  token: Address
}): SliceWalletGenericPermission => ({
  data: {
    recipient: normalizeAddress(recipient, "Token recipient"),
    template: "erc20-transfer",
    token: normalizeAddress(token, "Token address")
  },
  type: "slice-call"
})

/**
 * Lets `spender` take `token` through Permit2 while the grant lasts: each
 * allowance the key sets counts in full toward the token's spending limit
 * and ends with the period it is set in, and with the grant. The spender
 * pulls with Permit2's `transferFrom`.
 */
export const permit2AllowancePermission = ({
  spender,
  token
}: {
  spender: Address
  token: Address
}): SliceWalletGenericPermission => ({
  data: {
    spender: normalizeAddress(spender, "Token spender"),
    template: "permit2-allowance",
    token: normalizeAddress(token, "Token address")
  },
  type: "slice-call"
})

export const createSliceWalletPermissionRequest = (
  {
    expiry,
    feeLimit,
    rateLimit,
    rules,
    spendingLimits
  }: SliceWalletPermissionRequestInput,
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
    rateLimit !== undefined &&
    (!Number.isSafeInteger(rateLimit.count) ||
      rateLimit.count < 1 ||
      rateLimit.count > 100 ||
      !Number.isSafeInteger(rateLimit.intervalSec) ||
      rateLimit.intervalSec < 60 ||
      rateLimit.intervalSec > expiry - now)
  ) {
    throw new Error(
      "Rate limit must use a count of 1 to 100 operations in total and an interval of 60 seconds up to the grant lifetime."
    )
  }
  return {
    expiry,
    ...(feeLimit === undefined
      ? {}
      : {
          feeLimit:
            "sponsor" in feeLimit
              ? { sponsor: normalizeAddress(feeLimit.sponsor, "Fee sponsor") }
              : {
                  amount: normalizeAmount(
                    feeLimit.amount,
                    "Fee limit",
                    maxUint128
                  )
                }
        }),
    permissions: rules,
    ...(rateLimit === undefined ? {} : { rateLimit: { ...rateLimit } }),
    spendingLimits: spendingLimits.map((limit): SliceWalletSpendingLimit => {
      const token =
        limit.token === "native"
          ? "native"
          : normalizeAddress(limit.token, "Spending limit token")
      return limit.amount === "unlimited"
        ? { amount: "unlimited", token }
        : {
            amount: normalizeAmount(limit.amount, "Spending limit"),
            period: limit.period,
            token
          }
    })
  }
}
