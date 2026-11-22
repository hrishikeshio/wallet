import { hexToBytes, isAddress, isHex } from "viem"
import {
  parseSliceWalletExecutionSessionDescriptor,
  type SliceWalletExecutionSessionDescriptor
} from "../../protocol/execution"
import {
  parseSliceWalletCheckoutLimits,
  parseSliceWalletCheckoutTermsHash,
  parseSliceWalletCheckoutTermsSalt,
  parseSliceWalletCheckoutTermsVersion
} from "../../protocol/execution/checkoutLimits"
import type { SliceWalletCheckoutExecutionGrantRegistration } from "../../types/commerce"

/** A checkout grant registration as the API answers it, or a refusal. */
export const parseRegistration = (
  value: SliceWalletCheckoutExecutionGrantRegistration
) => {
  if (value.limits !== undefined) parseSliceWalletCheckoutLimits(value.limits)
  if (value.termsVersion !== undefined)
    parseSliceWalletCheckoutTermsVersion(value.termsVersion)
  if (value.termsSalt !== undefined)
    parseSliceWalletCheckoutTermsSalt(value.termsSalt)
  if (value.termsHash !== undefined)
    parseSliceWalletCheckoutTermsHash(value.termsHash)
  if (
    (value.allowanceUsdMicros !== undefined &&
      (typeof value.allowanceUsdMicros !== "string" ||
        !/^\d+$/.test(value.allowanceUsdMicros))) ||
    !isAddress(value.coSignerAddress) ||
    typeof value.walletPermissionId !== "string" ||
    value.walletPermissionId.length === 0 ||
    typeof value.expiresAt !== "string" ||
    Number.isNaN(new Date(value.expiresAt).getTime()) ||
    !isHex(value.permissionId, { strict: true }) ||
    hexToBytes(value.permissionId).length !== 4 ||
    !isAddress(value.signerAddress) ||
    !isValidRegistrationLifecycle(value)
  ) {
    throw new Error("Slice checkout grant response is invalid.")
  }
  return value
}

/** Whether a registration names its lifecycle: finalization, and each previous session. */
export const isValidRegistrationLifecycle = (value: {
  previousSessions: readonly SliceWalletExecutionSessionDescriptor[]
  requiresFinalization: boolean
}) => {
  if (
    typeof value.requiresFinalization !== "boolean" ||
    !Array.isArray(value.previousSessions)
  ) {
    return false
  }
  value.previousSessions.forEach(parseSliceWalletExecutionSessionDescriptor)
  return true
}

/** A previous session the API names, read as a stored descriptor is. */
export const validateWireDescriptor = (
  descriptor: SliceWalletExecutionSessionDescriptor
) => {
  parseSliceWalletExecutionSessionDescriptor(descriptor)
  return descriptor
}
