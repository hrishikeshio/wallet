import { hexToBytes, isAddress, isHex } from "viem"
import type { SliceUserOperationPolicyFetch } from "../../protocol/execution"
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
import type { SliceWalletPermissionAuthorization } from "../../protocol/index"
import type { SliceWalletCheckoutExecutionGrantRegistration } from "../../types/commerce"

/**
 * A grant's registration. One the account installed itself
 * (`installedByAccount`: it names its install operation) is sent again once,
 * two seconds later, where the API can't see the install yet
 * (`permission_not_installed`) or couldn't read the chain
 * (`verification_unavailable`): that form spends its nonce only once the
 * chain shows the permission, so the same request stands.
 */
export const postExecutionGrant = async (
  fetchImpl: SliceUserOperationPolicyFetch,
  installedByAccount: boolean,
  url: URL | string,
  init: RequestInit
) => {
  const response = await fetchImpl(url, init)
  if (
    !installedByAccount ||
    (response.status !== 409 && response.status !== 503)
  )
    return response
  const code = await (
    response.clone().json() as Promise<{ error?: string } | null>
  ).then(
    (body) => body?.error,
    () => undefined
  )
  if (
    code !== "permission_not_installed" &&
    code !== "verification_unavailable"
  )
    return response
  await new Promise((resolve) => setTimeout(resolve, 2_000))
  return fetchImpl(url, init)
}

/**
 * A grant's authorization besides a root-signed operation: the root's enable
 * approval, or the account's own operation that installed the permission.
 */
export const getGrantAuthorization = ({
  enableNonce,
  enableSignature,
  installUserOperationHash
}: SliceWalletPermissionAuthorization) =>
  installUserOperationHash === undefined
    ? { enableNonce, enableSignature }
    : { enableNonce, installUserOperationHash }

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
