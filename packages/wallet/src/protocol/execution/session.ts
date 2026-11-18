import { hexToBytes, isAddress, isHex } from "viem"
import { getSliceWalletP256SignerId } from "../p256Server"
import {
  getWalletPermissionId,
  parseSerializedWalletPolicyDescriptor,
  serializeWalletPolicyDescriptor
} from "../policy"
import type { SliceWalletExecutionSessionDescriptor } from "../types/commerce"
import type { SliceWalletFrameSession } from "../types/frame"
import { getSliceWalletCheckoutGrantTermsHash } from "./checkoutLimits"

export const serializeSliceWalletExecutionSessionDescriptor = (
  session: SliceWalletFrameSession,
  enableNonce: string
): SliceWalletExecutionSessionDescriptor => {
  if (session.grantKind === "generic") {
    throw new Error("Generic sessions are not execution permissions.")
  }
  return {
    account: session.account,
    chainId: session.chainId,
    ...(session.checkout === undefined ? {} : { checkout: session.checkout }),
    enableNonce: BigInt(enableNonce).toString(),
    expiresAt: session.expiresAt,
    grantKind: session.grantKind,
    permissionId: session.permissionId,
    policy: serializeWalletPolicyDescriptor(session.policy),
    publicKey: session.publicKey,
    signerId: session.signerId
  }
}

export const parseSliceWalletExecutionSessionDescriptor = (
  descriptor: SliceWalletExecutionSessionDescriptor
): SliceWalletFrameSession => {
  const policy = parseSerializedWalletPolicyDescriptor(descriptor.policy)
  // Limits come with their terms' version, or the held terms' hash does; a
  // connection's key has neither, and its own allowance.
  if (
    descriptor.checkout !== undefined &&
    (getSliceWalletCheckoutGrantTermsHash(descriptor.checkout) === null
      ? descriptor.checkout.termsVersion !== undefined ||
        descriptor.checkout.termsSalt !== undefined ||
        descriptor.checkout.allowanceUsdMicros === undefined
      : descriptor.checkout.termsHash !== undefined &&
        descriptor.checkout.allowanceUsdMicros !== undefined)
  )
    throw new Error("Slice wallet predecessor descriptor is invalid.")
  if (
    !isAddress(descriptor.account) ||
    !Number.isSafeInteger(descriptor.chainId) ||
    descriptor.chainId <= 0 ||
    !Number.isSafeInteger(descriptor.expiresAt) ||
    descriptor.expiresAt <= 0 ||
    !/^\d+$/.test(descriptor.enableNonce) ||
    BigInt(descriptor.enableNonce).toString() !== descriptor.enableNonce ||
    !isHex(descriptor.permissionId, { strict: true }) ||
    hexToBytes(descriptor.permissionId).length !== 4 ||
    !isHex(descriptor.publicKey, { strict: true }) ||
    hexToBytes(descriptor.publicKey).length !== 65 ||
    !isAddress(descriptor.signerId) ||
    policy.account.toLowerCase() !== descriptor.account.toLowerCase() ||
    policy.chainId !== descriptor.chainId ||
    policy.grantKind !== descriptor.grantKind ||
    policy.validUntil !== descriptor.expiresAt ||
    getSliceWalletP256SignerId(descriptor.publicKey).toLowerCase() !==
      descriptor.signerId.toLowerCase() ||
    getWalletPermissionId(policy, descriptor.signerId).toLowerCase() !==
      descriptor.permissionId.toLowerCase() ||
    (descriptor.grantKind === "checkout") !==
      (descriptor.checkout !== undefined) ||
    (descriptor.checkout !== undefined &&
      ((descriptor.checkout.allowanceUsdMicros !== undefined &&
        !/^\d+$/.test(descriptor.checkout.allowanceUsdMicros)) ||
        !isAddress(descriptor.checkout.coSignerAddress)))
  ) {
    throw new Error("Slice wallet predecessor descriptor is invalid.")
  }
  return {
    account: descriptor.account,
    chainId: descriptor.chainId,
    ...(descriptor.checkout === undefined
      ? {}
      : { checkout: descriptor.checkout }),
    expiresAt: descriptor.expiresAt,
    grantKind: descriptor.grantKind,
    permissionId: descriptor.permissionId,
    policy,
    publicKey: descriptor.publicKey,
    signerId: descriptor.signerId
  }
}
