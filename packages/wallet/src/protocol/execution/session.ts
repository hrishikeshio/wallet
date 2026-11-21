import { hexToBytes, isAddress, isAddressEqual, isHex, zeroAddress } from "viem"
import { sliceWalletGrantLatestEndSec } from "../constants"
import { getSliceWalletP256SignerId } from "../p256Server"
import { getSliceWalletSessionCoSigner } from "../permission"
import {
  getWalletPermissionId,
  getWalletPolicyHash,
  parseSerializedWalletPolicyDescriptor,
  serializeWalletPolicyDescriptor
} from "../policy"
import type { SliceWalletExecutionSessionDescriptor } from "../types/commerce"
import type { SliceWalletFrameSession } from "../types/frame"
import { normalizeSliceWalletCheckoutGrant } from "./checkoutLimits"

/**
 * How long a store-management key lasts unless the person chooses another
 * length in Slice ID's review: 30 days. Apps make the pending key with it.
 */
export const sliceWalletStoreManagementDefaultLifetimeSec = 30 * 86_400

/**
 * How long Slice's co-signature of a store-management key's operation lasts:
 * an operation signed now lands within two minutes or not at all, so a key
 * removed since has nothing left to send.
 */
export const sliceWalletManagementCoSignValiditySec = 120

/**
 * A pending store-management key with another end: the same key, account,
 * chain and calls, under the policy that ends at `expiresAt`, and the
 * permission id that policy gives the key. Slice ID's review sets the end the
 * person chose this way (`slice-wallet:bridge-set-end`). Throws for another
 * kind of key, or an end that isn't after the key's start or ends after year
 * 9999 (`sliceWalletGrantLatestEndSec`).
 */
export const withSliceWalletManagementEnd = (
  session: SliceWalletFrameSession,
  expiresAt: number
): SliceWalletFrameSession => {
  if (session.grantKind !== "management" || session.checkout !== undefined)
    throw new Error("Only a store-management key's end can be set.")
  if (
    !Number.isSafeInteger(expiresAt) ||
    expiresAt <= session.policy.validAfter ||
    expiresAt > sliceWalletGrantLatestEndSec
  )
    throw new Error(
      "A store-management key ends after it starts and no later than year 9999."
    )
  const policy = { ...session.policy, validUntil: expiresAt }
  return {
    ...session,
    expiresAt,
    permissionId: getWalletPermissionId(policy, session.signerId),
    policy
  }
}

/**
 * Whether `session` is the store-management key `offered`, with its end
 * where `session` puts it (`withSliceWalletManagementEnd`), or unchanged:
 * the same key, calls and co-signer.
 */
export const isSliceWalletManagementEndUpdate = (
  session: SliceWalletFrameSession,
  offered: SliceWalletFrameSession
) => {
  let expected: SliceWalletFrameSession
  try {
    expected = withSliceWalletManagementEnd(offered, session.expiresAt)
  } catch {
    return false
  }
  return (
    session.grantKind === "management" &&
    session.checkout === undefined &&
    session.coSignerAddress !== undefined &&
    session.coSignerAddress.toLowerCase() ===
      expected.coSignerAddress?.toLowerCase() &&
    session.account.toLowerCase() === expected.account.toLowerCase() &&
    session.chainId === expected.chainId &&
    session.permissionId.toLowerCase() ===
      expected.permissionId.toLowerCase() &&
    session.publicKey.toLowerCase() === expected.publicKey.toLowerCase() &&
    session.signerId.toLowerCase() === expected.signerId.toLowerCase() &&
    getWalletPolicyHash(session.policy) === getWalletPolicyHash(expected.policy)
  )
}

export const serializeSliceWalletExecutionSessionDescriptor = (
  session: SliceWalletFrameSession,
  enableNonce: string
): SliceWalletExecutionSessionDescriptor => {
  const coSignerAddress = getSliceWalletSessionCoSigner(session)
  if (session.grantKind === "generic" || coSignerAddress === null) {
    throw new Error("Generic sessions are not execution permissions.")
  }
  return {
    account: session.account,
    chainId: session.chainId,
    ...(session.checkout === undefined ? {} : { checkout: session.checkout }),
    coSignerAddress,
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
  // The checkout grant in its one canonical form, as a session is made with.
  let checkout: SliceWalletFrameSession["checkout"]
  try {
    checkout =
      descriptor.checkout === undefined
        ? undefined
        : normalizeSliceWalletCheckoutGrant(descriptor.checkout)
  } catch {
    throw new Error("Slice wallet predecessor descriptor is invalid.")
  }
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
    (descriptor.grantKind === "checkout") !== (checkout !== undefined) ||
    !isAddress(descriptor.coSignerAddress) ||
    isAddressEqual(descriptor.coSignerAddress, zeroAddress)
  ) {
    throw new Error("Slice wallet predecessor descriptor is invalid.")
  }
  return {
    account: descriptor.account,
    chainId: descriptor.chainId,
    ...(checkout === undefined ? {} : { checkout }),
    coSignerAddress: descriptor.coSignerAddress,
    expiresAt: descriptor.expiresAt,
    grantKind: descriptor.grantKind,
    permissionId: descriptor.permissionId,
    policy,
    publicKey: descriptor.publicKey,
    signerId: descriptor.signerId
  }
}
