import type { Address, Hex } from "viem"
import type {
  SliceWalletCredentialRegistrationKind,
  SliceWalletRecoveryGuardians
} from "../protocol/index"
import type { SliceWalletDeviceApproval } from "./device"

export type SliceWalletRegistryCredential = {
  accountAddress: Address
  accountIndex: number
  createdAt: string
  credentialIdHash: Hex
  factoryVersion: string
  publicKey: Hex
  recoveryGuardians: SliceWalletRecoveryGuardians | null
  recoveryPermissionId: Hex | null
  registrationKind: SliceWalletCredentialRegistrationKind
}

/**
 * A passkey's row as the registry answers the passkey itself (once it has
 * asserted itself) or its account's own session: with what the public
 * answers leave out. `deviceApprovals` are the approvals that install the
 * passkey as a device, at most one per root that signed one; `removedAt` is
 * when the account removed the passkey, or null.
 */
export type SliceWalletRegistryOwnCredential = SliceWalletRegistryCredential & {
  deviceApprovals: readonly SliceWalletDeviceApproval[]
  removedAt: string | null
}

export type SliceWalletRegistryChallenge = {
  accountIndex: number
  challenge: Hex
  chainId: number
  expiresAt: string
  registrationKind: SliceWalletCredentialRegistrationKind
}

export type SliceWalletCredentialListChallenge = {
  challenge: Hex
  chainId: number
  expiresAt: string
  purpose: "credential-list"
}

export type SliceWalletCredentialAccountsChallenge = {
  challenge: Hex
  chainId: number
  expiresAt: string
  purpose: "credential-accounts"
}

export type SliceWalletCredentialRowClassification = {
  credential: SliceWalletRegistryCredential
  status: "active" | "inactive" | "unavailable"
}

/**
 * What a chain holds of a credential row's account, as its classification
 * reads it: whether the account has code there and, where it has, the owner
 * holding its root alone (null where several hold it, or none, or where
 * Kernel's root is not WeightedValidator) and whether the row's passkey is
 * installed as a device.
 */
export type SliceWalletCredentialAccountRead =
  | { deployed: false }
  | { deployed: true; deviceInstalled: boolean; rootOwner: Address | null }

export type SliceWalletCredentialListAuthorization = {
  accountAddress: Address
  accountFactory?: Address
  accountFactoryData?: Hex
  challenge: Hex
  chainId: number
  expiresAt: string
  signature: Hex
}
