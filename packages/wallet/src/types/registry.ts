import type { Address, Hex } from "viem"
import type {
  SliceWalletCredentialRegistrationKind,
  SliceWalletNetworkFeeSetting,
  SliceWalletRecoveryGuardians
} from "../protocol/index"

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
 * A passkey's registration as the public lookup answers it, with its
 * account's network fee setting (null while unset), which the account's app
 * grants are composed from and Slice's co-signers follow.
 */
export type SliceWalletRegistryCredentialLookup =
  SliceWalletRegistryCredential & {
    networkFees: SliceWalletNetworkFeeSetting | null
  }

/**
 * A passkey's row as the registry answers the passkey itself (once it has
 * asserted itself) or its account's own session: with what the public
 * answers leave out. `removedAt` is when the account removed the passkey,
 * or null.
 */
export type SliceWalletRegistryOwnCredential = SliceWalletRegistryCredential & {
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
 * reads it: whether the account has code there and, where it has, whether
 * the row's passkey is an owner of its root (never where Kernel's root is
 * not WeightedValidator).
 */
export type SliceWalletCredentialAccountRead =
  | { deployed: false }
  | { deployed: true; owner: boolean }

export type SliceWalletCredentialListAuthorization = {
  accountAddress: Address
  accountFactory?: Address
  accountFactoryData?: Hex
  challenge: Hex
  chainId: number
  expiresAt: string
  signature: Hex
}
