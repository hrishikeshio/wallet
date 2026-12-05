import type { Address, Hex, LocalAccount } from "viem"
import type {
  SliceKernelFactoryArgs,
  SliceKernelInstall,
  SliceTimelockPolicyParameters,
  SliceWalletRecoveryGuardians,
  SliceWalletRegisteredRootCredential
} from "../protocol/index"
import type { SliceWalletPublicClient } from "./account"
import type { SliceWalletRegistryCredential } from "./registry"

export type SliceRecoveryProposalStatus =
  | "none"
  | "pending"
  | "executed"
  | "cancelled"

export type CreateRecoveryPermissionAccountParameters = {
  accountIndex: bigint
  address: Address
  chainId: number
  client: SliceWalletPublicClient
  credential: SliceWalletRegisteredRootCredential
  enableSignature?: Hex
  factoryVersion?: string
  /** Which setup of the guardians' configuration the account holds; 0 at creation. */
  generation?: number
  /**
   * The root account's KernelFactory deployment (its
   * `getCounterfactualFactoryArgs`), for a root not deployed yet.
   */
  getCounterfactualFactoryArgs?: () => Promise<SliceKernelFactoryArgs>
  /**
   * The guardian that signs: a wallet whose weight alone reaches the
   * threshold. It signs typed data with its own key.
   */
  guardian: LocalAccount
  recoveryGuardians: SliceWalletRecoveryGuardians
  /** Must match the policy originally installed on an already-deployed account. Registry-created counterfactual accounts use the canonical default. */
  recoveryTimelock?: SliceTimelockPolicyParameters
}

export type CreateDeployedRecoveryPermissionAccountParameters = {
  accountIndex: bigint
  address: Address
  chainId: number
  client: SliceWalletPublicClient
  factoryVersion?: string
  /** Which setup of the guardians' configuration the account holds. */
  generation?: number
  guardian: LocalAccount
  recoveryGuardians: SliceWalletRecoveryGuardians
  /** Must match the policy originally installed on the account. */
  recoveryTimelock?: SliceTimelockPolicyParameters
}

export type SliceWalletRecoveryCodePayload = {
  account: Address
  accountIndex: number
  chainId: number
  credentialIdHash: Hex
  credentialPublicKey: Hex
  /**
   * The account's whole guardian set, the code among them: what a recovery
   * started from the code runs with, other guardians approving where the
   * code's weight doesn't reach the threshold alone.
   */
  recoveryGuardians: SliceWalletRecoveryGuardians
  /**
   * The recovery key's 32 random bytes: its secp256k1 key and its
   * leanSPHINCS key both derive from it (`deriveSliceWalletRecoveryCodeKeys`).
   */
  recoverySeed: Hex
  /** The original installs when a replacement recovery key cannot infer the account's genesis. */
  initConfig?: readonly SliceKernelInstall[]
}

export type RecoveryUserOperationGas = {
  callGasLimit: bigint
  maxFeePerGas: bigint
  maxPriorityFeePerGas: bigint
  preVerificationGas: bigint
  verificationGasLimit: bigint
}

export type SliceWalletRecoveryCall = {
  data: Hex
  to: Address
  value: bigint
}

/**
 * What a recovery proposal commits to: the execution's callData and the
 * nonce it runs at, the proposal's own nonce plus one: sequence 1 of the
 * request's own key (`getSliceWalletRecoveryNonceKey`).
 */
export type SliceWalletRecoveryProposal = {
  callData: Hex
  nonce: bigint
}

export type SliceWalletRecoveryJsonValue =
  | boolean
  | null
  | number
  | string
  | readonly SliceWalletRecoveryJsonValue[]
  | { readonly [key: string]: SliceWalletRecoveryJsonValue }

export type SliceWalletRecoveryHandoffAuthorizationRequest = {
  account: Address
  accountIndex: number
  challenge: Hex
  chainId: number
  credentialIdHash: Hex
  factoryVersion: string
  message: string
  nonce: Hex
  publicKey: Hex
  type: "slice-wallet:recovery-root-authorization"
  version: 1
}

export type SliceWalletRecoveryHandoffAuthorizationResponse = {
  nonce: Hex
  recoveryGuardians: SliceWalletRecoveryGuardians
  recoveryPermissionId: Hex
  /** The salt the handover installs the new passkey's root under. */
  rootSalt: Hex
  rootSignature: Hex
  type: "slice-wallet:recovery-root-signature"
  version: 1
}

export type SliceWalletRecoveryHandoffCredentialResponse = {
  credentialId: string
  nonce: Hex
  registry: SliceWalletRegistryCredential
  type: "slice-wallet:recovery-credential"
  version: 1
}

export type SliceWalletRecoveryHandoffErrorResponse = {
  message: string
  nonce: Hex
  type: "slice-wallet:recovery-error"
  version: 1
}
