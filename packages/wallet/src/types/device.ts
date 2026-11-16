import type { Address, Hex, LocalAccount } from "viem"
import type {
  SliceKernelInstall,
  SliceKernelModularSigner,
  SliceWalletRegisteredRootCredential
} from "../protocol/index"
import type { SliceWalletPublicClient } from "./account"
import type { SliceWalletAccountTargetMarkers } from "./accountTarget"
import type {
  SliceWalletAccountCreation,
  SliceWalletAccountState
} from "./rotation"

export type SliceWalletDeviceCredential = {
  credentialIdHash: Hex
  publicKey: Hex
}

export type CreateSliceWalletDeviceValidatorParameters = {
  chainId: number
  client: SliceWalletPublicClient
  credential: SliceWalletDeviceCredential
  factoryVersion?: string
  signer: SliceKernelModularSigner
}

export type BuildSliceWalletDeviceCallsParameters =
  CreateSliceWalletDeviceValidatorParameters & {
    account: Address
    /** Reuse a state read covering this device permission. */
    state?: SliceWalletAccountState
  }

/**
 * The main passkey's approval of a device passkey, signed once and good on
 * every chain: Kernel's `InstallPackages` of the device's permission, with
 * no chain id in its domain, at the first nonce of an install-nonce key that
 * is the device's own. The device's first operation on a chain carries it
 * and installs the device there. It is what the ID registry and the device
 * keep; the account and the device it is for are theirs to keep beside it.
 */
export type SliceWalletDeviceApproval = {
  /**
   * The approval's install-key index, from 0 to 3. Approvals kept for one
   * passkey share an index; removal burns every unused key and is final.
   * It selects the install-nonce key (`getSliceWalletDeviceInstallNonceKey`).
   */
  index: number
  /**
   * The root configuration hash it was signed under. The approval installs
   * the device on every chain whose root holds that configuration, which
   * includes every chain where the account has no code if it was signed
   * under the creation's.
   */
  configuration: Hex
  /** The main passkey that signed it. */
  root: SliceWalletRegisteredRootCredential
  /**
   * The main passkey's packed approval of the install digest under
   * `configuration` (`getSliceWalletDeviceApprovalChallenge`), as the root
   * validator checks it.
   */
  signature: Hex
}

/** A device passkey on one chain, from a single read at one block. */
export type SliceWalletDeviceState = {
  /**
   * The account's target as the chain records it, when the read asked for
   * it (`accountTarget`). Its `floor` is `installNonceFloor`.
   */
  accountTarget?: SliceWalletAccountTargetMarkers
  /** The approval whose install-nonce key was read. */
  approvalIndex: number
  /** Whether the account has code. */
  deployed: boolean
  /**
   * EntryPoint's next nonce for the device's operations: `plain` once it is
   * installed, `enabling` for the one that installs it (mode 0x0c).
   */
  entryPointNonce: { enabling: bigint; plain: bigint }
  /**
   * Kernel's next install nonce on the device's key, the floor included
   * (`nonce(key)`). An approval is unused while this is still its own nonce,
   * the key's first; past it, the approval was spent or burned.
   */
  installNonce: bigint
  /**
   * Kernel's floor under every install-nonce key (`validNonceFrom`): 0 unless
   * something raised it, which ends every unused approval of the account.
   */
  installNonceFloor: bigint
  /**
   * Whether the account holds this passkey as a device: its permission with
   * DevicePolicy alone and WebAuthnSigner keeping this passkey's key.
   */
  installed: boolean
  permissionId: Hex
  /**
   * The configuration hash of the account's root on the chain. Null where
   * the account has no code (its root is then the one it is created with)
   * or Kernel's root is not WeightedValidator.
   */
  rootConfiguration: Hex | null
  /**
   * The owner holding the account's root alone on the chain (a passkey's
   * `getSliceWalletP256SignerId`), or null where it has no code, several
   * owners or another root.
   */
  rootOwner: Address | null
}

/**
 * How a device passkey sends its next operation on a chain:
 * - `plain`: it is installed, and signs as any installed device.
 * - `enable`: it is not, and `approval` is unused there and signed by the
 *   chain's root: the operation carries it at `installNonce` and installs
 *   the device while it is validated.
 * - `unavailable`: it cannot act there. `no_approval`: it has none.
 *   `approval_spent`: its approval was used or burned there, and the device
 *   is not (or no longer) installed. `approval_of_another_root`: the chain's
 *   root is not the passkey that signed it.
 */
export type SliceWalletDeviceAction =
  | { mode: "plain" }
  | {
      approval: SliceWalletDeviceApproval
      installNonce: bigint
      mode: "enable"
    }
  | {
      mode: "unavailable"
      reason: "approval_of_another_root" | "approval_spent" | "no_approval"
    }

export type CreateSliceWalletDeviceKernelAccountParameters =
  CreateSliceWalletDeviceValidatorParameters & {
    account: Address
    accountIndex: bigint
    /**
     * The main passkey's approval of this device, when it has one. Where the
     * account does not hold the device yet, its first operation installs it
     * with this, and what it signs for the account before that carries it
     * as a sign-in proof.
     */
    approval?: SliceWalletDeviceApproval
    /**
     * What the account was created with besides its root. Its deployment
     * repeats it, so it matters only where the account has no code.
     */
    initConfig?: readonly SliceKernelInstall[]
    /**
     * The root the account is created with: its deployment installs it, and
     * it is the account's root wherever it has no code. It is not used where
     * the account has code.
     */
    rootCredential: SliceWalletRegisteredRootCredential
  }

export type BuildSliceWalletDeviceSignInProofParameters = {
  account: Address
  /** The root's approval of the device, unused on this chain. */
  approval: SliceWalletDeviceApproval
  chainId: number
  /**
   * How the account is created. With it, the proof holds whether or not the
   * account has code; without it, only where it has code.
   */
  creation?: SliceWalletAccountCreation
  credential: SliceWalletDeviceCredential
  factoryVersion?: string
  /** The device's own ERC-1271 signature for the account, in no wrapper. */
  signature: Hex
}

export type CreateSliceWalletDeviceSignerParameters = {
  account: LocalAccount
  credential: SliceWalletDeviceCredential
}

export type SliceWalletDeviceCall = {
  data: Hex
  to: Address
  value: bigint
}
