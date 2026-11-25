import type { Address, Hex } from "viem"
import type { sliceWalletAppPermissionStatuses } from "../appPermission"
import type { SerializedWalletPolicyDescriptor } from "./policy"

export type SliceWalletAppPermissionStatus =
  (typeof sliceWalletAppPermissionStatuses)[number]

export type SliceWalletAppPermissionPolicyDescriptor = {
  account: Address
  calls: {
    parameterRules: {
      condition: "equal" | "greater_than" | "less_than_or_equal" | "not_equal"
      offset: number
      params: Hex[]
    }[]
    selector: Hex
    target: Address
    valueLimit: string
  }[]
  chainId: number
  feeLimit: NonNullable<SerializedWalletPolicyDescriptor["feeLimit"]>
  grantKind: "generic"
  rateLimit?: {
    count: number
    intervalSec: number
  }
  spendingLimits: {
    allowance: string
    periodSec: number
    token: Address
  }[]
  validAfter: number
  validUntil: number
  version: 1
}

export type SliceWalletAppPermissionIdentity = {
  accountAddress: Address
  accountIndex: number
  appOrigin: string
  chainId: number
  permissionId: Hex
  policy: SliceWalletAppPermissionPolicyDescriptor
  policyHash: Hex
  signerAddress: Address
  signerPublicKey: Hex
}

export type SliceWalletAppPermissionRecord =
  SliceWalletAppPermissionIdentity & {
    activatedAt: string | null
    createdAt: string
    enableNonce: string
    expiresAt: string
    id: string
    revocationUserOperationHash: Hex | null
    revokedAt: string | null
    /**
     * What its spending limits have counted, as Slice's index holds it: for
     * each limited token, the total `spent` in the period `window` (block
     * time / the limit's period) it last spent in. Null where the index
     * can't answer.
     */
    spending: SliceWalletAppPermissionSpending[] | null
    status: SliceWalletAppPermissionStatus
  }

export type SliceWalletAppPermissionSpending = {
  spent: string
  token: Address
  window: number
}

export type SliceWalletAppPermissionRegistrationAuthorizationInput =
  SliceWalletAppPermissionIdentity & {
    action: "register"
    challenge: Hex
    challengeExpiresAt: number
    requestHash: Hex
  }

export type SliceWalletAppPermissionJsonValue =
  | boolean
  | null
  | number
  | string
  | SliceWalletAppPermissionJsonValue[]
  | {
      readonly [key: string]: SliceWalletAppPermissionJsonValue | undefined
    }
