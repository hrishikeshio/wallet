import { type Address, type Hex, isAddress, isAddressEqual, isHex } from "viem"
import { assertSliceWalletAccountIndex } from "./accountIndex"
import { sliceWalletGrantLatestEndSec } from "./constants"
import {
  hashSliceWalletAppPermissionRegistrationFields,
  hashSliceWalletAppPermissionRequestFields,
  hashSliceWalletAppPermissionRootAuthorizationFields
} from "./frame/messages"
import { getSliceWalletP256SignerId } from "./p256Server"
import {
  getWalletPermissionId,
  getWalletPolicyHash,
  parseSerializedWalletPolicyDescriptor,
  serializeWalletPolicyDescriptor
} from "./policy"
import type {
  SliceWalletAppPermissionIdentity,
  SliceWalletAppPermissionJsonValue,
  SliceWalletAppPermissionPolicyDescriptor,
  SliceWalletAppPermissionRecord,
  SliceWalletAppPermissionRegistrationAuthorizationInput,
  SliceWalletAppPermissionSpending
} from "./types/appPermission"
import type {
  WalletPolicyDescriptor,
  WalletPolicyJsonValue
} from "./types/policy"

export const sliceWalletAppPermissionStatuses = [
  "authorized",
  "active",
  "revoked",
  "expired",
  "invalid"
] as const

type AppPermissionRecord = {
  readonly [key: string]: SliceWalletAppPermissionJsonValue | undefined
}

const record = (
  value: SliceWalletAppPermissionJsonValue,
  label: string
): AppPermissionRecord => {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new Error(`${label} must be an object.`)
  }
  return value
}

const assertOnlyKeys = (
  value: AppPermissionRecord,
  keys: readonly string[],
  label: string
) => {
  const allowed = new Set(keys)
  if (
    Object.keys(value).length !== keys.length ||
    Object.keys(value).some((key) => !allowed.has(key))
  ) {
    throw new Error(`${label} contains an unknown or missing field.`)
  }
}

const address = (
  value: SliceWalletAppPermissionJsonValue | undefined,
  label: string
) => {
  if (typeof value !== "string" || !isAddress(value)) {
    throw new Error(`${label} must be an address.`)
  }
  return value.toLowerCase() as Address
}

const fixedHex = (
  value: SliceWalletAppPermissionJsonValue | undefined,
  size: number,
  label: string
) => {
  if (
    typeof value !== "string" ||
    !isHex(value, { strict: true }) ||
    value !== value.toLowerCase() ||
    value.length !== 2 + size * 2
  ) {
    throw new Error(`${label} must be canonical ${size}-byte hex.`)
  }
  return value as Hex
}

const positiveInteger = (
  value: SliceWalletAppPermissionJsonValue | undefined,
  label: string
) => {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value <= 0) {
    throw new Error(`${label} must be a positive safe integer.`)
  }
  return value
}

export const normalizeSliceWalletAppOrigin = (value: string) => {
  let url: URL
  try {
    url = new URL(value)
  } catch {
    throw new Error("Application origin is invalid.")
  }
  const isLoopback =
    url.protocol === "http:" &&
    (url.hostname === "localhost" ||
      url.hostname === "127.0.0.1" ||
      url.hostname === "[::1]")
  if (
    (url.protocol !== "https:" && !isLoopback) ||
    url.username !== "" ||
    url.password !== "" ||
    url.pathname !== "/" ||
    url.search !== "" ||
    url.hash !== ""
  ) {
    throw new Error(
      "Application origin must be HTTPS, or HTTP on a loopback host."
    )
  }
  return url.origin
}

/** An app grant's description as the registry keeps it: every limit named. */
const toAppPermissionPolicyDescriptor = (
  policy: WalletPolicyDescriptor
): SliceWalletAppPermissionPolicyDescriptor => {
  const { feeLimit, spendingLimits, ...serialized } =
    serializeWalletPolicyDescriptor(policy)
  if (feeLimit === undefined || spendingLimits === undefined) {
    throw new Error("Generic permission policy is missing its limits.")
  }
  return { ...serialized, feeLimit, grantKind: "generic", spendingLimits }
}

export const normalizeSliceWalletAppPermissionIdentity = (
  identity: SliceWalletAppPermissionIdentity
): SliceWalletAppPermissionIdentity => {
  const policy = parseSerializedWalletPolicyDescriptor(
    identity.policy as WalletPolicyJsonValue
  )
  const accountAddress = address(identity.accountAddress, "Permission account")
  const signerAddress = address(identity.signerAddress, "Permission signer")
  const signerPublicKey = fixedHex(
    identity.signerPublicKey,
    65,
    "Permission signer public key"
  )
  if (
    !signerPublicKey.startsWith("0x04") ||
    policy.grantKind !== "generic" ||
    !isAddressEqual(policy.account, accountAddress) ||
    policy.chainId !== identity.chainId ||
    policy.validUntil > sliceWalletGrantLatestEndSec
  ) {
    throw new Error("Generic permission policy identity is inconsistent.")
  }
  const policyHash = getWalletPolicyHash(policy)
  const expectedSigner = getSliceWalletP256SignerId(signerPublicKey)
  const permissionId = getWalletPermissionId(policy, expectedSigner)
  if (
    !isAddressEqual(signerAddress, expectedSigner) ||
    identity.policyHash.toLowerCase() !== policyHash.toLowerCase() ||
    identity.permissionId.toLowerCase() !== permissionId.toLowerCase()
  ) {
    throw new Error("Generic permission derived identity does not match.")
  }
  return {
    accountAddress,
    accountIndex: assertSliceWalletAccountIndex(identity.accountIndex),
    appOrigin: normalizeSliceWalletAppOrigin(identity.appOrigin),
    chainId: positiveInteger(identity.chainId, "Permission chain id"),
    permissionId,
    policy: toAppPermissionPolicyDescriptor(policy),
    policyHash,
    signerAddress: expectedSigner,
    signerPublicKey
  }
}

export const parseSliceWalletAppPermissionIdentity = (
  value: SliceWalletAppPermissionJsonValue
) => {
  const input = record(value, "Application permission identity")
  assertOnlyKeys(
    input,
    [
      "accountAddress",
      "accountIndex",
      "appOrigin",
      "chainId",
      "permissionId",
      "policy",
      "policyHash",
      "signerAddress",
      "signerPublicKey"
    ],
    "Application permission identity"
  )
  if (
    typeof input.accountIndex !== "number" ||
    !Number.isSafeInteger(input.accountIndex) ||
    typeof input.appOrigin !== "string" ||
    typeof input.policy !== "object" ||
    input.policy === null ||
    Array.isArray(input.policy)
  ) {
    throw new Error("Application permission identity is invalid.")
  }
  return normalizeSliceWalletAppPermissionIdentity({
    accountAddress: address(input.accountAddress, "Permission account"),
    accountIndex: assertSliceWalletAccountIndex(input.accountIndex),
    appOrigin: input.appOrigin,
    chainId: positiveInteger(input.chainId, "Permission chain id"),
    permissionId: fixedHex(input.permissionId, 4, "Permission id"),
    policy: input.policy as SliceWalletAppPermissionPolicyDescriptor,
    policyHash: fixedHex(input.policyHash, 32, "Permission policy hash"),
    signerAddress: address(input.signerAddress, "Permission signer"),
    signerPublicKey: fixedHex(
      input.signerPublicKey,
      65,
      "Permission signer public key"
    )
  })
}

const isoTimestamp = (
  value: SliceWalletAppPermissionJsonValue | undefined,
  label: string,
  nullable = false
) => {
  if (nullable && value === null) return null
  if (typeof value !== "string") {
    throw new Error(`${label} must be an ISO timestamp.`)
  }
  const timestamp = Date.parse(value)
  if (
    !Number.isFinite(timestamp) ||
    new Date(timestamp).toISOString() !== value
  ) {
    throw new Error(`${label} must be a canonical ISO timestamp.`)
  }
  return value
}

export const parseSliceWalletAppPermissionRecord = (
  value: SliceWalletAppPermissionJsonValue
): SliceWalletAppPermissionRecord => {
  const input = record(value, "Application permission record")
  assertOnlyKeys(
    input,
    [
      "accountAddress",
      "accountIndex",
      "activatedAt",
      "appOrigin",
      "chainId",
      "createdAt",
      "enableNonce",
      "expiresAt",
      "id",
      "permissionId",
      "policy",
      "policyHash",
      "revocationUserOperationHash",
      "revokedAt",
      "signerAddress",
      "signerPublicKey",
      "spending",
      "status"
    ],
    "Application permission record"
  )
  const identity = parseSliceWalletAppPermissionIdentity({
    accountAddress: input.accountAddress,
    accountIndex: input.accountIndex,
    appOrigin: input.appOrigin,
    chainId: input.chainId,
    permissionId: input.permissionId,
    policy: input.policy,
    policyHash: input.policyHash,
    signerAddress: input.signerAddress,
    signerPublicKey: input.signerPublicKey
  })
  const activatedAt = isoTimestamp(input.activatedAt, "Activation time", true)
  const createdAt = isoTimestamp(input.createdAt, "Creation time")
  const expiresAt = isoTimestamp(input.expiresAt, "Expiry time")
  const enableNonce =
    typeof input.enableNonce === "string" && /^\d+$/.test(input.enableNonce)
      ? BigInt(input.enableNonce).toString()
      : null
  const revokedAt = isoTimestamp(input.revokedAt, "Revocation time", true)
  const status = sliceWalletAppPermissionStatuses.find(
    (candidate) => candidate === input.status
  )
  const revocationUserOperationHash =
    input.revocationUserOperationHash === null
      ? null
      : fixedHex(
          input.revocationUserOperationHash,
          32,
          "Revocation UserOperation hash"
        )
  if (
    typeof input.id !== "string" ||
    !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(
      input.id
    ) ||
    status === undefined ||
    enableNonce === null ||
    new Date(expiresAt as string).getTime() !==
      identity.policy.validUntil * 1_000
  ) {
    throw new Error("Application permission record is invalid.")
  }
  const lifecycleIsConsistent =
    status === "invalid" ||
    (status === "authorized" &&
      activatedAt === null &&
      revokedAt === null &&
      revocationUserOperationHash === null) ||
    (status === "active" &&
      activatedAt !== null &&
      revokedAt === null &&
      revocationUserOperationHash === null) ||
    (status === "expired" &&
      revokedAt === null &&
      revocationUserOperationHash === null) ||
    (status === "revoked" && revokedAt !== null)
  if (!lifecycleIsConsistent) {
    throw new Error("Application permission lifecycle is inconsistent.")
  }
  return {
    ...identity,
    activatedAt,
    createdAt: createdAt as string,
    enableNonce,
    expiresAt: expiresAt as string,
    id: input.id,
    revocationUserOperationHash,
    revokedAt,
    spending: parseAppPermissionSpending(input.spending),
    status
  }
}

/** Only tokens its limits name, once each, with a count and a window. */
const parseAppPermissionSpending = (
  value: SliceWalletAppPermissionJsonValue | undefined
): SliceWalletAppPermissionSpending[] | null => {
  if (value === null) return null
  if (!Array.isArray(value) || value.length > 16) {
    throw new Error("Application permission spending is invalid.")
  }
  return value.map((item) => {
    const entry = record(item, "Application permission spending")
    assertOnlyKeys(
      entry,
      ["spent", "token", "window"],
      "Application permission spending"
    )
    if (
      typeof entry.spent !== "string" ||
      !/^\d+$/.test(entry.spent) ||
      typeof entry.window !== "number" ||
      !Number.isSafeInteger(entry.window) ||
      entry.window < 0
    ) {
      throw new Error("Application permission spending is invalid.")
    }
    return {
      spent: BigInt(entry.spent).toString(),
      token: address(entry.token, "Spending token"),
      window: entry.window
    }
  })
}

const toAppPermissionIdentityFields = (
  identity: SliceWalletAppPermissionIdentity
) => {
  const normalized = normalizeSliceWalletAppPermissionIdentity(identity)
  return {
    accountAddress: normalized.accountAddress,
    accountIndex: normalized.accountIndex,
    appOrigin: normalized.appOrigin,
    chainId: normalized.chainId,
    permissionId: normalized.permissionId,
    policyHash: normalized.policyHash,
    signerAddress: normalized.signerAddress,
    signerPublicKey: normalized.signerPublicKey
  }
}

export const hashSliceWalletAppPermissionRequest = (
  identity: SliceWalletAppPermissionIdentity
) =>
  hashSliceWalletAppPermissionRequestFields(
    toAppPermissionIdentityFields(identity)
  )

const toAppPermissionAuthorizationFields = (
  input: SliceWalletAppPermissionRegistrationAuthorizationInput
) => {
  if (input.action !== "register") {
    throw new Error("Unsupported application permission action.")
  }
  if (
    !Number.isSafeInteger(input.challengeExpiresAt) ||
    input.challengeExpiresAt <= 0
  ) {
    throw new Error("Application permission challenge expiry is invalid.")
  }
  const requestHash = fixedHex(input.requestHash, 32, "Permission request hash")
  const expectedRequestHash = hashSliceWalletAppPermissionRequest(input)
  if (requestHash !== expectedRequestHash) {
    throw new Error("Application permission request hash does not match.")
  }
  return {
    ...toAppPermissionIdentityFields(input),
    action: input.action,
    challenge: fixedHex(input.challenge, 32, "Permission challenge"),
    challengeExpiresAt: input.challengeExpiresAt,
    requestHash
  }
}

export const hashSliceWalletAppPermissionRootAuthorization = (
  input: SliceWalletAppPermissionRegistrationAuthorizationInput
) =>
  hashSliceWalletAppPermissionRootAuthorizationFields(
    toAppPermissionAuthorizationFields(input)
  )

export const hashSliceWalletAppPermissionRegistration = (
  input: SliceWalletAppPermissionRegistrationAuthorizationInput
) =>
  hashSliceWalletAppPermissionRegistrationFields(
    toAppPermissionAuthorizationFields(input)
  )
