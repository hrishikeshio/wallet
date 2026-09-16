import type { Address, Hex } from "viem"
import type {
  CreateSliceWalletApiAccessActivityClientArgs,
  JsonValue,
  SliceWalletApiAccessActivity,
  SliceWalletApiAccessActivityClient,
  SliceWalletApiAccessActivityKind,
  SliceWalletApiAccessActivityListInput,
  SliceWalletApiAccessActivityPage,
  SliceWalletApiAccessActivityStatus,
  SliceWalletApiReplacedPermission
} from "./types"

export const sliceWalletApiAccessActivityKinds = [
  "connection",
  "hosted_signing",
  "wallet_permission"
] as const satisfies readonly SliceWalletApiAccessActivityKind[]

export const sliceWalletApiAccessActivityStatuses = [
  "active",
  "connected",
  "disconnected",
  "registered",
  "revocation_requested",
  "revoked",
  "stopped"
] as const satisfies readonly SliceWalletApiAccessActivityStatus[]

export const sliceWalletApiAccessActivityCoveredEvents = [
  "connection_granted",
  "connection_disconnected",
  "connection_revocation_verified",
  "hosted_signing_stopped",
  "wallet_permission_registered",
  "wallet_permission_activation_verified",
  "wallet_permission_revocation_requested",
  "wallet_permission_revocation_verified"
] as const

export const sliceWalletApiAccessActivityExcludedEvents = [
  "passkey",
  "recovery"
] as const

type ApiAccessActivityIdentity =
  | {
      connectionId: string
      kind: "connection"
      status: "connected" | "disconnected" | "revoked"
    }
  | {
      connectionId: string
      kind: "hosted_signing"
      status: "stopped"
      transitionId: string
    }
  | {
      kind: "wallet_permission"
      permissionRecordId: string
      status: "active" | "registered" | "revocation_requested" | "revoked"
    }

const sourceIdentityPattern = /^[A-Za-z0-9_-]{1,128}$/
const apiAccessActivityIdPattern =
  /^(?:connection:[A-Za-z0-9_-]{1,128}:(?:connected|disconnected|revoked)|hosted-signing:[A-Za-z0-9_-]{1,128}:[A-Za-z0-9_-]{1,128}:stopped|wallet-permission:[A-Za-z0-9_-]{1,128}:(?:active|registered|revocation_requested|revoked))$/

const assertSourceIdentity = (value: string) => {
  if (!sourceIdentityPattern.test(value)) {
    throw new Error("Slice API access activity identity is not canonical.")
  }
}

export const createSliceWalletApiAccessActivityId = (
  identity: ApiAccessActivityIdentity
) => {
  if (identity.kind === "connection") {
    assertSourceIdentity(identity.connectionId)
    return `connection:${identity.connectionId}:${identity.status}`
  }
  if (identity.kind === "hosted_signing") {
    assertSourceIdentity(identity.connectionId)
    assertSourceIdentity(identity.transitionId)
    return `hosted-signing:${identity.connectionId}:${identity.transitionId}:stopped`
  }
  assertSourceIdentity(identity.permissionRecordId)
  return `wallet-permission:${identity.permissionRecordId}:${identity.status}`
}

export const isSliceWalletApiAccessActivityId = (value: string) =>
  apiAccessActivityIdPattern.test(value)

type JsonObject = { readonly [key: string]: JsonValue | undefined }

const isJsonObject = (value: JsonValue | undefined): value is JsonObject =>
  typeof value === "object" && value !== null && !Array.isArray(value)

const hasOnlyKeys = (value: JsonObject, keys: readonly string[]) =>
  Object.keys(value).sort().join(",") === [...keys].sort().join(",")

const isCanonicalTimestamp = (value: JsonValue | undefined): value is string =>
  typeof value === "string" &&
  !Number.isNaN(Date.parse(value)) &&
  new Date(value).toISOString() === value

const isAddress = (value: JsonValue | undefined): value is Address =>
  typeof value === "string" && /^0x[0-9a-f]{40}$/.test(value)

const isHex = (value: JsonValue | undefined, bytes: number): value is Hex =>
  typeof value === "string" &&
  new RegExp(`^0x[0-9a-f]{${bytes * 2}}$`).test(value)

const isPositiveSafeInteger = (value: JsonValue | undefined): value is number =>
  typeof value === "number" && Number.isSafeInteger(value) && value > 0

const parseReplaces = (
  value: JsonValue | undefined
): readonly SliceWalletApiReplacedPermission[] => {
  if (!Array.isArray(value) || value.length > 50) {
    throw new Error("Slice API replacement activity is invalid.")
  }
  return value.map((candidate) => {
    if (
      !isJsonObject(candidate) ||
      !hasOnlyKeys(candidate, ["permissionId", "permissionRecordId"]) ||
      !isHex(candidate.permissionId, 4) ||
      typeof candidate.permissionRecordId !== "string" ||
      !sourceIdentityPattern.test(candidate.permissionRecordId)
    ) {
      throw new Error("Slice API replacement activity is invalid.")
    }
    return {
      permissionId: candidate.permissionId,
      permissionRecordId: candidate.permissionRecordId
    }
  })
}

const commonKeys = [
  "account",
  "chainId",
  "evidence",
  "id",
  "kind",
  "observedAt",
  "occurredAt",
  "recordedAt",
  "source",
  "status"
] as const

const parseActivity = (value: JsonValue): SliceWalletApiAccessActivity => {
  if (
    !isJsonObject(value) ||
    typeof value.id !== "string" ||
    !isSliceWalletApiAccessActivityId(value.id) ||
    !isAddress(value.account) ||
    (value.chainId !== null && !isPositiveSafeInteger(value.chainId)) ||
    !isCanonicalTimestamp(value.observedAt) ||
    !isCanonicalTimestamp(value.recordedAt) ||
    value.source !== "slice_api_access"
  ) {
    throw new Error("Slice API access activity is invalid.")
  }

  if (value.kind === "connection") {
    if (
      !hasOnlyKeys(value, [...commonKeys, "clientId", "connectionId"]) ||
      typeof value.clientId !== "string" ||
      value.clientId.length < 1 ||
      value.clientId.length > 2_048 ||
      typeof value.connectionId !== "string" ||
      !sourceIdentityPattern.test(value.connectionId) ||
      value.id !==
        createSliceWalletApiAccessActivityId({
          connectionId: value.connectionId,
          kind: "connection",
          status: value.status as "connected" | "disconnected" | "revoked"
        })
    ) {
      throw new Error("Slice API connection activity is invalid.")
    }
    if (
      (value.status === "connected" || value.status === "disconnected") &&
      value.chainId === null &&
      value.evidence === "api_mutation" &&
      isCanonicalTimestamp(value.occurredAt)
    ) {
      return value as SliceWalletApiAccessActivity
    }
    if (
      value.status === "revoked" &&
      isPositiveSafeInteger(value.chainId) &&
      value.evidence === "onchain_observation" &&
      value.occurredAt === null
    ) {
      return value as SliceWalletApiAccessActivity
    }
    throw new Error("Slice API connection evidence is invalid.")
  }

  if (value.kind === "hosted_signing") {
    if (
      !hasOnlyKeys(value, [...commonKeys, "clientId", "connectionId"]) ||
      value.chainId !== null ||
      value.evidence !== "api_mutation" ||
      value.status !== "stopped" ||
      !isCanonicalTimestamp(value.occurredAt) ||
      typeof value.clientId !== "string" ||
      value.clientId.length < 1 ||
      value.clientId.length > 2_048 ||
      typeof value.connectionId !== "string" ||
      !sourceIdentityPattern.test(value.connectionId)
    ) {
      throw new Error("Slice API hosted-signing activity is invalid.")
    }
    return value as SliceWalletApiAccessActivity
  }

  if (
    value.kind !== "wallet_permission" ||
    !hasOnlyKeys(value, [
      ...commonKeys,
      "appOrigin",
      "connectionId",
      "grantKind",
      "permissionId",
      "permissionRecordId",
      "replaces",
      "signerAddress",
      "userOperationHash"
    ]) ||
    !isPositiveSafeInteger(value.chainId) ||
    typeof value.appOrigin !== "string" ||
    value.appOrigin.length < 1 ||
    value.appOrigin.length > 2_048 ||
    (value.connectionId !== null &&
      (typeof value.connectionId !== "string" ||
        !sourceIdentityPattern.test(value.connectionId))) ||
    (value.grantKind !== "checkout" && value.grantKind !== "management") ||
    !isHex(value.permissionId, 4) ||
    typeof value.permissionRecordId !== "string" ||
    !sourceIdentityPattern.test(value.permissionRecordId) ||
    !isAddress(value.signerAddress) ||
    (value.userOperationHash !== null && !isHex(value.userOperationHash, 32)) ||
    value.id !==
      createSliceWalletApiAccessActivityId({
        kind: "wallet_permission",
        permissionRecordId: value.permissionRecordId,
        status: value.status as
          | "active"
          | "registered"
          | "revocation_requested"
          | "revoked"
      })
  ) {
    throw new Error("Slice API wallet-permission activity is invalid.")
  }
  parseReplaces(value.replaces)
  if (
    (value.status === "registered" ||
      value.status === "revocation_requested") &&
    value.evidence === "api_mutation" &&
    isCanonicalTimestamp(value.occurredAt) &&
    value.userOperationHash === null
  ) {
    return value as SliceWalletApiAccessActivity
  }
  if (
    (value.status === "active" || value.status === "revoked") &&
    value.evidence === "onchain_observation" &&
    value.occurredAt === null &&
    (value.status === "revoked" || value.userOperationHash === null)
  ) {
    return value as SliceWalletApiAccessActivity
  }
  throw new Error("Slice API wallet-permission evidence is invalid.")
}

export const parseSliceWalletApiAccessActivityPage = (
  value: JsonValue
): SliceWalletApiAccessActivityPage => {
  if (
    !isJsonObject(value) ||
    !hasOnlyKeys(value, ["coverage", "cursor", "items", "observedAt"]) ||
    (value.cursor !== null &&
      (typeof value.cursor !== "string" || value.cursor.length > 512)) ||
    !Array.isArray(value.items) ||
    value.items.length > 50 ||
    !isCanonicalTimestamp(value.observedAt) ||
    !isJsonObject(value.coverage) ||
    !hasOnlyKeys(value.coverage, [
      "chainId",
      "coveredEvents",
      "earlierEvents",
      "excludedEvents",
      "retainedFrom",
      "source",
      "unboundEvents"
    ]) ||
    !isPositiveSafeInteger(value.coverage.chainId) ||
    value.coverage.source !== "slice_api_access" ||
    value.coverage.earlierEvents !== "not_recorded" ||
    value.coverage.unboundEvents !== "included" ||
    (value.coverage.retainedFrom !== null &&
      !isCanonicalTimestamp(value.coverage.retainedFrom)) ||
    !Array.isArray(value.coverage.coveredEvents) ||
    value.coverage.coveredEvents.join(",") !==
      sliceWalletApiAccessActivityCoveredEvents.join(",") ||
    !Array.isArray(value.coverage.excludedEvents) ||
    value.coverage.excludedEvents.join(",") !==
      sliceWalletApiAccessActivityExcludedEvents.join(",")
  ) {
    throw new Error("Slice API access activity page is invalid.")
  }
  return {
    coverage: {
      chainId: value.coverage.chainId,
      coveredEvents: [...sliceWalletApiAccessActivityCoveredEvents],
      earlierEvents: "not_recorded",
      excludedEvents: [...sliceWalletApiAccessActivityExcludedEvents],
      retainedFrom: value.coverage.retainedFrom,
      source: "slice_api_access",
      unboundEvents: "included"
    },
    cursor: value.cursor,
    items: value.items.map(parseActivity),
    observedAt: value.observedAt
  }
}

const assertUniqueValues = <Value extends string>(
  values: readonly Value[] | undefined,
  valid: readonly string[]
) => {
  if (
    values !== undefined &&
    (values.length < 1 ||
      values.length > valid.length ||
      new Set(values).size !== values.length ||
      values.some((value) => !valid.includes(value)))
  ) {
    throw new Error("Slice API access activity filter is invalid.")
  }
}

const validateInput = (input: SliceWalletApiAccessActivityListInput) => {
  // The API owns the authoritative supported-chain set (commerce plus Slice ID
  // authorization chains); the client only rejects non-positive/unsafe ids.
  if (!Number.isSafeInteger(input.chainId) || input.chainId < 1) {
    throw new Error("Slice API access activity chain is invalid.")
  }
  const limit = input.limit ?? 50
  if (!Number.isSafeInteger(limit) || limit < 1 || limit > 50) {
    throw new Error("Slice API access activity limit is invalid.")
  }
  if (
    input.cursor !== undefined &&
    (input.cursor.length < 1 || input.cursor.length > 512)
  ) {
    throw new Error("Slice API access activity cursor is invalid.")
  }
  assertUniqueValues(input.kinds, sliceWalletApiAccessActivityKinds)
  assertUniqueValues(input.statuses, sliceWalletApiAccessActivityStatuses)
  return limit
}

export const createSliceWalletApiAccessActivityClient = (
  args: CreateSliceWalletApiAccessActivityClientArgs
): SliceWalletApiAccessActivityClient => ({
  list: async (input) => {
    const limit = validateInput(input)
    const response = await args.fetch(args.url, {
      body: JSON.stringify({
        chainId: input.chainId,
        request: {
          ...(input.cursor === undefined ? {} : { cursor: input.cursor }),
          ...(input.kinds === undefined ? {} : { kinds: input.kinds }),
          limit,
          ...(input.statuses === undefined ? {} : { statuses: input.statuses })
        }
      }),
      headers: { "content-type": "application/json" },
      method: "POST"
    })
    if (!response.ok) {
      throw new Error(
        `Slice API access activity listing failed (${response.status}).`
      )
    }
    return parseSliceWalletApiAccessActivityPage(
      (await response.json()) as JsonValue
    )
  }
})
