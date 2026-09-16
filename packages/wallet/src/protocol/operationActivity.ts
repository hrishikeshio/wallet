import type {
  CreateSliceWalletOperationActivityClientArgs,
  JsonValue,
  SliceWalletOperationActivity,
  SliceWalletOperationActivityListInput,
  SliceWalletOperationActivityPage
} from "./types"

export const sliceWalletOperationActivitySources = [
  "slice_api_execution",
  "slice_id_send"
] as const

export const sliceWalletOperationActivityStatuses = [
  "signed",
  "submission_unknown",
  "submitted",
  "confirmed",
  "reverted"
] as const
const record = (
  value: JsonValue | undefined
): value is { [key: string]: JsonValue } =>
  typeof value === "object" && value !== null && !Array.isArray(value)
const address = (value: JsonValue | undefined) =>
  typeof value === "string" && /^0x[0-9a-f]{40}$/.test(value)
const hash = (value: JsonValue | undefined) =>
  typeof value === "string" && /^0x[0-9a-f]{64}$/.test(value)
const raw = (value: JsonValue | undefined) =>
  typeof value === "string" && /^(0|[1-9][0-9]*)$/.test(value)
const timestamp = (value: JsonValue | undefined) =>
  typeof value === "string" &&
  Number.isFinite(Date.parse(value)) &&
  new Date(value).toISOString() === value
const nullableTimestamp = (value: JsonValue | undefined) =>
  value === null || timestamp(value)
const nullableString = (value: JsonValue | undefined) =>
  value === null || typeof value === "string"

const parseActivity = (value: JsonValue): SliceWalletOperationActivity => {
  if (
    !record(value) ||
    !(
      value.source === "slice_api_execution" || value.source === "slice_id_send"
    ) ||
    !address(value.account) ||
    typeof value.chainId !== "number" ||
    !Number.isSafeInteger(value.chainId) ||
    value.chainId < 1 ||
    !hash(value.userOperationHash) ||
    value.id !== `operation:${value.chainId}:${value.userOperationHash}` ||
    !raw(value.nonceRaw) ||
    !hash(value.callDataHash) ||
    !(value.policyHash === null || hash(value.policyHash)) ||
    !(
      value.permissionId === null ||
      (typeof value.permissionId === "string" &&
        /^0x[0-9a-f]{8}$/.test(value.permissionId))
    ) ||
    !nullableString(value.delegationId) ||
    !nullableString(value.connectionId) ||
    !nullableString(value.appOrigin) ||
    typeof value.status !== "string" ||
    !sliceWalletOperationActivityStatuses.some(
      (status) => status === value.status
    ) ||
    !timestamp(value.recordedAt) ||
    !nullableTimestamp(value.signedAt) ||
    !nullableTimestamp(value.submittedAt) ||
    !nullableTimestamp(value.observedAt) ||
    !nullableTimestamp(value.confirmedAt) ||
    !(value.transactionHash === null || hash(value.transactionHash)) ||
    !(value.actualFeeRaw === null || raw(value.actualFeeRaw)) ||
    !Array.isArray(value.calls) ||
    value.calls.length < 1 ||
    value.calls.length > 64 ||
    value.calls.some(
      (call) =>
        !record(call) ||
        !address(call.to) ||
        !raw(call.valueRaw) ||
        !hash(call.dataHash) ||
        !(
          call.selector === null ||
          (typeof call.selector === "string" &&
            /^0x[0-9a-f]{8}$/.test(call.selector))
        )
    )
  )
    throw new Error("Recorded wallet operation is invalid.")
  if (
    value.source === "slice_api_execution"
      ? value.delegationId === null ||
        value.delegationId === "" ||
        value.permissionId === null ||
        value.policyHash === null ||
        value.signedAt === null ||
        value.transfer !== null
      : value.delegationId !== null ||
        value.policyHash !== null ||
        value.signedAt !== null ||
        value.connectionId !== null ||
        value.appOrigin !== null ||
        value.status === "signed" ||
        !record(value.transfer) ||
        !address(value.transfer.recipient) ||
        !raw(value.transfer.amountRaw) ||
        value.transfer.amountRaw === "0" ||
        !(
          value.transfer.tokenAddress === null ||
          address(value.transfer.tokenAddress)
        )
  )
    throw new Error(
      "Recorded wallet operation source evidence is inconsistent."
    )
  const final = value.status === "confirmed" || value.status === "reverted"
  if (
    final
      ? value.transactionHash === null ||
        value.confirmedAt === null ||
        value.observedAt === null ||
        value.actualFeeRaw === null
      : value.transactionHash !== null ||
        value.confirmedAt !== null ||
        value.actualFeeRaw !== null
  )
    throw new Error("Recorded wallet operation evidence is inconsistent.")
  return value as SliceWalletOperationActivity
}

export const parseSliceWalletOperationActivityPage = (
  value: JsonValue
): SliceWalletOperationActivityPage => {
  if (
    !record(value) ||
    !Array.isArray(value.items) ||
    value.items.length > 50 ||
    !nullableString(value.cursor) ||
    !timestamp(value.observedAt) ||
    !record(value.coverage) ||
    value.coverage.source !== "slice_wallet_operations" ||
    value.coverage.earlierEvents !== "not_recorded" ||
    typeof value.coverage.chainId !== "number" ||
    !Number.isSafeInteger(value.coverage.chainId) ||
    value.coverage.chainId < 1 ||
    !nullableTimestamp(value.coverage.retainedFrom)
  )
    throw new Error("Recorded wallet operation page is invalid.")
  const chainId = value.coverage.chainId
  const items = value.items.map(parseActivity)
  if (
    items.some((item) => item.chainId !== chainId) ||
    new Set(items.map((item) => item.id)).size !== items.length
  )
    throw new Error("Recorded wallet operation page identity is inconsistent.")
  return {
    items,
    cursor: value.cursor as string | null,
    observedAt: value.observedAt as string,
    coverage: value.coverage as SliceWalletOperationActivityPage["coverage"]
  }
}

export const createSliceWalletOperationActivityClient = (
  args: CreateSliceWalletOperationActivityClientArgs
) => ({
  list: async (input: SliceWalletOperationActivityListInput) => {
    const limit = input.limit ?? 50
    if (
      !Number.isSafeInteger(input.chainId) ||
      input.chainId < 1 ||
      !Number.isSafeInteger(limit) ||
      limit < 1 ||
      limit > 50 ||
      (input.cursor !== undefined &&
        (input.cursor.length === 0 || input.cursor.length > 2048)) ||
      (input.statuses !== undefined &&
        (input.statuses.length < 1 ||
          input.statuses.length > 5 ||
          new Set(input.statuses).size !== input.statuses.length ||
          input.statuses.some(
            (status) => !sliceWalletOperationActivityStatuses.includes(status)
          )))
    )
      throw new Error("Recorded wallet operation request is invalid.")
    const response = await args.fetch(args.url, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        chainId: input.chainId,
        request: {
          limit,
          cursor: input.cursor,
          statuses: input.statuses,
          sources: input.sources
        }
      })
    })
    if (!response.ok)
      throw new Error(
        `Recorded wallet operation listing failed (${response.status}).`
      )
    const page = parseSliceWalletOperationActivityPage(
      (await response.json()) as JsonValue
    )
    if (page.coverage.chainId !== input.chainId)
      throw new Error("Recorded wallet operation chain mismatch.")
    return page
  }
})
