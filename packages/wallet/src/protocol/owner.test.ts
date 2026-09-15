import { describe, expect, it } from "bun:test"
import type {
  SliceWalletOwnerRequest,
  SliceWalletOwnerSpendingUsage
} from "./types"

describe("wallet owner spending usage contracts", () => {
  it("keeps exact raw totals and window identity in the available shape", () => {
    const request = {
      action: "get_spending_usage",
      delegationId: "delegation-1"
    } as const satisfies SliceWalletOwnerRequest
    const usage = {
      allowanceUsdMicros: "10000000",
      availability: "available",
      chainId: 8453,
      checkedAt: "2027-01-15T08:00:00.000Z",
      confirmedUsdMicros: "2500000",
      delegationId: request.delegationId,
      expiresAt: "2030-01-01T00:00:00.000Z",
      pendingUsdMicros: "1500000",
      period: {
        budgetPeriodSec: 86_400,
        kind: "utc_day",
        resetsAt: "2027-01-16T00:00:00.000Z",
        startsAt: "2027-01-15T00:00:00.000Z"
      },
      permissionId: "0x12345678",
      policyHash:
        "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      remainingUsdMicros: "6000000",
      windowId: "delegation-1:utc-day:20833:10000000:1893456000"
    } as const satisfies SliceWalletOwnerSpendingUsage

    expect(request.action).toBe("get_spending_usage")
    expect(
      BigInt(usage.confirmedUsdMicros) +
        BigInt(usage.pendingUsdMicros) +
        BigInt(usage.remainingUsdMicros)
    ).toBe(BigInt(usage.allowanceUsdMicros))
    expect(usage.period.budgetPeriodSec).toBe(86_400)
  })

  it("omits monetary totals when authoritative accounting is unavailable", () => {
    const usage = {
      availability: "unavailable",
      chainId: 8453,
      checkedAt: "2027-01-15T08:00:00.000Z",
      delegationId: "delegation-1",
      reason: "accounting_unavailable"
    } as const satisfies SliceWalletOwnerSpendingUsage

    expect(usage).not.toHaveProperty("allowanceUsdMicros")
    expect(usage).not.toHaveProperty("remainingUsdMicros")
  })
})
