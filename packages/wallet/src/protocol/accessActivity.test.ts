import { describe, expect, it } from "bun:test"
import {
  createSliceWalletApiAccessActivityClient,
  parseSliceWalletApiAccessActivityPage,
  sliceWalletApiAccessActivityCoveredEvents,
  sliceWalletApiAccessActivityExcludedEvents
} from "./accessActivity"

const account = `0x${"12".repeat(20)}`
const signerAddress = `0x${"34".repeat(20)}`

const connectionActivity = {
  account,
  chainId: null,
  clientId: "client-a",
  connectionId: "conn-1",
  evidence: "api_mutation",
  id: "connection:conn-1:connected",
  kind: "connection",
  observedAt: "2026-03-01T00:00:01.000Z",
  occurredAt: "2026-03-01T00:00:01.000Z",
  recordedAt: "2026-03-01T00:00:02.000Z",
  source: "slice_api_access",
  status: "connected"
}

// A verified revocation recorded on a Slice ID authorization chain (mainnet 1).
const revocationActivity = {
  account,
  chainId: 1,
  clientId: "client-a",
  connectionId: "conn-1",
  evidence: "onchain_observation",
  id: "connection:conn-1:revoked",
  kind: "connection",
  observedAt: "2026-03-01T00:00:03.000Z",
  occurredAt: null,
  recordedAt: "2026-03-01T00:00:03.000Z",
  source: "slice_api_access",
  status: "revoked"
}

const walletActivity = {
  account,
  appOrigin: "https://shop.example",
  chainId: 1,
  connectionId: null,
  evidence: "onchain_observation",
  grantKind: "checkout",
  id: "wallet-permission:perm-1:active",
  kind: "wallet_permission",
  observedAt: "2026-03-01T00:00:04.000Z",
  occurredAt: null,
  permissionId: "0x11111111",
  permissionRecordId: "perm-1",
  recordedAt: "2026-03-01T00:00:04.000Z",
  replaces: [],
  signerAddress,
  source: "slice_api_access",
  status: "active",
  userOperationHash: null
}

const validPage = {
  coverage: {
    chainId: 1,
    coveredEvents: [...sliceWalletApiAccessActivityCoveredEvents],
    earlierEvents: "not_recorded",
    excludedEvents: [...sliceWalletApiAccessActivityExcludedEvents],
    retainedFrom: "2026-03-01T00:00:00.000Z",
    source: "slice_api_access",
    unboundEvents: "included"
  },
  cursor: null,
  items: [walletActivity, revocationActivity, connectionActivity],
  observedAt: "2026-03-01T00:00:05.000Z"
}

const okFetch: typeof fetch = Object.assign(
  async () => Response.json(validPage),
  {
    preconnect: () => {}
  }
)

describe("Slice API access activity page parser", () => {
  it("parses a valid page including a mainnet revocation", () => {
    const page = parseSliceWalletApiAccessActivityPage(validPage)
    expect(page.items).toHaveLength(3)
    expect(page.coverage.chainId).toBe(1)
    expect(page.coverage.coveredEvents).toEqual([
      ...sliceWalletApiAccessActivityCoveredEvents
    ])
    const revoked = page.items.find(
      (item) => item.id === "connection:conn-1:revoked"
    )
    expect(revoked?.chainId).toBe(1)
  })

  it.each([
    [
      "missing coverage",
      (() => {
        const { coverage: _coverage, ...rest } = validPage
        return rest
      })()
    ],
    ["non-object coverage", { ...validPage, coverage: "nope" }],
    [
      "wrong coverage source",
      { ...validPage, coverage: { ...validPage.coverage, source: "other" } }
    ],
    [
      "wrong earlierEvents",
      { ...validPage, coverage: { ...validPage.coverage, earlierEvents: "y" } }
    ],
    [
      "truncated coveredEvents",
      {
        ...validPage,
        coverage: {
          ...validPage.coverage,
          coveredEvents: sliceWalletApiAccessActivityCoveredEvents.slice(0, 2)
        }
      }
    ],
    [
      "non-ISO retainedFrom",
      {
        ...validPage,
        coverage: { ...validPage.coverage, retainedFrom: "soon" }
      }
    ]
  ])("rejects %s", (_label, page) => {
    expect(() => parseSliceWalletApiAccessActivityPage(page as never)).toThrow()
  })

  it.each([
    ["invalid activity id", { ...walletActivity, id: "bogus" }],
    [
      "connection evidence mismatch",
      { ...connectionActivity, evidence: "onchain_observation" }
    ],
    [
      "wallet activity with occurredAt on onchain evidence",
      { ...walletActivity, occurredAt: "2026-03-01T00:00:04.000Z" }
    ]
  ])("rejects %s in items", (_label, badItem) => {
    expect(() =>
      parseSliceWalletApiAccessActivityPage({
        ...validPage,
        items: [badItem]
      } as never)
    ).toThrow()
  })

  it.each([
    ["over-long cursor", { ...validPage, cursor: "c".repeat(513) }],
    ["non-string cursor", { ...validPage, cursor: 7 }],
    [
      "too many items",
      { ...validPage, items: Array(51).fill(connectionActivity) }
    ]
  ])("rejects %s", (_label, page) => {
    expect(() => parseSliceWalletApiAccessActivityPage(page as never)).toThrow()
  })
})

describe("Slice API access activity client", () => {
  const client = createSliceWalletApiAccessActivityClient({
    fetch: okFetch,
    url: "https://api.example/list"
  })

  it("lists a page for a supported positive chain such as mainnet", async () => {
    const page = await client.list({ chainId: 1 })
    expect(page.items).toHaveLength(3)
  })

  it.each([0, -1, 1.5, Number.NaN])(
    "rejects the non-positive/unsafe chain %p before fetching",
    async (chainId) => {
      await expect(client.list({ chainId })).rejects.toThrow("chain is invalid")
    }
  )

  it.each([0, 51, 1.5])("rejects the invalid limit %p", async (limit) => {
    await expect(client.list({ chainId: 1, limit })).rejects.toThrow(
      "limit is invalid"
    )
  })

  it("rejects an over-long cursor", async () => {
    await expect(
      client.list({ chainId: 1, cursor: "c".repeat(513) })
    ).rejects.toThrow("cursor is invalid")
  })

  it.each([[["connection", "connection"]], [["not_a_kind"]]])(
    "rejects invalid kind filters %p",
    async (kinds) => {
      await expect(
        client.list({ chainId: 1, kinds: kinds as never })
      ).rejects.toThrow("filter is invalid")
    }
  )

  it("surfaces a failed response", async () => {
    const failing = createSliceWalletApiAccessActivityClient({
      fetch: Object.assign(async () => Response.json({}, { status: 503 }), {
        preconnect: () => {}
      }),
      url: "https://api.example/list"
    })
    await expect(failing.list({ chainId: 1 })).rejects.toThrow("(503)")
  })
})
