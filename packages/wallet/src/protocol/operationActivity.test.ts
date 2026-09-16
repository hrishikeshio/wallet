import { describe, expect, it } from "bun:test"
import {
  createSliceWalletOperationActivityClient,
  parseSliceWalletOperationActivityPage
} from "./operationActivity"
import type {
  SliceWalletOperationActivity,
  SliceWalletOperationActivityPage
} from "./types"

const hash = `0x${"11".repeat(32)}` as const
const account = `0x${"22".repeat(20)}` as const
const timestamp = "2026-01-01T00:00:00.000Z"
const item = {
  id: `operation:8453:${hash}`,
  source: "slice_api_execution",
  account,
  chainId: 8453,
  userOperationHash: hash,
  nonceRaw: "12345678901234567890",
  callDataHash: hash,
  calls: [
    {
      to: account,
      valueRaw: "987654321012345678",
      selector: null,
      dataHash: hash
    }
  ],
  delegationId: "permission-record",
  permissionId: "0x11223344",
  policyHash: hash,
  connectionId: null,
  appOrigin: null,
  status: "signed",
  recordedAt: timestamp,
  signedAt: timestamp,
  submittedAt: null,
  observedAt: null,
  confirmedAt: null,
  transactionHash: null,
  actualFeeRaw: null,
  transfer: null
} satisfies SliceWalletOperationActivity
const page = {
  items: [item],
  cursor: null,
  observedAt: timestamp,
  coverage: {
    source: "slice_wallet_operations",
    chainId: 8453,
    retainedFrom: timestamp,
    earlierEvents: "not_recorded"
  }
} satisfies SliceWalletOperationActivityPage
describe("recorded operation protocol", () => {
  it("retains exact raw identities and separates a signature from a confirmed receipt", () => {
    expect(parseSliceWalletOperationActivityPage(page)).toEqual(page)
    expect(() =>
      parseSliceWalletOperationActivityPage({
        ...page,
        items: [{ ...item, status: "confirmed" }]
      })
    ).toThrow("inconsistent")
    expect(
      parseSliceWalletOperationActivityPage({
        ...page,
        items: [
          {
            ...item,
            status: "reverted",
            observedAt: timestamp,
            confirmedAt: timestamp,
            transactionHash: hash,
            actualFeeRaw: "123456789"
          }
        ]
      }).items[0].status
    ).toBe("reverted")
  })
  it("rejects mismatched IDs, chain, duplicate records, missing fields and noncanonical raw values", () => {
    for (const changed of [
      { ...item, id: "fake" },
      { ...item, nonceRaw: "1.0" },
      { ...item, chainId: 10 },
      { ...item, signedAt: null },
      { ...item, calls: [{ ...item.calls[0], valueRaw: 123 }] }
    ])
      expect(() =>
        parseSliceWalletOperationActivityPage({ ...page, items: [changed] })
      ).toThrow()
    expect(() =>
      parseSliceWalletOperationActivityPage({ ...page, items: [item, item] })
    ).toThrow()
  })
  it("represents manual transfer intent without claiming a signed API permission or token label", () => {
    const manual = {
      ...item,
      source: "slice_id_send",
      delegationId: null,
      permissionId: null,
      policyHash: null,
      signedAt: null,
      status: "submission_unknown",
      transfer: {
        recipient: account,
        tokenAddress: account,
        amountRaw: "25000001"
      }
    }
    expect(
      parseSliceWalletOperationActivityPage({ ...page, items: [manual] })
        .items[0]
    ).toMatchObject({
      source: "slice_id_send",
      signedAt: null,
      transfer: { tokenAddress: account, amountRaw: "25000001" }
    })
    expect(() =>
      parseSliceWalletOperationActivityPage({
        ...page,
        items: [{ ...manual, status: "signed" }]
      })
    ).toThrow()
    expect(() =>
      parseSliceWalletOperationActivityPage({
        ...page,
        items: [{ ...manual, transfer: { ...manual.transfer, amountRaw: "0" } }]
      })
    ).toThrow()
  })
  it("uses the supplied authorized transport and validates response context", async () => {
    let body = ""
    const fetcher = Object.assign(
      async (_input: RequestInfo | URL, init?: RequestInit) => {
        body = String(init?.body)
        return Response.json(page)
      },
      { preconnect: fetch.preconnect }
    )
    const client = createSliceWalletOperationActivityClient({
      fetch: fetcher,
      url: "https://api.example/operations/list"
    })
    expect(
      await client.list({ chainId: 8453, limit: 2, statuses: ["signed"] })
    ).toEqual(page)
    expect(JSON.parse(body)).toEqual({
      chainId: 8453,
      request: { limit: 2, statuses: ["signed"] }
    })
    await expect(client.list({ chainId: 10 })).rejects.toThrow("chain mismatch")
    await expect(client.list({ chainId: 8453, limit: 51 })).rejects.toThrow(
      "request is invalid"
    )
  })
})
