import { describe, expect, it } from "bun:test"
import { parseSliceWalletCeremonyDeviceResponse } from "./deviceProtocol"

const nonce = `0x${"11".repeat(32)}` as const
const credentialIdHash = `0x${"22".repeat(32)}` as const
const account = "0x1000000000000000000000000000000000000001"

describe("passkey ceremony protocol", () => {
  it("accepts a passkey's addition and removal, bound to the account and chain", () => {
    const userOperationHash = `0x${"33".repeat(32)}` as const
    expect(
      parseSliceWalletCeremonyDeviceResponse({
        account,
        action: "add",
        chainId: 8453,
        credentialIdHash,
        nonce,
        type: "slice-wallet:ceremony-device",
        userOperationHash,
        version: 1
      })
    ).toEqual({
      account,
      action: "add",
      chainId: 8453,
      credentialIdHash,
      nonce,
      type: "slice-wallet:ceremony-device",
      userOperationHash,
      version: 1
    })
    expect(
      parseSliceWalletCeremonyDeviceResponse({
        account,
        action: "remove",
        chainId: 1,
        credentialIdHash,
        nonce,
        type: "slice-wallet:ceremony-device",
        userOperationHash: null,
        version: 1
      })
    ).toMatchObject({ action: "remove", chainId: 1, userOperationHash: null })
  })

  it("refuses promotion, a device permission id and any other field", () => {
    const base = {
      account,
      action: "add",
      chainId: 8453,
      credentialIdHash,
      nonce,
      type: "slice-wallet:ceremony-device",
      userOperationHash: null,
      version: 1
    } as const
    for (const value of [
      { ...base, action: "promote" },
      { ...base, permissionId: "0x12345678" },
      { ...base, revocationNotified: false },
      { ...base, credentialIdHash: "0x22" }
    ])
      expect(() => parseSliceWalletCeremonyDeviceResponse(value)).toThrow(
        "Device ceremony response is invalid."
      )
  })
})
