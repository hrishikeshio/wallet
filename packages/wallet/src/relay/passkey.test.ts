import { describe, expect, test } from "bun:test"
import { parseSliceWalletRelayPasskey } from "./passkey"
import {
  account,
  approve,
  idOrigin,
  laterMain,
  main,
  phone,
  rowOf,
  tablet
} from "./test/relayFixtures"

const byMain = await approve(main, phone)
const byLater = await approve(laterMain, phone)
const parse = (
  passkeys: Parameters<typeof parseSliceWalletRelayPasskey>[0]["passkeys"],
  given: Partial<Parameters<typeof parseSliceWalletRelayPasskey>[0]> = {}
) =>
  parseSliceWalletRelayPasskey({
    account,
    credentialIdHash: phone.credentialIdHash,
    idOrigin,
    passkeys,
    ...given
  })

describe("admitting a passkey to install", () => {
  test("takes one the account holds, not removed, with approvals that verify", () => {
    const row = rowOf(phone, { approvals: [byMain, byLater] })
    expect(parse([rowOf(main), row])).toEqual({ passkey: row })
    // Its credential id hash in any case of hex.
    expect(
      parse([row], {
        credentialIdHash: phone.credentialIdHash
          .toUpperCase()
          .replace("0X", "0x") as never
      })
    ).toEqual({ passkey: row })
  })

  test("refuses a passkey the rows do not hold", () => {
    expect(
      parse([rowOf(main), rowOf(tablet, { approvals: [byMain] })])
    ).toEqual({ refused: "passkey_unknown" })
    expect(parse([])).toEqual({ refused: "passkey_unknown" })
  })

  test("refuses a removed passkey, whatever approval it still holds", () => {
    expect(
      parse([rowOf(phone, { approvals: [byMain], removed: true })])
    ).toEqual({ refused: "passkey_removed" })
  })

  test("refuses a passkey with no approval, or with one that does not verify", async () => {
    expect(parse([rowOf(phone)])).toEqual({ refused: "passkey_not_approved" })
    // The main passkey's approval of another device.
    const ofTablet = await approve(main, tablet)
    expect(parse([rowOf(phone, { approvals: [byMain, ofTablet] })])).toEqual({
      refused: "passkey_not_approved"
    })
    // A signature that is not the root it names.
    expect(
      parse([
        rowOf(phone, {
          approvals: [{ ...byMain, signature: byLater.signature }]
        })
      ])
    ).toEqual({ refused: "passkey_not_approved" })
    // Signed for another account, or at another origin than Slice ID's.
    expect(
      parse([rowOf(phone, { approvals: [byMain] })], {
        account: "0x7100000000000000000000000000000000000001"
      })
    ).toEqual({ refused: "passkey_not_approved" })
    expect(
      parse([rowOf(phone, { approvals: [byMain] })], {
        idOrigin: "https://example.com"
      })
    ).toEqual({ refused: "passkey_not_approved" })
  })
})
