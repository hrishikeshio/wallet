import { describe, expect, test } from "bun:test"
import { type Hex, hexToBytes, toHex } from "viem"
import { verifySliceWalletLeanSphincs } from "./leanSphincs"

// EthLib's own verification vectors, as the contracts' tests hold them.
const {
  cases
}: {
  cases: readonly {
    message: Hex
    name: string
    publicKey: Hex
    signature: Hex
    valid: boolean
  }[]
} = await Bun.file(
  new URL(
    "../../../contracts/wallet/test/fixtures/leanSphincs.json",
    import.meta.url
  )
).json()
const known = cases.find(({ name }) => name === "verify_valid_known_answer")
if (known === undefined) throw new Error("The known answer is missing.")

describe("leanSPHINCS verification", () => {
  test.each(cases.map((entry) => [entry.name, entry] as const))(
    "agrees with EthLib: %s",
    (_name, { message, publicKey, signature, valid }) => {
      expect(
        verifySliceWalletLeanSphincs({ message, publicKey, signature })
      ).toBe(valid)
    }
  )

  test("holds every official case, three of them valid", () => {
    expect(cases).toHaveLength(24)
    expect(cases.filter(({ valid }) => valid)).toHaveLength(3)
  })

  test("refuses a changed byte anywhere", () => {
    const bytes = hexToBytes(known.signature)
    for (let index = 0; index < bytes.length; index += 97) {
      const changed = bytes.slice()
      changed[index] = (changed[index] ?? 0) ^ 1
      expect(
        verifySliceWalletLeanSphincs({
          ...known,
          signature: toHex(changed)
        })
      ).toBe(false)
    }
  })

  test.each([
    ["a short signature", { signature: known.signature.slice(0, -2) as Hex }],
    ["a long signature", { signature: `${known.signature}00` as Hex }],
    ["a short key", { publicKey: known.publicKey.slice(0, -2) as Hex }],
    ["a short message", { message: known.message.slice(0, -2) as Hex }],
    ["no hex", { signature: "leanSPHINCS" as Hex }]
  ])("refuses %s without throwing", (_name, change) => {
    expect(verifySliceWalletLeanSphincs({ ...known, ...change })).toBe(false)
  })
})
