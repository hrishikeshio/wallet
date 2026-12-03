import { describe, expect, it } from "bun:test"
import type { SliceWalletProtocolValue } from "../protocol/index"
import {
  hexValue,
  isWholeByteHex,
  isWholeByteTypedData,
  userOperationValue
} from "./validation"

const account = "0x1000000000000000000000000000000000000001"

describe("hex a ceremony takes", () => {
  it("is whole bytes", () => {
    for (const hex of ["0x", "0x00", "0xAbCd", `0x${"11".repeat(32)}`])
      expect(isWholeByteHex(hex)).toBe(true)
    for (const hex of ["0x0", "0xabc", "0xa68656c6c6f", "abcd", "0xzz", ""])
      expect(isWholeByteHex(hex)).toBe(false)
  })

  it("refuses an odd number of digits, whatever length is asked", () => {
    expect(hexValue("0x68656c6c6f", "Message")).toBe("0x68656c6c6f")
    expect(() => hexValue("0xa68656c6c6f", "Message")).toThrow(
      "Message must have an even number of hex digits."
    )
    expect(() => hexValue("0xzz", "Message")).toThrow("Message must be hex.")
    // Padded, 63 digits would count as 32 bytes.
    expect(() => hexValue(`0x${"1".repeat(63)}`, "Nonce", 32)).toThrow(
      "Nonce must have an even number of hex digits."
    )
    expect(() => hexValue(`0x${"11".repeat(31)}`, "Nonce", 32)).toThrow(
      "Nonce has an invalid length."
    )
  })

  it("refuses a user operation whose data is not whole bytes", () => {
    const userOperation = {
      callData: "0x1234",
      callGasLimit: 1n,
      factory: account,
      factoryData: "0x12",
      maxFeePerGas: 2n,
      maxPriorityFeePerGas: 1n,
      nonce: 3n,
      paymaster: account,
      paymasterData: "0x",
      paymasterSignature: "0xbeef",
      preVerificationGas: 4n,
      sender: account,
      verificationGasLimit: 5n
    }
    expect(userOperationValue(userOperation)).toMatchObject({
      callData: "0x1234",
      factoryData: "0x12",
      paymasterData: "0x",
      paymasterSignature: "0xbeef"
    })
    for (const field of [
      "callData",
      "factoryData",
      "paymasterData",
      "paymasterSignature"
    ] as const)
      expect(() =>
        userOperationValue({ ...userOperation, [field]: "0x123" })
      ).toThrow("must have an even number of hex digits.")
  })
})

describe("typed data whose bytes are whole", () => {
  const typedData = (message: {
    readonly [key: string]: string | readonly string[] | { data: string }
  }) => ({
    domain: { chainId: 8453, name: "Notes" },
    message,
    primaryType: "Note",
    types: {
      Attachment: [{ name: "data", type: "bytes" }],
      Note: [
        { name: "amount", type: "uint256" },
        { name: "attachment", type: "Attachment" },
        { name: "data", type: "bytes" },
        { name: "id", type: "bytes4" },
        { name: "parts", type: "bytes[]" },
        { name: "title", type: "string" }
      ]
    }
  })
  const whole = {
    // A number and a string are not bytes, however they are spelled.
    amount: "0xabc",
    attachment: { data: "0x00" },
    data: "0x0abc",
    id: "0x12345678",
    parts: ["0x", "0x1234"],
    title: "0xabc"
  }

  it("accepts whole bytes in every position", () => {
    expect(isWholeByteTypedData(typedData(whole))).toBe(true)
  })

  it("refuses an odd number of digits in bytes of any kind", () => {
    for (const odd of [
      // Hashed as 0x0abc.
      { data: "0xabc" },
      // Hashed as 0x12345670.
      { id: "0x1234567" },
      { parts: ["0x12", "0x123"] },
      { attachment: { data: "0x0" } }
    ])
      expect(isWholeByteTypedData(typedData({ ...whole, ...odd }))).toBe(false)
    expect(
      isWholeByteTypedData({
        ...typedData(whole),
        domain: { salt: `0x${"1".repeat(63)}` }
      })
    ).toBe(false)
  })

  it("leaves everything else to the hashing that rejects it", () => {
    const malformed: SliceWalletProtocolValue[] = [
      null,
      "0xabc",
      [],
      {},
      { message: { data: "0xabc" } },
      { message: { data: "0xabc" }, primaryType: "Note", types: [] },
      { message: "0xabc", primaryType: "Note", types: { Note: "bytes" } },
      // Not hex at all: nothing is padded.
      typedData({ ...whole, data: "hello" })
    ]
    for (const value of malformed)
      expect(isWholeByteTypedData(value)).toBe(true)
  })
})
