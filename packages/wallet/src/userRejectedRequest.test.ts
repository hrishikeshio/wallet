import { describe, expect, test } from "bun:test"
import {
  isUserRejectedRequestError,
  SliceWalletUserRejectedRequestError
} from "./userRejectedRequest"

describe("isUserRejectedRequestError", () => {
  test("recognizes wallet rejection codes, messages, and nested causes", () => {
    const codedError = Object.assign(new Error("Provider request failed"), {
      code: 4001
    })
    const nestedError = new Error("Wrapped", {
      cause: new Error("Transaction denied by user")
    })

    expect(
      isUserRejectedRequestError(new SliceWalletUserRejectedRequestError())
    ).toBe(true)
    expect(isUserRejectedRequestError(codedError)).toBe(true)
    expect(isUserRejectedRequestError(nestedError)).toBe(true)
    expect(isUserRejectedRequestError("User rejected the request")).toBe(true)
  })

  test("rejects unrelated and non-error values", () => {
    expect(isUserRejectedRequestError(new Error("RPC unavailable"))).toBe(false)
    expect(isUserRejectedRequestError(null)).toBe(false)
    expect(isUserRejectedRequestError({ code: 4001 })).toBe(false)
  })
})
