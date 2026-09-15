import { describe, expect, test } from "bun:test"
import {
  isUserRejectedRequestError,
  isWalletSelectionRequestedError,
  SliceWalletUserRejectedRequestError,
  toSliceWalletCeremonyError
} from "./userRejectedRequest"

describe("isUserRejectedRequestError", () => {
  test("distinguishes explicit wallet selection from dismissal, including provider wrappers", () => {
    const selected = toSliceWalletCeremonyError({
      code: "wallet_selection_requested",
      message: "Connect another wallet"
    })
    expect(isWalletSelectionRequestedError(selected)).toBe(true)
    expect(
      isWalletSelectionRequestedError(new Error("Wrapper", { cause: selected }))
    ).toBe(true)
    expect(isUserRejectedRequestError(selected)).toBe(true)
    expect(
      isWalletSelectionRequestedError(new SliceWalletUserRejectedRequestError())
    ).toBe(false)
    expect(isWalletSelectionRequestedError(new Error(selected.message))).toBe(
      false
    )
    const cyclic = new Error("Other failure")
    cyclic.cause = cyclic
    expect(isWalletSelectionRequestedError(cyclic)).toBe(false)
  })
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
