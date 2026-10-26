import { describe, expect, test } from "bun:test"
import {
  isConnectedWalletRequestedError,
  isSignOutRequestedError,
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
  test("tells continuing with the connected wallet from picking another or dismissing", () => {
    const connected = toSliceWalletCeremonyError({
      code: "connected_wallet_requested",
      message: "Anything the sheet said"
    })
    expect(isConnectedWalletRequestedError(connected)).toBe(true)
    expect(
      isConnectedWalletRequestedError(
        new Error("Wrapper", { cause: connected })
      )
    ).toBe(true)
    // Any other caller reads it as a rejection.
    expect(isUserRejectedRequestError(connected)).toBe(true)
    expect(isWalletSelectionRequestedError(connected)).toBe(false)
    expect(
      isConnectedWalletRequestedError(
        toSliceWalletCeremonyError({
          code: "wallet_selection_requested",
          message: "Connect another wallet"
        })
      )
    ).toBe(false)
    expect(
      isConnectedWalletRequestedError(new SliceWalletUserRejectedRequestError())
    ).toBe(false)
  })
  test("tells a sign-out the person chose from a dismissal or a wallet selection", () => {
    const signOut = toSliceWalletCeremonyError({
      code: "sign_out_requested",
      message: "Anything the sheet said"
    })
    expect(isSignOutRequestedError(signOut)).toBe(true)
    expect(
      isSignOutRequestedError(new Error("Wrapper", { cause: signOut }))
    ).toBe(true)
    // Any other caller reads it as a rejection.
    expect(isUserRejectedRequestError(signOut)).toBe(true)
    expect(isWalletSelectionRequestedError(signOut)).toBe(false)
    expect(
      isSignOutRequestedError(
        toSliceWalletCeremonyError({
          code: "wallet_selection_requested",
          message: "Connect another wallet"
        })
      )
    ).toBe(false)
    expect(
      isSignOutRequestedError(new SliceWalletUserRejectedRequestError())
    ).toBe(false)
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
