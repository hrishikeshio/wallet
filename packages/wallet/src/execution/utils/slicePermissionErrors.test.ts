import { describe, expect, it } from "bun:test"
import { encodeErrorResult, parseAbi } from "viem"
import { getKernelPermissionValidationId } from "../../protocol/kernel/permissionState"
import { SliceAccountClientExecutionError } from "./sliceAccountClient"
import {
  getSliceWalletPermissionUnavailableReason,
  SliceWalletCheckoutKeyBusyError,
  SliceWalletExecutionKeyRemovedError
} from "./slicePermissionErrors"

const removedKey = new SliceWalletExecutionKeyRemovedError({
  account: "0x0000000000000000000000000000000000000001",
  chainId: 8453,
  permissionId: "0x12345678"
})

describe("getSliceWalletPermissionUnavailableReason", () => {
  it("recognizes revoked Kernel permissions", () => {
    // Kernel v4 InvalidVid(bytes21): a permission neither installed nor
    // enabled. Bundlers report its revert data with the validation id.
    const invalidVid = encodeErrorResult({
      abi: parseAbi(["error InvalidVid(bytes21 vId)"]),
      args: [getKernelPermissionValidationId("0x266c5870")],
      errorName: "InvalidVid"
    })
    expect(invalidVid.slice(0, 10)).toBe("0x3ac16123")
    for (const revert of [invalidVid, "0x3ac16123"])
      expect(
        getSliceWalletPermissionUnavailableReason(
          new Error(
            `RPC Request failed. Details: UserOperation reverted during simulation with reason: AA23 reverted ${revert}\nVersion: viem@2.56.8`
          )
        )
      ).toBe("revoked")
    expect(
      getSliceWalletPermissionUnavailableReason(
        "Checkout co-sign failed (404): wallet_permission_not_found"
      )
    ).toBe("revoked")
  })

  it("recognizes a removed execution key anywhere in the cause chain", () => {
    expect(removedKey.code).toBe("execution_key_removed")
    expect(getSliceWalletPermissionUnavailableReason(removedKey)).toBe(
      "revoked"
    )
    // As the transport reports it: before broadcast, the key's error as cause.
    expect(
      getSliceWalletPermissionUnavailableReason(
        new SliceAccountClientExecutionError("Preparation failed.", {
          cause: new Error("Kernel user operation preparation failed.", {
            cause: removedKey
          }),
          wasBroadcast: false
        })
      )
    ).toBe("revoked")
    // Its code survives where only the message crosses a boundary.
    expect(getSliceWalletPermissionUnavailableReason(removedKey.message)).toBe(
      "revoked"
    )
  })

  it("recognizes a checkout key whose last payment is still pending", () => {
    const busy = new SliceWalletCheckoutKeyBusyError()
    expect(busy.code).toBe("checkout_key_busy")
    expect(getSliceWalletPermissionUnavailableReason(busy)).toBe("busy")
    // As the transport reports a signing refusal: before broadcast, with the
    // frame's message, where the signer frame sent only that message.
    expect(
      getSliceWalletPermissionUnavailableReason(
        new SliceAccountClientExecutionError(busy.message, {
          cause: new Error(busy.message),
          wasBroadcast: false
        })
      )
    ).toBe("busy")
    expect(
      getSliceWalletPermissionUnavailableReason(
        "This checkout key's last payment is still pending."
      )
    ).toBeNull()
  })

  it("recognizes expired Kernel permissions", () => {
    expect(
      getSliceWalletPermissionUnavailableReason(
        new Error("UserOperation reverted: AA22 expired or not due")
      )
    ).toBe("expired")
  })

  it("recognizes a permission-mode validation rejection without revert data", () => {
    expect(
      getSliceWalletPermissionUnavailableReason(
        new Error(
          "UserOperation reverted during simulation with reason: AA23 reverted 0x Version: viem@2.55.2"
        )
      )
    ).toBe("invalid")
  })

  it("recognizes a rejected Kernel v4 permission installation", () => {
    expect(
      getSliceWalletPermissionUnavailableReason(
        new Error(
          "The validateUserOp function on the Smart Account reverted. Details: UserOperation reverted during simulation with reason: AA23 reverted 0x23a6725b Version: viem@2.55.13"
        )
      )
    ).toBe("invalid")
  })

  it("does not treat unrelated validation failures as unavailable permissions", () => {
    expect(
      getSliceWalletPermissionUnavailableReason(
        new Error("UserOperation reverted: AA23 reverted 0xdeadbeef")
      )
    ).toBeNull()
    expect(
      getSliceWalletPermissionUnavailableReason(
        new Error("UserOperation reverted: AA23 reverted 0x3ac161230102")
      )
    ).toBeNull()
  })
})
