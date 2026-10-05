import { describe, expect, it } from "bun:test"
import type { Hex } from "viem"
import type { SliceWalletPendingCeremonyKind } from "../types"
import {
  createSliceWalletCeremonyBroker,
  SliceWalletUserGestureRequiredError
} from "./broker"

const kinds = [
  "connect",
  "device_enroll",
  "device_handoff",
  "device_promote",
  "grant",
  "recovery",
  "root_sign"
] as const satisfies readonly SliceWalletPendingCeremonyKind[]
const result = `0x${"11".repeat(32)}` as Hex

describe("Slice Wallet ceremony broker", () => {
  it("keeps login continuation pending without an approval deadline", async () => {
    const broker = createSliceWalletCeremonyBroker({ timeoutMs: 1 })
    const pending = broker.defer({
      kind: "connect",
      reason: "popup_blocked",
      resume: async () => result
    })
    await Bun.sleep(10)
    expect(broker.getPending()?.expiresAt).toBeNull()
    await expect(broker.continueInPopup()).resolves.toBe(result)
    await expect(pending).resolves.toBe(result)
  })
  for (const kind of kinds) {
    it(`resumes the exact ${kind} intent and settles its caller once`, async () => {
      const broker = createSliceWalletCeremonyBroker()
      let resumes = 0
      const original = broker.defer({
        kind,
        reason: "user_activation_expired",
        resume: async () => {
          resumes += 1
          return result
        }
      })
      expect(broker.getPending()?.kind).toBe(kind)
      const first = broker.continueInPopup()
      const duplicate = broker.continueInPopup()
      expect(duplicate).toBe(first)
      await expect(first).resolves.toBe(result)
      await expect(original).resolves.toBe(result)
      expect(resumes).toBe(1)
      expect(broker.getPending()).toBeNull()
    })
  }

  it("keeps the intent after a blocked popup and resumes on a later gesture", async () => {
    const broker = createSliceWalletCeremonyBroker()
    let blocked = true
    const original = broker.defer({
      kind: "root_sign",
      reason: "user_activation_expired",
      resume: async () => {
        if (blocked)
          throw new SliceWalletUserGestureRequiredError("popup_blocked")
        return result
      }
    })
    await expect(broker.continueInPopup()).rejects.toThrow("top-level")
    expect(broker.getPending()?.reason).toBe("popup_blocked")
    blocked = false
    await expect(broker.continueInPopup()).resolves.toBe(result)
    await expect(original).resolves.toBe(result)
  })

  it("rejects the original promise on cancellation and timeout", async () => {
    const cancelled = createSliceWalletCeremonyBroker()
    const cancelledResult = cancelled.defer({
      kind: "grant",
      reason: "visibility_unstable",
      resume: async () => result
    })
    cancelled.cancel()
    await expect(cancelledResult).rejects.toMatchObject({
      code: 4001,
      message: "Slice Wallet ceremony was cancelled."
    })

    const timedOut = createSliceWalletCeremonyBroker({ timeoutMs: 1 })
    const timedOutResult = timedOut.defer({
      kind: "recovery",
      reason: "popup_blocked",
      resume: async () => result
    })
    await expect(timedOutResult).rejects.toThrow("timed out")
    expect(timedOut.getPending()).toBeNull()
  })

  it("stops the approval deadline once the user continues", async () => {
    const broker = createSliceWalletCeremonyBroker({ timeoutMs: 5 })
    const original = broker.defer({
      kind: "root_sign",
      reason: "user_activation_expired",
      resume: async () => {
        await Bun.sleep(25)
        return result
      }
    })
    await expect(broker.continueInPopup()).resolves.toBe(result)
    await expect(original).resolves.toBe(result)
  })

  it("restarts the approval deadline when the continued popup is blocked", async () => {
    const broker = createSliceWalletCeremonyBroker({ timeoutMs: 5 })
    const original = broker.defer({
      kind: "grant",
      reason: "user_activation_expired",
      resume: async () => {
        await Bun.sleep(10)
        throw new SliceWalletUserGestureRequiredError("popup_blocked")
      }
    })
    await expect(broker.continueInPopup()).rejects.toThrow("top-level")
    expect(broker.getPending()?.reason).toBe("popup_blocked")
    await expect(original).rejects.toThrow("timed out")
    expect(broker.getPending()).toBeNull()
  })

  it("rejects conflicting deferrals and continuation without an intent", async () => {
    const broker = createSliceWalletCeremonyBroker()
    await expect(broker.continueInPopup()).rejects.toThrow("No Slice Wallet")
    const original = broker.defer({
      kind: "connect",
      reason: "popup_blocked",
      resume: async () => result
    })
    await expect(
      broker.defer({
        kind: "root_sign",
        reason: "user_activation_expired",
        resume: async () => result
      })
    ).rejects.toThrow("Another Slice Wallet ceremony")
    broker.cancel()
    await expect(original).rejects.toThrow("cancelled")
  })

  it("dismisses an already open popup when its deferred approval expires", async () => {
    const broker = createSliceWalletCeremonyBroker({ timeoutMs: 1 })
    let dismissed = 0
    const original = broker.defer({
      kind: "root_sign",
      reason: "popup_blocked",
      resume: async () => result
    })
    broker.trackPopup?.({
      kind: "checkout",
      focus: () => true,
      cancel: () => {
        dismissed += 1
      }
    })
    await expect(original).rejects.toThrow("timed out")
    expect(dismissed).toBe(1)
    expect(broker.getActivePopup?.()).toBeNull()
    expect(broker.getPending()).toBeNull()
  })
})
