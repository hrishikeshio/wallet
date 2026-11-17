import { describe, expect, test } from "bun:test"
import type { Hex } from "viem"
import type { SliceWalletSignerFrameClient } from "../types"
import { SliceWalletFrameRequestError } from "./client"
import { signSliceWalletGrantRevocationProofs } from "./grantRevocationProofs"

const account = "0x00000000000000000000000000000000000000aa"
const callData = "0x1234" as Hex

/** A frame holding `held` permission ids under each grant kind. */
const frameHolding = (
  held: Record<string, readonly Hex[]>,
  unreachable = false
) => {
  const asked: { grantKind: string; permissionId: Hex }[] = []
  const frame: SliceWalletSignerFrameClient = {
    destroy: () => {},
    request: async (request) => {
      if (request.method !== "signGrantRevocationProof")
        throw new Error("Unexpected frame request.")
      if (unreachable)
        throw new Error(
          "Slice wallet frame signGrantRevocationProof request timed out."
        )
      const { permissionId, session } = request.params
      asked.push({ grantKind: session.grantKind, permissionId })
      if (!held[session.grantKind]?.includes(permissionId))
        throw new SliceWalletFrameRequestError(
          -32000,
          "This app holds no such wallet permission."
        )
      return { permissionId, signature: `0x${"11".repeat(64)}` }
    }
  }
  return { asked, frame }
}

describe("grant revocation proofs", () => {
  test("each grant is proven under the first kind that holds it", async () => {
    const { asked, frame } = frameHolding({
      checkout: ["0xc0000001"],
      management: ["0xa0000001"]
    })
    const proofs = await signSliceWalletGrantRevocationProofs({
      account,
      callData,
      chainId: 8453,
      frame,
      grantKinds: ["management", "checkout"],
      permissionIds: ["0xa0000001", "0xc0000001"]
    })
    expect(proofs.map(({ permissionId }) => permissionId)).toEqual([
      "0xa0000001",
      "0xc0000001"
    ])
    expect(asked).toEqual([
      { grantKind: "management", permissionId: "0xa0000001" },
      { grantKind: "management", permissionId: "0xc0000001" },
      { grantKind: "checkout", permissionId: "0xc0000001" }
    ])
  })

  test("a grant whose key the frame doesn't hold fails the whole operation", async () => {
    const { frame } = frameHolding({ generic: ["0xa0000001"] })
    await expect(
      signSliceWalletGrantRevocationProofs({
        account,
        callData,
        chainId: 8453,
        frame,
        grantKinds: ["generic"],
        permissionIds: ["0xa0000001", "0xb0000001"]
      })
    ).rejects.toThrow("Revoking a wallet permission needs its key")
  })

  test("a frame that doesn't answer fails as it does, not as a missing key", async () => {
    const { frame } = frameHolding({ generic: ["0xa0000001"] }, true)
    await expect(
      signSliceWalletGrantRevocationProofs({
        account,
        callData,
        chainId: 8453,
        frame,
        grantKinds: ["generic"],
        permissionIds: ["0xa0000001"]
      })
    ).rejects.toThrow("request timed out")
  })
})
