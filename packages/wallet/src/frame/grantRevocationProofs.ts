import type { Address, Hex } from "viem"
import type { WalletGrantKind } from "../protocol/index"
import type {
  SliceWalletGrantRevocationProof,
  SliceWalletSignerFrameClient
} from "../types"
import { SliceWalletFrameRequestError } from "./client"

/**
 * The proofs an operation revoking these grants carries to Slice ID's root
 * window: each signed in the signer frame by the grant's own session key
 * (`signGrantRevocationProof`), under the first of `grantKinds` that holds
 * it. Local only: no prompt and no network request. It throws when the frame
 * holds none of them, before any window opens, and passes on a frame that
 * doesn't answer.
 */
export const signSliceWalletGrantRevocationProofs = async ({
  account,
  callData,
  chainId,
  frame,
  grantKinds,
  permissionIds
}: {
  account: Address
  callData: Hex
  chainId: number
  frame: SliceWalletSignerFrameClient
  grantKinds: readonly WalletGrantKind[]
  permissionIds: readonly Hex[]
}): Promise<readonly SliceWalletGrantRevocationProof[]> => {
  const proofs: SliceWalletGrantRevocationProof[] = []
  for (const permissionId of permissionIds) {
    let proof: SliceWalletGrantRevocationProof | null = null
    for (const grantKind of grantKinds) {
      const answer = await frame
        .request({
          method: "signGrantRevocationProof",
          params: {
            callData,
            permissionId,
            session: { account, chainId, grantKind }
          }
        })
        .catch((error: Error) => {
          // The frame's refusal: this kind holds no such grant.
          if (error instanceof SliceWalletFrameRequestError) return null
          throw error
        })
      if (
        answer !== null &&
        typeof answer === "object" &&
        "permissionId" in answer &&
        "signature" in answer
      ) {
        proof = {
          permissionId: answer.permissionId,
          signature: answer.signature
        }
        break
      }
    }
    if (proof === null)
      throw new Error(
        "Revoking a wallet permission needs its key, which this app doesn't hold."
      )
    proofs.push(proof)
  }
  return proofs
}
