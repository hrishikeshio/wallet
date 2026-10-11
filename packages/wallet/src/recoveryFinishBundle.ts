import { isAddressEqual } from "viem"
import { encodeSliceWalletRecoveryFinish } from "./recoveryFinishEncoding"
import { decodeSliceWalletRecoveryFinish } from "./recoveryRequest"
import type { SliceWalletRecoveryFinish } from "./types"

const prefix = "SLFB-"

/**
 * One finish link for a recovery whose chains differ in guardian epoch: the
 * request's one execution under each epoch's signature, for its own chains.
 */
export const encodeSliceWalletRecoveryFinishes = (
  finishes: readonly SliceWalletRecoveryFinish[]
) => {
  const first = assertBundle(finishes)
  return finishes.length === 1
    ? encodeSliceWalletRecoveryFinish(first)
    : `${prefix}${finishes.map(encodeSliceWalletRecoveryFinish).join(".")}`
}

const assertBundle = (finishes: readonly SliceWalletRecoveryFinish[]) => {
  const first = finishes[0]
  if (first === undefined || finishes.length > 16)
    throw new Error("Invalid recovery finish count.")
  const chains = finishes.flatMap((finish) => finish.chainIds)
  if (chains.length > 16 || new Set(chains).size !== chains.length)
    throw new Error("A recovery finish repeats a network.")
  if (
    finishes.some(
      (finish) =>
        !isAddressEqual(finish.account, first.account) ||
        finish.factoryVersion !== first.factoryVersion ||
        finish.permissionId !== first.permissionId ||
        finish.nonce !== first.nonce ||
        finish.replacement.publicKey.toLowerCase() !==
          first.replacement.publicKey.toLowerCase() ||
        finish.replacement.credentialIdHash.toLowerCase() !==
          first.replacement.credentialIdHash.toLowerCase()
    )
  )
    throw new Error(
      "Recovery finishes must be one request's: one root on one account."
    )
  return first
}

export const decodeSliceWalletRecoveryFinishes = (
  fragment: string
): readonly SliceWalletRecoveryFinish[] => {
  const text = fragment.replace(/^#/, "").trim()
  if (text.length > 150_000) throw new Error("Recovery finish link too long.")
  const parts = text.startsWith(prefix)
    ? text.slice(prefix.length).split(".")
    : [text]
  if (parts.length > 16) throw new Error("Invalid recovery finish count.")
  const finishes = parts.map(decodeSliceWalletRecoveryFinish)
  assertBundle(finishes)
  if (encodeSliceWalletRecoveryFinishes(finishes) !== text)
    throw new Error("Noncanonical recovery finish bundle.")
  return finishes
}
