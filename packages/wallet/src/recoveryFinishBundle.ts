import { isAddressEqual } from "viem"
import {
  encodeSliceWalletRecoveryFinish,
  recoveryFinishLinkLimit
} from "./recoveryFinishEncoding"
import { decodeSliceWalletRecoveryFinish } from "./recoveryRequest"
import type { SliceWalletRecoveryFinish } from "./types"

const prefix = "SLFB-"

/**
 * One finish link for a recovery that holds more than one signed execution:
 * a request for each permission id its chains hold the guardians under
 * (another generation of their permission: its own id, key and signature),
 * and one request's execution under each guardian epoch's signature. Every
 * finish stays whole on its own, for its own chains: each is rebuilt,
 * simulated and capped as a single one is.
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
        finish.replacement.publicKey.toLowerCase() !==
          first.replacement.publicKey.toLowerCase() ||
        finish.replacement.credentialIdHash.toLowerCase() !==
          first.replacement.credentialIdHash.toLowerCase()
    )
  )
    throw new Error(
      "Recovery finishes must be one recovery's: one root on one account."
    )
  // A permission id has one request in a recovery: its finishes differ in
  // signature alone, one per guardian epoch.
  if (
    finishes.some((finish) =>
      finishes.some(
        (other) =>
          other.permissionId.toLowerCase() ===
            finish.permissionId.toLowerCase() && other.nonce !== finish.nonce
      )
    )
  )
    throw new Error(
      "Recovery finishes must be one recovery's: one request for each permission."
    )
  return first
}

export const decodeSliceWalletRecoveryFinishes = (
  fragment: string
): readonly SliceWalletRecoveryFinish[] => {
  const text = fragment.replace(/^#/, "").trim()
  if (text.length > prefix.length + 16 * (recoveryFinishLinkLimit + 1))
    throw new Error("Recovery finish link too long.")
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
