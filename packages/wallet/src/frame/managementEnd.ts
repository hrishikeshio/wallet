import { isAddress } from "viem"
import { parseSliceWalletFrameSession } from "../ceremony/protocol"
import {
  assertSliceStoreManagementPolicyDescriptor,
  withSliceWalletManagementEnd
} from "../protocol/execution"
import type { SliceWalletProtocolValue } from "../protocol/index"
import type {
  SliceWalletBridgeEndRequest,
  SliceWalletSessionStore,
  SliceWalletStoredSession
} from "../types"

type ProtocolRecord = { readonly [key: string]: SliceWalletProtocolValue }

const isRecord = (
  value: SliceWalletProtocolValue | undefined
): value is ProtocolRecord =>
  typeof value === "object" && value !== null && !Array.isArray(value)

/** Whether a bridge message asks to move the bridged key's end. */
export const isSliceWalletBridgeEndRequest = (
  value: SliceWalletProtocolValue
) => isRecord(value) && value.type === "slice-wallet:bridge-set-end"

const parseBridgeEndRequest = (
  value: SliceWalletProtocolValue
): SliceWalletBridgeEndRequest => {
  const session = isRecord(value) ? value.session : undefined
  if (
    !isRecord(value) ||
    Object.keys(value).length !== 4 ||
    value.type !== "slice-wallet:bridge-set-end" ||
    value.version !== 1 ||
    typeof value.expiresAt !== "number" ||
    !Number.isSafeInteger(value.expiresAt) ||
    !isRecord(session) ||
    Object.keys(session).length !== 3 ||
    typeof session.account !== "string" ||
    !isAddress(session.account) ||
    typeof session.chainId !== "number" ||
    session.grantKind !== "management"
  )
    throw new Error("Bridge end request is invalid.")
  return {
    expiresAt: value.expiresAt,
    session: {
      account: session.account,
      chainId: session.chainId,
      grantKind: "management"
    },
    type: "slice-wallet:bridge-set-end",
    version: 1
  }
}

/**
 * Moves the bridged store-management key's end where Slice ID's review asks
 * (`slice-wallet:bridge-set-end`), and saves the pending key under it: the
 * same key pair, under the policy that ends then. Only the key the bridge
 * answered with is rewritten, while the app still holds it pending; the app
 * makes one management key at a time for an account (its mutations hold a
 * lock across tabs), so nothing replaces it between the read and the write.
 * Resolves the key as now stored, for the grant proof that follows.
 */
export const setSliceWalletBridgedManagementEnd = async ({
  appOrigin,
  bridged,
  nowSeconds,
  request,
  sessionStore
}: {
  appOrigin: string
  bridged: SliceWalletStoredSession
  nowSeconds: number
  request: SliceWalletProtocolValue
  sessionStore: SliceWalletSessionStore
}): Promise<SliceWalletStoredSession> => {
  const { expiresAt, session: key } = parseBridgeEndRequest(request)
  const session = parseSliceWalletFrameSession(bridged.session)
  if (
    session.grantKind !== "management" ||
    key.account.toLowerCase() !== session.account.toLowerCase() ||
    key.chainId !== session.chainId
  )
    throw new Error(
      "Bridge end request does not match the pending store-management key."
    )
  if (expiresAt <= nowSeconds)
    throw new Error("Wallet policy is already expired.")
  const ended = withSliceWalletManagementEnd(session, expiresAt)
  assertSliceStoreManagementPolicyDescriptor(ended.policy)
  const current = await sessionStore.getPending(appOrigin, session)
  if (
    current === null ||
    current.session.signerId.toLowerCase() !== session.signerId.toLowerCase()
  )
    throw new Error("The pending wallet session is no longer this key.")
  const stored = { ...current, session: ended }
  await sessionStore.putPending(stored)
  return stored
}
