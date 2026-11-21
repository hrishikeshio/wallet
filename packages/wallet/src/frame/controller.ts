import {
  bytesToHex,
  type Hex,
  hexToBytes,
  isAddress,
  isHex,
  stringToBytes
} from "viem"
import { getSliceWalletGrantRevocationProofMessage } from "../appAccountCalls"
import { parseSliceWalletFrameSession } from "../ceremony/protocol"
import {
  encodeSliceWalletSyntheticWebAuthnSignature,
  generateSliceWalletP256KeyPair,
  signSliceWalletP256
} from "../p256"
import {
  assertSliceCheckoutPolicyDescriptor,
  assertSliceStoreManagementPolicyDescriptor,
  sliceWalletCheckoutKeyRenewalSec
} from "../protocol/execution"
import {
  type SliceWalletFrameSession,
  type SliceWalletFrameSessionKey,
  type SliceWalletProtocolValue,
  sliceWalletDefaultRpId,
  sliceWalletGrantLatestEndSec
} from "../protocol/index"
import {
  assertWalletPolicyStartsAtApproval,
  getWalletPermissionId,
  getWalletPolicyHash
} from "../protocol/policy"
import {
  formatSliceWalletExecutionGrantMessage,
  hashSliceWalletAppPermissionRegistrationFields,
  hashSliceWalletSessionRequest
} from "../protocol/server"
import { signSliceWalletScopedUserOperation } from "../scopedSigning"
import type {
  SliceWalletBridgeChallenge,
  SliceWalletBridgeGrantProofRequest,
  SliceWalletBridgeGrantProofResponse,
  SliceWalletBridgeRecord,
  SliceWalletBridgeRegistrationProofRequest,
  SliceWalletBridgeRegistrationProofResponse,
  SliceWalletBridgeUnlockChallenge,
  SliceWalletBridgeUnlockRequest,
  SliceWalletFrameConnectRequest,
  SliceWalletFrameRequest,
  SliceWalletFrameResponse,
  SliceWalletSignerFrameControllerOptions,
  SliceWalletStoredSession,
  SliceWalletWindowMessage
} from "../types"
import { SliceWalletUserRejectedRequestError } from "../userRejectedRequest"
import { createSliceWalletStoredCosignedSigner } from "./checkoutKeyJournal"
import {
  isSliceWalletBridgeEndRequest,
  setSliceWalletBridgedManagementEnd
} from "./managementEnd"
import { parseSliceWalletFrameRequest } from "./protocol"

const isConnectRequest = (
  value: SliceWalletProtocolValue
): value is SliceWalletFrameConnectRequest => {
  if (typeof value !== "object" || value === null || Array.isArray(value))
    return false
  const input = value as { readonly [key: string]: SliceWalletProtocolValue }
  return (
    Object.keys(input).length === (input.appOrigin === undefined ? 3 : 4) &&
    typeof input.id === "string" &&
    input.method === "connect" &&
    (input.appOrigin === undefined || typeof input.appOrigin === "string") &&
    input.version === 1
  )
}

const isBridgeChallenge = (
  value: SliceWalletProtocolValue
): value is SliceWalletBridgeChallenge => {
  if (typeof value !== "object" || value === null || Array.isArray(value))
    return false
  const input = value as { readonly [key: string]: SliceWalletProtocolValue }
  const grantKind = input.grantKind
  return (
    Object.keys(input).length === 6 &&
    input.type === "slice-wallet:bridge-challenge" &&
    input.version === 1 &&
    typeof input.account === "string" &&
    isAddress(input.account) &&
    typeof input.chainId === "number" &&
    Number.isSafeInteger(input.chainId) &&
    input.chainId > 0 &&
    (grantKind === "checkout" ||
      grantKind === "generic" ||
      grantKind === "management") &&
    typeof input.nonce === "string" &&
    isHex(input.nonce, { strict: true }) &&
    hexToBytes(input.nonce).length === 32
  )
}

const isBridgeUnlockChallenge = (
  value: SliceWalletProtocolValue
): value is SliceWalletBridgeUnlockChallenge => {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false
  }
  const input = value as { readonly [key: string]: SliceWalletProtocolValue }
  return (
    Object.keys(input).length === 4 &&
    input.type === "slice-wallet:bridge-unlock-challenge" &&
    input.version === 1 &&
    typeof input.account === "string" &&
    isAddress(input.account) &&
    typeof input.nonce === "string" &&
    isHex(input.nonce, { strict: true }) &&
    hexToBytes(input.nonce).length === 32
  )
}

const parseBridgeUnlockRequest = (
  value: SliceWalletProtocolValue
): SliceWalletBridgeUnlockRequest => {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new Error("Bridge unlock request must be an object.")
  }
  const input = value as { readonly [key: string]: SliceWalletProtocolValue }
  if (
    Object.keys(input).length !== 4 ||
    input.type !== "slice-wallet:bridge-unlock" ||
    input.version !== 1 ||
    typeof input.account !== "string" ||
    !isAddress(input.account) ||
    typeof input.nonce !== "string" ||
    !isHex(input.nonce, { strict: true }) ||
    hexToBytes(input.nonce).length !== 32
  ) {
    throw new Error("Bridge unlock request is invalid.")
  }
  return {
    account: input.account,
    nonce: input.nonce,
    type: "slice-wallet:bridge-unlock",
    version: 1
  }
}

const parseBridgeGrantProofRequest = (
  value: SliceWalletProtocolValue
): SliceWalletBridgeGrantProofRequest => {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new Error("Bridge grant proof request must be an object.")
  }
  const input = value as {
    readonly [key: string]: SliceWalletProtocolValue
  }
  if (
    Object.keys(input).length !== 6 ||
    input.type !== "slice-wallet:bridge-sign-grant" ||
    input.version !== 1
  ) {
    throw new Error("Bridge grant proof request is invalid.")
  }
  const parsed = parseSliceWalletFrameRequest({
    id: "bridge",
    method: "signGrantProof",
    params: {
      expiresAt: input.expiresAt ?? null,
      nonce: input.nonce ?? null,
      scopes: input.scopes ?? null,
      session: input.session ?? null
    },
    version: 1
  })
  if (parsed.method !== "signGrantProof") {
    throw new Error("Bridge grant proof request is invalid.")
  }
  if (hexToBytes(parsed.params.nonce).length !== 32) {
    throw new Error("Bridge grant nonce must be 32 bytes.")
  }
  if (parsed.params.scopes.length === 0) {
    throw new Error("Bridge grant proof requires at least one scope.")
  }
  return {
    ...parsed.params,
    type: "slice-wallet:bridge-sign-grant",
    version: 1
  }
}

const isBridgeRegistrationProofRequest = (value: SliceWalletProtocolValue) => {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false
  }
  return Reflect.get(value, "type") === "slice-wallet:bridge-sign-registration"
}

const parseBridgeRegistrationProofRequest = (
  value: SliceWalletProtocolValue
): SliceWalletBridgeRegistrationProofRequest => {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new Error("Bridge registration proof request must be an object.")
  }
  const input = value as {
    readonly [key: string]: SliceWalletProtocolValue
  }
  if (
    Object.keys(input).length !== 8 ||
    input.type !== "slice-wallet:bridge-sign-registration" ||
    input.version !== 1 ||
    input.action !== "register" ||
    typeof input.accountIndex !== "number" ||
    !Number.isSafeInteger(input.accountIndex) ||
    input.accountIndex < 0 ||
    input.accountIndex > 31 ||
    typeof input.challengeExpiresAt !== "number" ||
    !Number.isSafeInteger(input.challengeExpiresAt) ||
    input.challengeExpiresAt <= 0
  ) {
    throw new Error("Bridge registration proof request is invalid.")
  }
  const canonicalBytes32 = (field: "challenge" | "requestHash") => {
    const candidate = input[field]
    if (
      typeof candidate !== "string" ||
      !isHex(candidate, { strict: true }) ||
      candidate !== candidate.toLowerCase() ||
      hexToBytes(candidate).length !== 32
    ) {
      throw new Error("Bridge registration proof request is invalid.")
    }
    return candidate as Hex
  }
  const parsed = parseSliceWalletFrameRequest({
    id: "bridge",
    method: "getPendingSession",
    params: input.session ?? null,
    version: 1
  })
  if (parsed.method !== "getPendingSession") {
    throw new Error("Bridge registration proof request is invalid.")
  }
  return {
    accountIndex: input.accountIndex,
    action: input.action,
    challenge: canonicalBytes32("challenge"),
    challengeExpiresAt: input.challengeExpiresAt,
    requestHash: canonicalBytes32("requestHash"),
    session: parsed.params,
    type: "slice-wallet:bridge-sign-registration",
    version: 1
  }
}

const errorResponse = (id: string, error: Error): SliceWalletFrameResponse => ({
  error: {
    code:
      error instanceof SliceWalletUserRejectedRequestError
        ? error.code
        : "invalid_request",
    message: error.message
  },
  id,
  version: 1
})

const successResponse = (
  id: string,
  result: Extract<
    SliceWalletFrameResponse,
    { result: object | string | null }
  >["result"]
): SliceWalletFrameResponse => ({ id, result, version: 1 })

export const attachSliceWalletSignerFrame = ({
  allowParentAppOrigin = false,
  ceremonyOrigin,
  consumeAuthorization,
  cryptoImpl = crypto,
  decodeScopedCalls,
  now = () => Math.floor(Date.now() / 1000),
  onSessionCreated,
  rpId = sliceWalletDefaultRpId,
  selfOrigin,
  sessionStore,
  trustedCheckoutOrigin,
  usePrecompiled,
  validateCheckoutCalls,
  window
}: SliceWalletSignerFrameControllerOptions) => {
  const normalizeFrameOrigin = (value: string) => {
    const url = new URL(value)
    if (
      url.protocol === "chrome-extension:" &&
      /^[a-p]{32}$/.test(url.hostname)
    ) {
      return `chrome-extension://${url.hostname}`
    }
    return url.origin
  }
  const normalizedCeremonyOrigin = normalizeFrameOrigin(
    ceremonyOrigin ?? selfOrigin
  )
  const normalizedSelfOrigin = normalizeFrameOrigin(selfOrigin)
  const normalizedTrustedCheckoutOrigin =
    trustedCheckoutOrigin === undefined || trustedCheckoutOrigin === null
      ? null
      : normalizeFrameOrigin(trustedCheckoutOrigin)
  let parentOrigin: string | null = null
  let parentPort: MessagePort | null = null

  /**
   * A checkout key is the account's, shared by every site that reaches this
   * frame's storage: only Slice's own checkout may create, read, sign with
   * or clear one. Every other site pays through Slice ID's ceremony.
   */
  const reachesCheckoutKeys = (origin: string) =>
    normalizedTrustedCheckoutOrigin !== null &&
    origin === normalizedTrustedCheckoutOrigin
  const assertCheckoutParent = (
    origin: string,
    grantKind: SliceWalletFrameSessionKey["grantKind"]
  ) => {
    if (grantKind === "checkout" && !reachesCheckoutKeys(origin))
      throw new Error(
        "Checkout keys answer only Slice's checkout. Pay through Slice ID."
      )
  }
  /** The grant kind a request's checkout rule applies to, if it names one. */
  const requestGrantKind = (request: SliceWalletFrameRequest) => {
    switch (request.method) {
      case "createSession":
        return request.params.policy.grantKind
      case "lockAccount":
      case "getAccountLockState":
        return null
      case "clearSession":
      case "commitSession":
      case "consumeAuthorization":
      case "discardSession":
      case "getCheckoutKey":
      case "getPendingSession":
      case "isCheckoutKeyRemoved":
      case "getSession":
        return request.params.grantKind
      default:
        return request.params.session.grantKind
    }
  }

  const getStoredSession = async (
    key: SliceWalletFrameSessionKey
  ): Promise<SliceWalletStoredSession> => {
    if (parentOrigin === null) throw new Error("Wallet frame is not connected.")
    const state = await sessionStore.getState(parentOrigin, key)
    if (state.status === "evicted") {
      throw new Error(
        "The execution key was evicted. Revoke its installed permission before re-granting."
      )
    }
    if (state.status === "corrupt") {
      throw new Error(
        "The execution key is corrupt. Revoke its installed permission before re-granting."
      )
    }
    if (state.status === "missing") {
      throw new Error("Wallet session is unavailable.")
    }
    const stored = state.record
    const session = parseSliceWalletFrameSession(stored.session)
    if (session.expiresAt <= now())
      throw new Error("Wallet session has expired.")
    if (session.expiresAt > sliceWalletGrantLatestEndSec)
      throw new Error("Wallet session ends after year 9999.")
    if (
      !(await sessionStore.isAccountUnlocked(parentOrigin, session.account))
    ) {
      throw new Error("Wallet session is locked. Connect with your passkey.")
    }
    return { ...stored, session }
  }

  const getPendingOrStoredSession = async (
    key: SliceWalletFrameSessionKey,
    pendingRequired = false
  ): Promise<SliceWalletStoredSession> => {
    if (parentOrigin === null) throw new Error("Wallet frame is not connected.")
    const pending = await sessionStore.getPending(parentOrigin, key)
    if (pending === null) {
      if (pendingRequired)
        throw new Error("Pending wallet session is unavailable.")
      return getStoredSession(key)
    }
    const session = parseSliceWalletFrameSession(pending.session)
    if (session.expiresAt <= now()) {
      throw new Error("Wallet session has expired.")
    }
    if (session.expiresAt > sliceWalletGrantLatestEndSec)
      throw new Error("Wallet session ends after year 9999.")
    return { ...pending, session }
  }

  const handleRequest = async (request: SliceWalletFrameRequest) => {
    if (parentOrigin === null) throw new Error("Wallet frame is not connected.")
    const grantKind = requestGrantKind(request)
    if (grantKind !== null) assertCheckoutParent(parentOrigin, grantKind)

    if (request.method === "createSession") {
      const requestedPolicy = request.params.policy
      if (requestedPolicy.validUntil <= now())
        throw new Error("Wallet policy is already expired.")
      if (requestedPolicy.validUntil > sliceWalletGrantLatestEndSec)
        throw new Error("Wallet policy ends after year 9999.")
      assertWalletPolicyStartsAtApproval(requestedPolicy, now())
      const existing = await sessionStore.getState(
        parentOrigin,
        requestedPolicy
      )
      if (existing.status === "evicted" || existing.status === "corrupt") {
        throw new Error(
          "An installed wallet permission has no valid execution key. Revoke it before creating a replacement."
        )
      }
      const keyPair = await generateSliceWalletP256KeyPair(cryptoImpl)
      const policy = requestedPolicy
      if (policy.grantKind === "checkout") {
        assertSliceCheckoutPolicyDescriptor(policy)
      } else if (policy.grantKind === "management") {
        assertSliceStoreManagementPolicyDescriptor(policy)
      }
      const session: SliceWalletFrameSession = {
        account: policy.account,
        chainId: policy.chainId,
        ...(request.params.checkout === undefined
          ? {}
          : { checkout: request.params.checkout }),
        ...(request.params.coSignerAddress === undefined
          ? {}
          : { coSignerAddress: request.params.coSignerAddress }),
        expiresAt: policy.validUntil,
        grantKind: policy.grantKind,
        permissionId: getWalletPermissionId(policy, keyPair.signerId),
        policy,
        publicKey: keyPair.publicKeyHex,
        signerId: keyPair.signerId
      }
      await sessionStore.putPending({
        appOrigin: parentOrigin,
        privateKey: keyPair.privateKey,
        session
      })
      onSessionCreated?.(session, parentOrigin)
      return session
    }
    if (request.method === "getSession") {
      return (
        (await sessionStore.get(parentOrigin, request.params))?.session ?? null
      )
    }
    if (request.method === "getPendingSession") {
      return (
        (await sessionStore.getPending(parentOrigin, request.params))
          ?.session ?? null
      )
    }
    if (request.method === "getCheckoutKey") {
      if (request.params.grantKind !== "checkout")
        throw new Error("Only checkout keys answer getCheckoutKey.")
      const renewsBy = now() + sliceWalletCheckoutKeyRenewalSec
      // A main passkey's install, registered and waiting for its payment to
      // be final, comes first: it replaces the committed key once final.
      // Slice's checkout finishes it (the API activates it, then
      // `commitSession`); a device passkey's install, which registers only
      // once final, is finished by Slice ID's next checkout.
      const pending = await sessionStore.getPending(
        parentOrigin,
        request.params
      )
      const installing = pending?.checkoutKey
      if (
        pending !== null &&
        installing?.walletPermissionId !== undefined &&
        installing.install !== undefined &&
        installing.install.passkey === undefined &&
        pending.session.expiresAt > renewsBy
      )
        return {
          install: {
            ...(installing.install.replaced === undefined
              ? {}
              : { replaced: installing.install.replaced }),
            userOperationHash: installing.install.userOperationHash
          },
          ...(installing.replaces === undefined
            ? {}
            : { replaces: installing.replaces }),
          session: pending.session,
          walletPermissionId: installing.walletPermissionId
        }
      const record = await sessionStore.get(parentOrigin, request.params)
      const walletPermissionId = record?.checkoutKey?.walletPermissionId
      // Live, registered and finalized: one in its renewal window pays
      // through Slice ID, whose passkey payment installs the browser's next
      // key.
      return record === null ||
        walletPermissionId === undefined ||
        record.checkoutKey?.install !== undefined ||
        record.session.expiresAt <= renewsBy
        ? null
        : { session: record.session, walletPermissionId }
    }
    if (request.method === "isCheckoutKeyRemoved") {
      if (request.params.grantKind !== "checkout")
        throw new Error("Only checkout keys answer isCheckoutKeyRemoved.")
      const [record, pending] = await Promise.all([
        sessionStore.get(parentOrigin, request.params),
        sessionStore.getPending(parentOrigin, request.params)
      ])
      return record === null &&
        pending === null &&
        (await sessionStore.isCheckoutKeyRemoved(request.params))
        ? "removed"
        : null
    }
    if (request.method === "consumeAuthorization") {
      return (await consumeAuthorization?.(request.params)) ?? null
    }
    if (request.method === "lockAccount") {
      await sessionStore.setAccountUnlocked(
        parentOrigin,
        request.params.account,
        false
      )
      return null
    }
    if (request.method === "getAccountLockState") {
      return (await sessionStore.isAccountUnlocked(
        parentOrigin,
        request.params.account
      ))
        ? "unlocked"
        : "locked"
    }
    if (request.method === "clearSession") {
      await sessionStore.delete(parentOrigin, request.params)
      return null
    }
    if (request.method === "discardSession") {
      await sessionStore.deletePending(parentOrigin, request.params)
      return null
    }
    if (request.method === "commitSession") {
      // A checkout key a payment installs commits once the API activated
      // it: its install and the key it renews are done, and only its API
      // row stays with it.
      const pending =
        request.params.grantKind === "checkout"
          ? await sessionStore.getPending(parentOrigin, request.params)
          : null
      if (pending?.checkoutKey?.install !== undefined) {
        const { install, walletPermissionId } = pending.checkoutKey
        if (walletPermissionId === undefined || install.passkey !== undefined)
          throw new Error("Pending checkout key is unavailable.")
        await sessionStore.updateCheckoutKey(request.params, {
          checkoutKey: { walletPermissionId },
          pending: true,
          signerId: pending.session.signerId
        })
      }
      await sessionStore.commitPending(parentOrigin, request.params)
      return null
    }

    if (request.method === "signGrantRevocationProof") {
      // Only this app's own sessions, and only a message the frame builds:
      // the proof can serve nothing but that grant's revocation in that
      // operation.
      const { callData, permissionId, session: key } = request.params
      const candidates = [
        await sessionStore.get(parentOrigin, key),
        await sessionStore.getPending(parentOrigin, key)
      ]
      const stored = candidates.find(
        (candidate) =>
          candidate !== null &&
          candidate.session.permissionId.toLowerCase() ===
            permissionId.toLowerCase()
      )
      if (stored === undefined || stored === null)
        throw new Error("This app holds no such wallet permission.")
      const signature = await signSliceWalletP256({
        cryptoImpl,
        key: stored.privateKey,
        message: hexToBytes(
          getSliceWalletGrantRevocationProofMessage({
            account: stored.session.account,
            callData,
            chainId: stored.session.chainId,
            permissionId: stored.session.permissionId
          })
        )
      })
      return { permissionId: stored.session.permissionId, signature }
    }

    if (request.method === "signGrantProof") {
      const stored = await sessionStore.getPending(
        parentOrigin,
        request.params.session
      )
      if (stored === null)
        throw new Error("Pending wallet session is unavailable.")
      const message = formatSliceWalletExecutionGrantMessage({
        appOrigin: parentOrigin,
        expiresAt: request.params.expiresAt,
        nonce: request.params.nonce,
        scopes: request.params.scopes,
        session: stored.session
      })
      return signSliceWalletP256({
        cryptoImpl,
        key: stored.privateKey,
        message: stringToBytes(message)
      })
    }
    const stored =
      request.method === "signSessionRequest" &&
      (request.params.action === "finalize_replacement" ||
        request.params.action === "predecessor_descriptors" ||
        request.params.pending === true)
        ? await getPendingOrStoredSession(
            request.params.session,
            request.params.pending === true
          )
        : await getStoredSession(request.params.session)
    if (
      request.method === "signSessionProposal" ||
      request.method === "signManagementOperation" ||
      request.method === "signCoSignRequest"
    ) {
      const signer = createSliceWalletStoredCosignedSigner({
        appOrigin: parentOrigin,
        record: stored,
        sessionStore,
        cryptoImpl,
        now,
        decodeScopedCalls,
        validateCheckoutCalls
      })
      if (request.method === "signSessionProposal")
        return signer.signSessionProposal(request.params)
      if (request.method === "signManagementOperation")
        return signer.signManagementOperation(request.params)
      return signer.signCoSignRequest(request.params)
    }
    if (request.method === "signSessionRequest") {
      if (
        request.params.action !== "finalize_replacement" &&
        request.params.action !== "predecessor_descriptors" &&
        request.params.action !== "revoke" &&
        stored.session.grantKind !== "checkout"
      ) {
        throw new Error("Only checkout sessions may sign session requests.")
      }
      if (
        request.params.expiresAt <= now() ||
        request.params.expiresAt > now() + 300
      ) {
        throw new Error("Session request expiration is invalid.")
      }
      return signSliceWalletP256({
        cryptoImpl,
        key: stored.privateKey,
        message: hexToBytes(
          hashSliceWalletSessionRequest({
            action: request.params.action,
            appOrigin: parentOrigin,
            challenge: request.params.challenge,
            walletPermissionId: request.params.walletPermissionId,
            expiresAt: request.params.expiresAt,
            session: stored.session
          })
        )
      })
    }
    if (request.method === "signScopedUserOperation") {
      const signed = await signSliceWalletScopedUserOperation({
        decodeCalls: decodeScopedCalls,
        now: now(),
        session: stored.session,
        signHash: (challenge) =>
          encodeSliceWalletSyntheticWebAuthnSignature({
            chainId: stored.session.chainId,
            challenge,
            cryptoImpl,
            key: stored.privateKey,
            origin: normalizedSelfOrigin,
            rpId,
            ...(usePrecompiled === undefined ? {} : { usePrecompiled })
          }),
        userOperation: request.params.userOperation
      })
      return {
        ...signed,
        proposalHash: bytesToHex(new Uint8Array(32))
      }
    }

    throw new Error("Unsupported wallet frame method.")
  }

  const onPortMessage = async (
    event: MessageEvent<SliceWalletProtocolValue>
  ) => {
    let id = "invalid"
    try {
      const request = parseSliceWalletFrameRequest(event.data)
      id = request.id
      parentPort?.postMessage(successResponse(id, await handleRequest(request)))
    } catch (error) {
      const message =
        error instanceof Error ? error : new Error("Wallet request failed.")
      parentPort?.postMessage(errorResponse(id, message))
    }
  }

  const onWindowMessage = async (event: SliceWalletWindowMessage) => {
    if (
      event.source === window.parent &&
      parentPort === null &&
      isConnectRequest(event.data) &&
      event.ports.length === 1
    ) {
      const candidatePort = event.ports[0]
      let normalizedParentOrigin: string
      try {
        normalizedParentOrigin = normalizeFrameOrigin(event.origin)
        if (
          normalizedParentOrigin === "null" ||
          (normalizedParentOrigin.startsWith("chrome-extension://") &&
            !allowParentAppOrigin)
        ) {
          throw new Error("Wallet frame requires a tuple parent origin.")
        }
      } catch {
        candidatePort.start()
        candidatePort.postMessage(
          errorResponse(
            event.data.id,
            new Error("Wallet frame parent origin is invalid.")
          )
        )
        candidatePort.close()
        return
      }
      if (event.data.appOrigin !== undefined) {
        try {
          const appOrigin = new URL(event.data.appOrigin)
          const loopback =
            appOrigin.protocol === "http:" &&
            (appOrigin.hostname === "localhost" ||
              appOrigin.hostname === "127.0.0.1")
          if (
            !allowParentAppOrigin ||
            appOrigin.origin !== event.data.appOrigin ||
            (appOrigin.protocol !== "https:" && !loopback)
          ) {
            throw new Error("Wallet frame application origin is invalid.")
          }
          normalizedParentOrigin = appOrigin.origin
        } catch {
          candidatePort.start()
          candidatePort.postMessage(
            errorResponse(
              event.data.id,
              new Error("Wallet frame application origin is invalid.")
            )
          )
          candidatePort.close()
          return
        }
      }
      parentOrigin = normalizedParentOrigin
      parentPort = candidatePort
      parentPort.addEventListener("message", onPortMessage)
      parentPort.start()
      parentPort.postMessage(successResponse(event.data.id, null))
      return
    }

    if (
      event.origin !== normalizedCeremonyOrigin ||
      event.ports.length !== 1 ||
      parentOrigin === null
    ) {
      return
    }

    const bridgedParentOrigin = parentOrigin

    if (isBridgeUnlockChallenge(event.data)) {
      const port = event.ports[0]
      const challenge = event.data
      let handled = false
      const timeout = setTimeout(() => port.close(), 15_000)
      port.addEventListener(
        "message",
        (messageEvent: MessageEvent<SliceWalletProtocolValue>) => {
          if (handled) return
          handled = true
          void (async () => {
            try {
              const request = parseBridgeUnlockRequest(messageEvent.data)
              if (
                request.nonce !== challenge.nonce ||
                request.account.toLowerCase() !==
                  challenge.account.toLowerCase()
              ) {
                throw new Error("Bridge unlock does not match its challenge.")
              }
              await sessionStore.setAccountUnlocked(
                bridgedParentOrigin,
                request.account,
                true
              )
              port.postMessage({
                account: request.account,
                nonce: request.nonce,
                type: "slice-wallet:bridge-unlocked",
                version: 1
              })
            } catch {
              // Invalid bridge payloads fail closed without unlocking the account.
            } finally {
              clearTimeout(timeout)
              port.close()
            }
          })()
        },
        { once: true }
      )
      port.start()
      port.postMessage({
        account: challenge.account,
        nonce: challenge.nonce,
        origin: bridgedParentOrigin,
        type: "slice-wallet:bridge-unlock-record",
        version: 1
      })
      return
    }

    if (!isBridgeChallenge(event.data)) return
    // No grant bridges a checkout key: Slice ID's checkout makes it.
    if (event.data.grantKind === "checkout") return

    const pendingBridgeSession = await sessionStore.getPending(
      bridgedParentOrigin,
      event.data
    )
    if (pendingBridgeSession === null) return
    // The bridged key, as stored once the review moved its end.
    let session = pendingBridgeSession
    const port = event.ports[0]
    const { nonce: bridgeNonce } = event.data
    const recordOf = (
      bridged: SliceWalletStoredSession
    ): SliceWalletBridgeRecord => ({
      nonce: bridgeNonce,
      origin: bridgedParentOrigin,
      session: bridged.session,
      type: "slice-wallet:bridge-record",
      version: 1
    })
    let closed = false
    const close = () => {
      closed = true
      clearTimeout(timeout)
      port.close()
    }
    const timeout = setTimeout(close, 5 * 60_000)
    // Messages are handled one at a time so a request in flight never drops the next one.
    let handling = Promise.resolve()
    const handleMessage = async (
      messageEvent: MessageEvent<SliceWalletProtocolValue>
    ) => {
      if (closed) return
      let response:
        | SliceWalletBridgeGrantProofResponse
        | SliceWalletBridgeRegistrationProofResponse
      try {
        if (isSliceWalletBridgeEndRequest(messageEvent.data)) {
          // The bridge stays open: the grant proof of the key follows.
          session = await setSliceWalletBridgedManagementEnd({
            appOrigin: bridgedParentOrigin,
            bridged: session,
            nowSeconds: now(),
            request: messageEvent.data,
            sessionStore
          })
          if (!closed) port.postMessage(recordOf(session))
          return
        }
        if (isBridgeRegistrationProofRequest(messageEvent.data)) {
          const request = parseBridgeRegistrationProofRequest(messageEvent.data)
          if (request.challengeExpiresAt <= now()) {
            throw new Error("Bridge registration challenge has expired.")
          }
          const parsedSession = parseSliceWalletFrameSession(session.session)
          if (
            parsedSession.grantKind !== "generic" ||
            request.session.account.toLowerCase() !==
              parsedSession.account.toLowerCase() ||
            request.session.chainId !== parsedSession.chainId ||
            request.session.grantKind !== parsedSession.grantKind
          ) {
            throw new Error(
              "Bridge registration proof does not match the pending generic session."
            )
          }
          response = {
            signature: await signSliceWalletP256({
              cryptoImpl,
              key: session.privateKey,
              message: hexToBytes(
                hashSliceWalletAppPermissionRegistrationFields({
                  accountAddress: parsedSession.account,
                  accountIndex: request.accountIndex,
                  action: request.action,
                  appOrigin: bridgedParentOrigin,
                  challenge: request.challenge,
                  challengeExpiresAt: request.challengeExpiresAt,
                  chainId: parsedSession.chainId,
                  permissionId: parsedSession.permissionId,
                  policyHash: getWalletPolicyHash(parsedSession.policy),
                  requestHash: request.requestHash,
                  signerAddress: parsedSession.signerId,
                  signerPublicKey: parsedSession.publicKey
                })
              )
            }),
            type: "slice-wallet:bridge-registration-proof",
            version: 1
          }
          if (!closed) port.postMessage(response)
          close()
          return
        }
        const request = parseBridgeGrantProofRequest(messageEvent.data)
        if (session.session.grantKind === "generic") {
          throw new Error("Generic permissions require a registration proof.")
        }
        if (
          request.expiresAt !== session.session.expiresAt ||
          request.session.account.toLowerCase() !==
            session.session.account.toLowerCase() ||
          request.session.chainId !== session.session.chainId ||
          request.session.grantKind !== session.session.grantKind
        ) {
          throw new Error(
            "Bridge grant proof does not match the wallet session."
          )
        }
        const executionGrantText = formatSliceWalletExecutionGrantMessage({
          appOrigin: bridgedParentOrigin,
          expiresAt: request.expiresAt,
          nonce: request.nonce,
          scopes: request.scopes,
          session: session.session
        })
        response = {
          signature: await signSliceWalletP256({
            cryptoImpl,
            key: session.privateKey,
            message: stringToBytes(executionGrantText)
          }),
          type: "slice-wallet:bridge-grant-proof",
          version: 1
        }
      } catch (error) {
        response = {
          error:
            error instanceof Error
              ? error.message
              : "Bridge grant proof failed.",
          type: "slice-wallet:bridge-error",
          version: 1
        }
      }
      if (!closed) port.postMessage(response)
      close()
    }
    port.addEventListener(
      "message",
      (messageEvent: MessageEvent<SliceWalletProtocolValue>) => {
        handling = handling.then(() => handleMessage(messageEvent)).catch(close)
      }
    )
    port.start()
    port.postMessage(recordOf(session))
  }

  window.addEventListener("message", onWindowMessage)
  return () => {
    parentPort?.close()
    window.removeEventListener("message", onWindowMessage)
  }
}
