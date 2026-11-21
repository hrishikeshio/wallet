import {
  parseSliceWalletCheckoutGrant,
  parseSliceWalletPolicyDescriptor,
  parseSliceWalletSessionCoSigner
} from "../frame/protocol"
import {
  assertSliceWalletAccountIndex,
  getSliceWalletP256SignerId,
  type SliceWalletFrameSession,
  type SliceWalletKernelTypedData,
  type SliceWalletPermissionAuthorization,
  type SliceWalletProtocolValue,
  type WalletGrantKind
} from "../protocol/index"
import { getWalletPermissionId } from "../protocol/policy"
import type {
  SliceWalletBridgeChallenge,
  SliceWalletBridgeEndResponse,
  SliceWalletBridgeGrantProofResponse,
  SliceWalletBridgeRecord,
  SliceWalletBridgeRegistrationProofResponse,
  SliceWalletCeremonyAccountMessage,
  SliceWalletCeremonyAccountResponse,
  SliceWalletCeremonyActivatedMessage,
  SliceWalletCeremonyActivateMessage,
  SliceWalletCeremonyConnectMessage,
  SliceWalletCeremonyExtensionRequestMessage,
  SliceWalletCeremonyLeaveWarningMessage,
  SliceWalletCeremonyReadyMessage,
  SliceWalletCeremonyResponse,
  SliceWalletCeremonyRevealMessage,
  SliceWalletCeremonyRootResponse,
  SliceWalletCeremonyRootSignRequest,
  SliceWalletCeremonyWalletListBackMessage,
  SliceWalletCeremonyWalletListMessage,
  SliceWalletFrameCheckoutKey,
  SliceWalletRootSignatureRequest,
  SliceWalletSheetBounds
} from "../types"
import {
  accountNameValue,
  addressValue,
  assertKeys,
  hexValue,
  integerValue,
  isWholeByteTypedData,
  record,
  stringValue,
  userOperationValue
} from "./validation"

export const parseSliceWalletCeremonyExtensionRequestMessage = (
  value: SliceWalletProtocolValue
): SliceWalletCeremonyExtensionRequestMessage => {
  const input = record(value, "Ceremony extension request")
  const status = stringValue(input.status, "Ceremony extension request status")
  if (input.type !== "slice-wallet:ceremony-extension-request") {
    throw new Error("Ceremony extension request is invalid.")
  }
  if (
    status === "none" ||
    status === "preparing" ||
    status === "preparation_failed"
  ) {
    assertKeys(input, ["status", "type"])
    return { status, type: input.type }
  }
  if (status !== "prepared") {
    throw new Error("Ceremony extension request status is invalid.")
  }
  assertKeys(input, ["request", "status", "type"])
  return {
    request: input.request,
    status,
    type: input.type
  }
}

const nonNegativeIntegerValue = (
  value: SliceWalletProtocolValue,
  label: string
) => {
  const parsed = integerValue(value, label)
  if (parsed < 0) throw new Error(`${label} must not be negative.`)
  return parsed
}

const _positiveIntegerValue = (
  value: SliceWalletProtocolValue,
  label: string
) => {
  const parsed = nonNegativeIntegerValue(value, label)
  if (parsed === 0) throw new Error(`${label} must be positive.`)
  return parsed
}

const _nonNegativeDecimalString = (
  value: SliceWalletProtocolValue,
  label: string
) => {
  const parsed = stringValue(value, label)
  if (!/^(?:0|[1-9]\d*)(?:\.\d+)?$/.test(parsed)) {
    throw new Error(`${label} must be a non-negative decimal string.`)
  }
  return parsed
}

const nonNegativeIntegerString = (
  value: SliceWalletProtocolValue,
  label: string
) => {
  const parsed = stringValue(value, label)
  if (!/^\d+$/.test(parsed)) {
    throw new Error(`${label} must be a non-negative integer string.`)
  }
  return BigInt(parsed).toString()
}

const _booleanValue = (value: SliceWalletProtocolValue, label: string) => {
  if (typeof value !== "boolean") throw new Error(`${label} must be Boolean.`)
  return value
}

const originValue = (value: SliceWalletProtocolValue, label: string) => {
  const parsed = stringValue(value, label)
  const normalized = new URL(parsed).origin
  if (parsed !== normalized)
    throw new Error(`${label} must be a normalized origin.`)
  return normalized
}

const grantKindValue = (value: SliceWalletProtocolValue): WalletGrantKind => {
  if (value !== "checkout" && value !== "generic" && value !== "management") {
    throw new Error("Unsupported wallet grant kind.")
  }
  return value
}

const popupRequiredReasons = new Set([
  "capability_unsupported",
  "io_v2_unsupported",
  "popup_blocked",
  "user_activation_expired",
  "visibility_unstable"
])

const stringArray = (
  value: SliceWalletProtocolValue,
  label: string
): readonly string[] => {
  if (!Array.isArray(value) || value.length === 0) {
    throw new Error(`${label} must be a non-empty array.`)
  }
  const parsed = value.map((item) => stringValue(item, label))
  if (
    parsed.some((item) => item.length === 0) ||
    new Set(parsed).size !== parsed.length
  ) {
    throw new Error(`${label} contains an invalid value.`)
  }
  return parsed
}

export const parseSliceWalletFrameSession = (
  value: SliceWalletProtocolValue
): SliceWalletFrameSession => {
  const input = record(value, "Wallet session")
  assertKeys(
    input,
    [
      "account",
      "chainId",
      "expiresAt",
      "grantKind",
      "permissionId",
      "policy",
      "publicKey",
      "signerId"
    ],
    ["checkout", "coSignerAddress"]
  )
  const account = addressValue(input.account, "Session account")
  const chainId = integerValue(input.chainId, "Session chain id")
  const expiresAt = integerValue(input.expiresAt, "Session expiration")
  const grantKind = grantKindValue(input.grantKind)
  const permissionId = hexValue(input.permissionId, "Permission id", 4)
  const publicKey = hexValue(input.publicKey, "Session public key", 65)
  if (!publicKey.toLowerCase().startsWith("0x04")) {
    throw new Error("Session public key must be uncompressed P-256.")
  }
  const policy = parseSliceWalletPolicyDescriptor(input.policy)
  const signerId = addressValue(input.signerId, "Session signer id")
  const checkout =
    input.checkout === undefined
      ? undefined
      : parseSliceWalletCheckoutGrant(input.checkout)
  if ((grantKind === "checkout") !== (checkout !== undefined)) {
    throw new Error("Checkout session metadata does not match its grant kind.")
  }
  const coSignerAddress = parseSliceWalletSessionCoSigner(
    input.coSignerAddress,
    grantKind
  )
  if (
    policy.account.toLowerCase() !== account.toLowerCase() ||
    policy.chainId !== chainId ||
    policy.grantKind !== grantKind ||
    policy.validUntil !== expiresAt ||
    getWalletPermissionId(policy, signerId).toLowerCase() !==
      permissionId.toLowerCase() ||
    getSliceWalletP256SignerId(publicKey).toLowerCase() !==
      signerId.toLowerCase()
  ) {
    throw new Error("Wallet session metadata does not match its policy.")
  }
  return {
    account,
    chainId,
    ...(checkout === undefined ? {} : { checkout }),
    ...(coSignerAddress === undefined ? {} : { coSignerAddress }),
    expiresAt,
    grantKind,
    permissionId,
    policy,
    publicKey,
    signerId
  }
}

export const parseSliceWalletPermissionAuthorization = (
  value: SliceWalletProtocolValue
): SliceWalletPermissionAuthorization => {
  const input = record(value, "Wallet authorization")
  assertKeys(
    input,
    [
      "accountIndex",
      "appOrigin",
      "enableNonce",
      "enableSignature",
      "rootCredential",
      "session"
    ],
    [
      "accountFactory",
      "accountFactoryData",
      "executionGrant",
      "installUserOperationHash"
    ]
  )
  if (
    (input.accountFactory === undefined) !==
    (input.accountFactoryData === undefined)
  ) {
    throw new Error(
      "Wallet factory and factory data must be provided together."
    )
  }
  const session = parseSliceWalletFrameSession(input.session)
  const rootCredentialInput = record(input.rootCredential, "Root credential")
  assertKeys(rootCredentialInput, ["credentialIdHash", "publicKey"])
  const rootCredential = {
    credentialIdHash: hexValue(
      rootCredentialInput.credentialIdHash,
      "Root credential id hash",
      32
    ),
    publicKey: hexValue(
      rootCredentialInput.publicKey,
      "Root credential public key",
      65
    )
  }
  if (!rootCredential.publicKey.toLowerCase().startsWith("0x04")) {
    throw new Error("Root credential public key must be uncompressed P-256.")
  }
  let executionGrant: SliceWalletPermissionAuthorization["executionGrant"]
  if (input.executionGrant !== undefined) {
    const grant = record(input.executionGrant, "Execution grant")
    assertKeys(grant, ["expiresAt", "nonce", "scopes", "signerProof"])
    executionGrant = {
      expiresAt: integerValue(grant.expiresAt, "Execution grant expiration"),
      nonce: hexValue(grant.nonce, "Execution grant nonce", 32),
      scopes: stringArray(grant.scopes, "Execution grant scopes"),
      signerProof: hexValue(grant.signerProof, "Execution signer proof", 64)
    }
    if (executionGrant.expiresAt !== session.expiresAt) {
      throw new Error("Execution grant expiration does not match the session.")
    }
  }
  if ((session.grantKind === "generic") === (executionGrant !== undefined)) {
    throw new Error("Execution grant does not match the wallet grant kind.")
  }
  const enableSignature = hexValue(input.enableSignature, "Enable signature")
  const installUserOperationHash =
    input.installUserOperationHash === undefined
      ? undefined
      : hexValue(input.installUserOperationHash, "Install operation hash", 32)
  // The account's own install stands in place of a root approval, and only
  // for an execution grant.
  if (
    installUserOperationHash !== undefined &&
    (enableSignature !== "0x" ||
      executionGrant === undefined ||
      input.accountFactory !== undefined)
  ) {
    throw new Error(
      "Install operation does not match the wallet authorization."
    )
  }
  return {
    accountIndex: assertSliceWalletAccountIndex(
      integerValue(input.accountIndex, "Wallet account index")
    ),
    ...(input.accountFactory === undefined
      ? {}
      : {
          accountFactory: addressValue(input.accountFactory, "Account factory"),
          accountFactoryData: hexValue(
            input.accountFactoryData,
            "Account factory data"
          )
        }),
    appOrigin: originValue(input.appOrigin, "Application origin"),
    enableNonce: nonNegativeIntegerString(
      input.enableNonce,
      "Permission enable nonce"
    ),
    enableSignature,
    ...(executionGrant === undefined ? {} : { executionGrant }),
    ...(installUserOperationHash === undefined
      ? {}
      : { installUserOperationHash }),
    rootCredential,
    session
  }
}

export const parseSliceWalletCeremonyReadyMessage = (
  value: SliceWalletProtocolValue
): SliceWalletCeremonyReadyMessage => {
  const input = record(value, "Ceremony ready message")
  assertKeys(input, ["type", "version"])
  if (input.type !== "slice-wallet:ceremony-ready" || input.version !== 1) {
    throw new Error("Ceremony ready message is invalid.")
  }
  return { type: "slice-wallet:ceremony-ready", version: 1 }
}

export const parseSliceWalletCeremonyConnectMessage = (
  value: SliceWalletProtocolValue
): SliceWalletCeremonyConnectMessage => {
  const input = record(value, "Ceremony connect message")
  assertKeys(input, ["nonce", "type", "version"], ["extensionRoute"])
  if (input.type !== "slice-wallet:ceremony-connect" || input.version !== 1) {
    throw new Error("Ceremony connect message is invalid.")
  }
  return {
    ...(input.extensionRoute === undefined
      ? {}
      : {
          extensionRoute: parseSliceWalletExtensionRoute(
            input.extensionRoute,
            "Ceremony extension route"
          )
        }),
    nonce: hexValue(input.nonce, "Ceremony nonce", 32),
    type: "slice-wallet:ceremony-connect",
    version: 1
  }
}

export const parseSliceWalletCeremonyRevealMessage = (
  value: SliceWalletProtocolValue
): SliceWalletCeremonyRevealMessage => {
  const input = record(value, "Ceremony reveal message")
  assertKeys(input, ["nonce", "type", "version"])
  if (input.type !== "slice-wallet:ceremony-reveal" || input.version !== 1) {
    throw new Error("Ceremony reveal message is invalid.")
  }
  return {
    nonce: hexValue(input.nonce, "Ceremony nonce", 32),
    type: "slice-wallet:ceremony-reveal",
    version: 1
  }
}

export const parseSliceWalletCeremonyLeaveWarningMessage = (
  value: SliceWalletProtocolValue
): SliceWalletCeremonyLeaveWarningMessage => {
  const input = record(value, "Ceremony leave warning")
  assertKeys(input, ["active", "nonce", "type", "version"])
  if (
    input.type !== "slice-wallet:ceremony-leave-warning" ||
    input.version !== 1 ||
    typeof input.active !== "boolean"
  ) {
    throw new Error("Ceremony leave warning is invalid.")
  }
  return {
    active: input.active,
    nonce: hexValue(input.nonce, "Ceremony nonce", 32),
    type: "slice-wallet:ceremony-leave-warning",
    version: 1
  }
}

/** A sheet's size: two positive, finite lengths in CSS pixels. */
const sheetBoundsValue = (
  value: SliceWalletProtocolValue,
  label: string
): SliceWalletSheetBounds => {
  const input = record(value, label)
  assertKeys(input, ["height", "width"])
  const length = (side: SliceWalletProtocolValue) => {
    if (
      typeof side !== "number" ||
      !Number.isFinite(side) ||
      side <= 0 ||
      side > 100_000
    )
      throw new Error(`${label} is invalid.`)
    return side
  }
  return { height: length(input.height), width: length(input.width) }
}

/** A wallet list message's or its Back's fields, under `type`. */
const parseWalletListMessage = <
  Type extends
    | SliceWalletCeremonyWalletListBackMessage["type"]
    | SliceWalletCeremonyWalletListMessage["type"]
>(
  value: SliceWalletProtocolValue,
  type: Type,
  label: string
) => {
  const input = record(value, label)
  assertKeys(input, ["bounds", "nonce", "type", "version"])
  if (input.type !== type || input.version !== 1)
    throw new Error(`${label} is invalid.`)
  return {
    bounds: sheetBoundsValue(input.bounds, `${label} bounds`),
    nonce: hexValue(input.nonce, "Ceremony nonce", 32),
    type,
    version: 1 as const
  }
}

export const parseSliceWalletCeremonyWalletListMessage = (
  value: SliceWalletProtocolValue
): SliceWalletCeremonyWalletListMessage =>
  parseWalletListMessage(
    value,
    "slice-wallet:ceremony-wallet-list",
    "Ceremony wallet list message"
  )

export const parseSliceWalletCeremonyWalletListBackMessage = (
  value: SliceWalletProtocolValue
): SliceWalletCeremonyWalletListBackMessage =>
  parseWalletListMessage(
    value,
    "slice-wallet:ceremony-wallet-list-back",
    "Ceremony wallet list Back"
  )

export const parseSliceWalletCeremonyActivateMessage = (
  value: SliceWalletProtocolValue
): SliceWalletCeremonyActivateMessage => {
  const input = record(value, "Ceremony activation")
  assertKeys(input, ["nonce", "type", "version"])
  if (input.type !== "slice-wallet:ceremony-activate" || input.version !== 1)
    throw new Error("Ceremony activation is invalid.")
  return {
    nonce: hexValue(input.nonce, "Ceremony nonce", 32),
    type: input.type,
    version: 1
  }
}

export const parseSliceWalletCeremonyActivatedMessage = (
  value: SliceWalletProtocolValue
): SliceWalletCeremonyActivatedMessage => {
  const input = record(value, "Ceremony activation acknowledgement")
  assertKeys(input, ["nonce", "type", "version"])
  if (input.type !== "slice-wallet:ceremony-activated" || input.version !== 1)
    throw new Error("Ceremony activation acknowledgement is invalid.")
  return {
    nonce: hexValue(input.nonce, "Ceremony nonce", 32),
    type: input.type,
    version: 1
  }
}

export const parseSliceWalletCeremonyResponse = (
  value: SliceWalletProtocolValue
): SliceWalletCeremonyResponse => {
  const input = record(value, "Ceremony response")
  if (input.type === "slice-wallet:ceremony-authorizations") {
    assertKeys(input, ["authorizations", "nonce", "type", "version"])
    if (
      input.version !== 1 ||
      !Array.isArray(input.authorizations) ||
      input.authorizations.length === 0
    ) {
      throw new Error("Ceremony batch response is invalid.")
    }
    return {
      authorizations: input.authorizations.map((authorization) =>
        parseSliceWalletPermissionAuthorization(authorization)
      ),
      nonce: hexValue(input.nonce, "Ceremony nonce", 32),
      type: "slice-wallet:ceremony-authorizations",
      version: 1
    }
  }
  if (input.type === "slice-wallet:ceremony-authorization") {
    assertKeys(input, ["authorization", "nonce", "type", "version"])
    if (input.version !== 1) throw new Error("Ceremony response is invalid.")
    return {
      authorization: parseSliceWalletPermissionAuthorization(
        input.authorization
      ),
      nonce: hexValue(input.nonce, "Ceremony nonce", 32),
      type: "slice-wallet:ceremony-authorization",
      version: 1
    }
  }
  if (input.type === "slice-wallet:popup-required") {
    assertKeys(input, ["nonce", "reason", "type", "version"])
    const reason = stringValue(input.reason, "Popup reason")
    if (input.version !== 1 || !popupRequiredReasons.has(reason)) {
      throw new Error("Ceremony popup response is invalid.")
    }
    return {
      nonce: hexValue(input.nonce, "Ceremony nonce", 32),
      reason: reason as Extract<
        SliceWalletCeremonyResponse,
        { type: "slice-wallet:popup-required" }
      >["reason"],
      type: "slice-wallet:popup-required",
      version: 1
    }
  }
  assertKeys(input, ["code", "message", "nonce", "type", "version"])
  if (
    input.type !== "slice-wallet:ceremony-error" ||
    input.version !== 1 ||
    (input.code !== "authorization_failed" &&
      input.code !== "bridge_unavailable" &&
      input.code !== "connected_wallet_requested" &&
      input.code !== "invalid_request" &&
      input.code !== "sign_out_requested" &&
      input.code !== "user_rejected" &&
      input.code !== "wallet_selection_requested")
  ) {
    throw new Error("Ceremony error response is invalid.")
  }
  return {
    code: input.code,
    message: stringValue(input.message, "Ceremony error message"),
    nonce: hexValue(input.nonce, "Ceremony nonce", 32),
    type: "slice-wallet:ceremony-error",
    version: 1
  }
}

export const parseSliceWalletCeremonyAccountMessage = (
  value: SliceWalletProtocolValue
): SliceWalletCeremonyAccountMessage => {
  const input = record(value, "Ceremony account response")
  // The account and what builds it from the public registry record, and its
  // name: nothing else about the user (its recovery among others) is part
  // of a connection.
  assertKeys(
    input,
    [
      "account",
      "accountIndex",
      "credentialIdHash",
      "name",
      "nonce",
      "type",
      "version"
    ],
    ["extension"]
  )
  if (input.type !== "slice-wallet:ceremony-account" || input.version !== 1) {
    throw new Error("Ceremony account response is invalid.")
  }
  return {
    account: addressValue(input.account, "Wallet account"),
    accountIndex: assertSliceWalletAccountIndex(
      integerValue(input.accountIndex, "Wallet account index")
    ),
    credentialIdHash: hexValue(
      input.credentialIdHash,
      "Credential id hash",
      32
    ),
    name: accountNameValue(input.name, "Account name"),
    nonce: hexValue(input.nonce, "Ceremony nonce", 32),
    ...(input.extension === undefined ? {} : { extension: input.extension }),
    type: "slice-wallet:ceremony-account",
    version: 1
  }
}

export const parseSliceWalletCeremonyAccountResponse = (
  value: SliceWalletProtocolValue
): SliceWalletCeremonyAccountResponse => {
  const input = record(value, "Ceremony account response")
  if (input.type === "slice-wallet:ceremony-account") {
    return parseSliceWalletCeremonyAccountMessage(value)
  }
  const response = parseSliceWalletCeremonyResponse(value)
  if (
    response.type !== "slice-wallet:ceremony-error" &&
    response.type !== "slice-wallet:popup-required"
  ) {
    throw new Error("Ceremony account response is invalid.")
  }
  return response
}

const parseSliceWalletExtensionRoute = (
  value: SliceWalletProtocolValue,
  label: string
) => {
  const route = record(value, label)
  assertKeys(route, ["channel", "id", "origin", "version"])
  let routeOrigin: string
  try {
    routeOrigin = originValue(route.origin, `${label} origin`)
  } catch {
    throw new Error(`${label} is invalid.`)
  }
  const routeUrl = new URL(routeOrigin)
  const loopback =
    routeUrl.protocol === "http:" &&
    (routeUrl.hostname === "localhost" || routeUrl.hostname === "127.0.0.1")
  if (
    route.channel !== "chromium-extension" ||
    route.version !== 1 ||
    (routeUrl.protocol !== "https:" && !loopback) ||
    typeof route.id !== "string" ||
    route.id.length === 0 ||
    route.id.length > 128 ||
    !/^[A-Za-z0-9._:-]+$/.test(route.id)
  ) {
    throw new Error(`${label} is invalid.`)
  }
  return {
    channel: "chromium-extension" as const,
    id: route.id,
    origin: routeOrigin,
    version: 1 as const
  }
}

/**
 * The typed data an application asked to sign, for the checks made on its
 * values. Text that isn't JSON has none to check: the review that parses it
 * refuses it.
 */
const parseApplicationTypedData = (
  typedDataJson: string
): SliceWalletProtocolValue => {
  try {
    return JSON.parse(typedDataJson) as SliceWalletProtocolValue
  } catch {
    return null
  }
}

export const parseSliceWalletCeremonyRootSignRequest = (
  value: SliceWalletProtocolValue
): SliceWalletCeremonyRootSignRequest => {
  const input = record(value, "Root signature request")
  assertKeys(
    input,
    ["account", "chainId", "nonce", "request", "type", "version"],
    ["extensionRoute", "grantRevocationProofs", "managementOffer", "surface"]
  )
  if (input.type !== "slice-wallet:root-sign-request" || input.version !== 1) {
    throw new Error("Root signature request is invalid.")
  }
  const managementOffer = (() => {
    if (input.managementOffer === undefined) return undefined
    const offer = record(input.managementOffer, "Root management offer")
    assertKeys(offer, ["permissionId"])
    return {
      permissionId: hexValue(offer.permissionId, "Offered permission id", 4)
    }
  })()
  const grantRevocationProofs = (() => {
    if (input.grantRevocationProofs === undefined) return undefined
    if (
      !Array.isArray(input.grantRevocationProofs) ||
      input.grantRevocationProofs.length === 0 ||
      input.grantRevocationProofs.length > 16
    )
      throw new Error("Root grant revocation proofs are invalid.")
    return input.grantRevocationProofs.map((value) => {
      const proof = record(value, "Root grant revocation proof")
      assertKeys(proof, ["permissionId", "signature"])
      return {
        permissionId: hexValue(proof.permissionId, "Revoked permission id", 4),
        signature: hexValue(proof.signature, "Grant revocation proof", 64)
      }
    })
  })()
  const extensionRoute = (() => {
    if (input.extensionRoute === undefined) return undefined
    return parseSliceWalletExtensionRoute(
      input.extensionRoute,
      "Root extension route"
    )
  })()
  const surface = (() => {
    if (input.surface === undefined) return undefined
    if (input.surface !== "checkout_frame") {
      throw new Error("Root signature surface is invalid.")
    }
    return input.surface
  })()
  const request = record(input.request, "Root signature payload")
  if (
    request.purpose !== "user_operation" &&
    grantRevocationProofs !== undefined
  )
    throw new Error("Only an operation carries grant revocation proofs.")
  // A store-management key is offered beside an app's own operation only:
  // never a checkout's.
  if (
    managementOffer !== undefined &&
    (request.purpose !== "user_operation" || surface !== undefined)
  )
    throw new Error("Only an app's operation carries a management offer.")
  if (request.purpose === "typed_data") {
    assertKeys(request, ["purpose", "source", "typedData"])
    const source = record(request.source, "Root typed-data source")
    let parsedSource: NonNullable<
      Extract<
        SliceWalletRootSignatureRequest,
        { purpose: "typed_data" }
      >["source"]
    >
    if (source.purpose === "application_typed_data") {
      assertKeys(source, ["purpose", "typedDataJson"])
      const typedDataJson = stringValue(
        source.typedDataJson,
        "Application typed data"
      )
      if (typedDataJson.length === 0 || typedDataJson.length > 100_000) {
        throw new Error("Application typed data has an invalid length.")
      }
      if (!isWholeByteTypedData(parseApplicationTypedData(typedDataJson))) {
        throw new Error(
          "Application typed data bytes must have an even number of hex digits."
        )
      }
      parsedSource = { purpose: "application_typed_data", typedDataJson }
    } else {
      assertKeys(source, ["message", "messageFormat", "purpose"])
      if (
        source.purpose !== "message" ||
        (source.messageFormat !== "hex" && source.messageFormat !== "text")
      ) {
        throw new Error("Root typed-data source is invalid.")
      }
      const sourceMessage = stringValue(source.message, "Root source message")
      if (source.messageFormat === "hex") {
        hexValue(sourceMessage, "Root source message")
      }
      parsedSource = {
        message: sourceMessage,
        messageFormat: source.messageFormat,
        purpose: "message"
      }
    }
    const typedData = record(request.typedData, "Root typed data")
    assertKeys(typedData, ["domain", "message", "primaryType", "types"])
    const primaryType = stringValue(
      typedData.primaryType,
      "Root typed-data primary type"
    )
    const domain = record(typedData.domain, "Root typed-data domain")
    assertKeys(
      domain,
      [],
      ["chainId", "name", "salt", "verifyingContract", "version"]
    )
    const message = record(typedData.message, "Root typed-data message")
    const types = record(typedData.types, "Root typed-data types")
    const parsedTypes: SliceWalletKernelTypedData["types"] = Object.fromEntries(
      Object.entries(types).map(([name, fields]) => {
        if (!Array.isArray(fields) || fields.length === 0) {
          throw new Error("Root typed-data fields are invalid.")
        }
        return [
          name,
          fields.map((field) => {
            const parsed = record(field, "Root typed-data field")
            assertKeys(parsed, ["name", "type"])
            return {
              name: stringValue(parsed.name, "Root typed-data field name"),
              type: stringValue(parsed.type, "Root typed-data field type")
            }
          })
        ]
      })
    )
    if (parsedTypes[primaryType] === undefined) {
      throw new Error("Root typed-data primary type is undefined.")
    }
    if (!isWholeByteTypedData({ message, primaryType, types })) {
      throw new Error(
        "Root typed-data bytes must have an even number of hex digits."
      )
    }
    const parsedDomain: SliceWalletKernelTypedData["domain"] = {
      ...(domain.chainId === undefined
        ? {}
        : { chainId: integerValue(domain.chainId, "Typed-data chain id") }),
      ...(domain.name === undefined
        ? {}
        : { name: stringValue(domain.name, "Typed-data domain name") }),
      ...(domain.salt === undefined
        ? {}
        : { salt: hexValue(domain.salt, "Typed-data domain salt", 32) }),
      ...(domain.verifyingContract === undefined
        ? {}
        : {
            verifyingContract: addressValue(
              domain.verifyingContract,
              "Typed-data verifying contract"
            )
          }),
      ...(domain.version === undefined
        ? {}
        : {
            version: stringValue(domain.version, "Typed-data domain version")
          })
    }
    return {
      account: addressValue(input.account, "Root account"),
      chainId: integerValue(input.chainId, "Root chain id"),
      ...(extensionRoute === undefined ? {} : { extensionRoute }),
      nonce: hexValue(input.nonce, "Ceremony nonce", 32),
      request: {
        purpose: "typed_data",
        source: parsedSource,
        typedData: {
          domain: parsedDomain,
          message,
          primaryType,
          types: parsedTypes
        }
      },
      ...(surface === undefined ? {} : { surface }),
      type: "slice-wallet:root-sign-request",
      version: 1
    }
  }
  assertKeys(request, ["purpose", "userOperation"])
  if (request.purpose !== "user_operation") {
    throw new Error("Root signature purpose is unsupported.")
  }
  return {
    account: addressValue(input.account, "Root account"),
    chainId: integerValue(input.chainId, "Root chain id"),
    ...(extensionRoute === undefined ? {} : { extensionRoute }),
    ...(grantRevocationProofs === undefined ? {} : { grantRevocationProofs }),
    ...(managementOffer === undefined ? {} : { managementOffer }),
    nonce: hexValue(input.nonce, "Ceremony nonce", 32),
    request: {
      purpose: "user_operation",
      userOperation: userOperationValue(request.userOperation)
    },
    ...(surface === undefined ? {} : { surface }),
    type: "slice-wallet:root-sign-request",
    version: 1
  }
}

export const parseSliceWalletCeremonyRootResponse = (
  value: SliceWalletProtocolValue
): SliceWalletCeremonyRootResponse => {
  const input = record(value, "Root signature response")
  if (input.type === "slice-wallet:root-signature") {
    assertKeys(input, ["hash", "nonce", "signature", "type", "version"])
    if (input.version !== 1)
      throw new Error("Root signature response is invalid.")
    return {
      hash: hexValue(input.hash, "Root signature hash", 32),
      nonce: hexValue(input.nonce, "Ceremony nonce", 32),
      signature: hexValue(input.signature, "Root signature"),
      type: "slice-wallet:root-signature",
      version: 1
    }
  }
  const response = parseSliceWalletCeremonyResponse(value)
  if (
    response.type !== "slice-wallet:ceremony-error" &&
    response.type !== "slice-wallet:popup-required"
  ) {
    throw new Error("Root signature response is invalid.")
  }
  return response
}

export const parseSliceWalletBridgeRecord = (
  value: SliceWalletProtocolValue,
  challenge: SliceWalletBridgeChallenge
): SliceWalletBridgeRecord => {
  const input = record(value, "Signer bridge record")
  assertKeys(input, ["nonce", "origin", "session", "type", "version"])
  if (
    input.type !== "slice-wallet:bridge-record" ||
    input.version !== 1 ||
    input.nonce !== challenge.nonce
  ) {
    throw new Error("Signer bridge record is invalid.")
  }
  const session = parseSliceWalletFrameSession(input.session)
  if (
    session.account.toLowerCase() !== challenge.account.toLowerCase() ||
    session.chainId !== challenge.chainId ||
    session.grantKind !== challenge.grantKind
  ) {
    throw new Error("Signer bridge record does not match the ceremony request.")
  }
  return {
    nonce: challenge.nonce,
    origin: originValue(input.origin, "Signer application origin"),
    session,
    type: "slice-wallet:bridge-record",
    version: 1
  }
}

/**
 * The frame's answer to a review's new end for its key
 * (`slice-wallet:bridge-set-end`): the key's record under that end, as
 * `parseSliceWalletBridgeRecord` reads it, or the frame's error.
 */
export const parseSliceWalletBridgeEndResponse = (
  value: SliceWalletProtocolValue,
  challenge: SliceWalletBridgeChallenge
): SliceWalletBridgeEndResponse => {
  const input = record(value, "Signer end response")
  if (input.type === "slice-wallet:bridge-record")
    return parseSliceWalletBridgeRecord(value, challenge)
  assertKeys(input, ["error", "type", "version"])
  if (input.type !== "slice-wallet:bridge-error" || input.version !== 1) {
    throw new Error("Signer end error is invalid.")
  }
  return {
    error: stringValue(input.error, "Signer end error"),
    type: "slice-wallet:bridge-error",
    version: 1
  }
}

export const parseSliceWalletBridgeGrantProofResponse = (
  value: SliceWalletProtocolValue
): SliceWalletBridgeGrantProofResponse => {
  const input = record(value, "Signer grant-proof response")
  if (input.type === "slice-wallet:bridge-grant-proof") {
    assertKeys(input, ["signature", "type", "version"])
    if (input.version !== 1) throw new Error("Signer grant proof is invalid.")
    return {
      signature: hexValue(input.signature, "Signer grant proof", 64),
      type: "slice-wallet:bridge-grant-proof",
      version: 1
    }
  }
  assertKeys(input, ["error", "type", "version"])
  if (input.type !== "slice-wallet:bridge-error" || input.version !== 1) {
    throw new Error("Signer grant-proof error is invalid.")
  }
  return {
    error: stringValue(input.error, "Signer grant-proof error"),
    type: "slice-wallet:bridge-error",
    version: 1
  }
}

export const parseSliceWalletBridgeRegistrationProofResponse = (
  value: SliceWalletProtocolValue
): SliceWalletBridgeRegistrationProofResponse => {
  const input = record(value, "Signer registration-proof response")
  if (input.type === "slice-wallet:bridge-registration-proof") {
    assertKeys(input, ["signature", "type", "version"])
    if (input.version !== 1) {
      throw new Error("Signer registration proof is invalid.")
    }
    return {
      signature: hexValue(input.signature, "Signer registration proof", 64),
      type: "slice-wallet:bridge-registration-proof",
      version: 1
    }
  }
  assertKeys(input, ["error", "type", "version"])
  if (input.type !== "slice-wallet:bridge-error" || input.version !== 1) {
    throw new Error("Signer registration-proof error is invalid.")
  }
  return {
    error: stringValue(input.error, "Signer registration-proof error"),
    type: "slice-wallet:bridge-error",
    version: 1
  }
}

/** The frame's answer to `getCheckoutKey`: the key's session and API row, or null. */
export const parseSliceWalletFrameCheckoutKey = (
  value: SliceWalletProtocolValue
): SliceWalletFrameCheckoutKey | null => {
  if (value === null) return null
  const input = record(value, "Checkout key")
  assertKeys(input, ["session", "walletPermissionId"], ["install", "replaces"])
  const session = parseSliceWalletFrameSession(input.session)
  if (session.grantKind !== "checkout" || session.checkout === undefined)
    throw new Error("The frame's checkout key is invalid.")
  const install =
    input.install === undefined ? undefined : record(input.install, "Install")
  if (install !== undefined)
    assertKeys(install, ["userOperationHash"], ["replaced"])
  const replaced =
    install?.replaced === undefined
      ? undefined
      : Array.isArray(install.replaced)
        ? install.replaced.map((hash) =>
            hexValue(hash, "Replaced install operation hash", 32)
          )
        : (() => {
            throw new Error("Replaced install operations are invalid.")
          })()
  const replaces =
    input.replaces === undefined
      ? undefined
      : record(input.replaces, "Renewed key")
  if (replaces !== undefined)
    assertKeys(replaces, ["signerId", "walletPermissionId"])
  return {
    ...(install === undefined
      ? {}
      : {
          install: {
            ...(replaced === undefined ? {} : { replaced }),
            userOperationHash: hexValue(
              install.userOperationHash,
              "Install operation hash"
            )
          }
        }),
    ...(replaces === undefined
      ? {}
      : {
          replaces: {
            signerId: addressValue(replaces.signerId, "Renewed key signer"),
            walletPermissionId: stringValue(
              replaces.walletPermissionId,
              "Renewed key's wallet permission id"
            )
          }
        }),
    session,
    walletPermissionId: stringValue(
      input.walletPermissionId,
      "Wallet permission id"
    )
  }
}
