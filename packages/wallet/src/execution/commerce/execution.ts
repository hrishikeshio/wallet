import { getSliceServiceOrigin } from "@slicekit/wallet/service-origins"
import { type Address, type Hex, hexToBytes, isAddress, isHex } from "viem"
import type { SliceUserOperationPolicyFetch } from "../../protocol/execution"
import {
  parseSliceWalletExecutionSessionDescriptor,
  type SliceWalletExecutionSessionDescriptor,
  walletExecutionPermissionExecutionScope,
  walletExecutionPermissionStoreManagementScope
} from "../../protocol/execution"
import {
  getSliceWalletCheckoutGrantTermsHash,
  parseSliceWalletCheckoutLimits,
  parseSliceWalletCheckoutTermsHash,
  parseSliceWalletCheckoutTermsSalt,
  parseSliceWalletCheckoutTermsVersion
} from "../../protocol/execution/checkoutLimits"
import type {
  SliceWalletCheckoutPaymentAuthorization,
  SliceWalletPermissionAuthorization
} from "../../protocol/index"
import { serializeWalletPolicyDescriptor } from "../../protocol/policy"
import type {
  CreateSliceWalletCheckoutExecutionClientParameters,
  SliceWalletCheckoutExecutionClient,
  SliceWalletCheckoutExecutionGrantRegistration,
  SliceWalletCheckoutExecutionPermissionState,
  SliceWalletManagementExecutionClient,
  SliceWalletManagementExecutionGrantRegistration
} from "../../types/commerce"
import type { SliceWalletCheckoutCoSignerClient } from "../../types/permission"

const sliceApiV1Endpoint = (path: string) =>
  new URL(path.replace(/^\/+/, ""), `${getSliceServiceOrigin("api")}/v1/`)

export class SliceWalletExecutionRequestError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string
  ) {
    super(message)
    this.name = "SliceWalletExecutionRequestError"
  }
}

/**
 * A grant's registration. One the account installed itself
 * (`installedByAccount`: it names its install operation) is sent again once,
 * two seconds later, where the API can't see the install yet
 * (`permission_not_installed`) or couldn't read the chain
 * (`verification_unavailable`): that form spends its nonce only once the
 * chain shows the permission, so the same request stands.
 */
const postExecutionGrant = async (
  fetchImpl: SliceUserOperationPolicyFetch,
  installedByAccount: boolean,
  url: URL | string,
  init: RequestInit
) => {
  const response = await fetchImpl(url, init)
  if (
    !installedByAccount ||
    (response.status !== 409 && response.status !== 503)
  )
    return response
  const code = await (
    response.clone().json() as Promise<{ error?: string } | null>
  ).then(
    (body) => body?.error,
    () => undefined
  )
  if (
    code !== "permission_not_installed" &&
    code !== "verification_unavailable"
  )
    return response
  await new Promise((resolve) => setTimeout(resolve, 2_000))
  return fetchImpl(url, init)
}

/**
 * A grant's authorization besides a root-signed operation: the root's enable
 * approval, or the account's own operation that installed the permission.
 */
const getGrantAuthorization = ({
  enableNonce,
  enableSignature,
  installUserOperationHash
}: SliceWalletPermissionAuthorization) =>
  installUserOperationHash === undefined
    ? { enableNonce, enableSignature }
    : { enableNonce, installUserOperationHash }

const readJson = async <Result>(response: Response): Promise<Result> => {
  if (!response.ok) {
    const text = await response.text()
    let code = "request_failed"
    try {
      const body = JSON.parse(text) as { error?: string }
      if (typeof body.error === "string") code = body.error
    } catch {}
    throw new SliceWalletExecutionRequestError(response.status, code, text)
  }
  return (await response.json()) as Result
}

const isBytes32 = (value: string): value is Hex =>
  isHex(value, { strict: true }) && hexToBytes(value).length === 32

type CoSignChallengeWire = {
  challenge: string
  challengeExpiresAt: number
  challengeIssuedAt: number
  validUntil: number
  windowEndExclusive: number
  windowId: string
  windowStart: number
}

const parseChallenge = (body: CoSignChallengeWire) => {
  const now = Math.floor(Date.now() / 1000)
  if (
    !isBytes32(body.challenge) ||
    !Number.isSafeInteger(body.challengeExpiresAt) ||
    !Number.isSafeInteger(body.challengeIssuedAt) ||
    !Number.isSafeInteger(body.validUntil) ||
    !Number.isSafeInteger(body.windowEndExclusive) ||
    !Number.isSafeInteger(body.windowStart) ||
    typeof body.windowId !== "string" ||
    body.windowId.length === 0 ||
    body.challengeIssuedAt > now ||
    body.challengeExpiresAt <= now ||
    body.challengeExpiresAt > body.challengeIssuedAt + 120 ||
    body.validUntil <= now ||
    body.validUntil > body.challengeExpiresAt ||
    body.windowStart > body.challengeIssuedAt ||
    body.windowEndExclusive <= body.challengeIssuedAt
  ) {
    throw new Error("Slice wallet execution challenge is invalid.")
  }
  return {
    challenge: body.challenge,
    challengeExpiresAt: body.challengeExpiresAt,
    challengeIssuedAt: body.challengeIssuedAt,
    validUntil: body.validUntil,
    windowEndExclusive: body.windowEndExclusive,
    windowId: body.windowId,
    windowStart: body.windowStart
  }
}

const parseSessionChallenge = (body: {
  challenge: string
  expiresAt: number
}) => {
  if (
    !isBytes32(body.challenge) ||
    !Number.isSafeInteger(body.expiresAt) ||
    body.expiresAt <= Math.floor(Date.now() / 1000)
  ) {
    throw new Error("Slice wallet execution challenge is invalid.")
  }
  return { challenge: body.challenge, expiresAt: body.expiresAt }
}

const assertCheckoutAuthorization = (
  authorization:
    | SliceWalletPermissionAuthorization
    | SliceWalletCheckoutPaymentAuthorization
) => {
  const { executionGrant, session } = authorization
  if (
    session.grantKind !== "checkout" ||
    session.checkout === undefined ||
    executionGrant === undefined ||
    // A browser's key commits to the account's terms, new or held.
    ("rootUserOperation" in authorization &&
      getSliceWalletCheckoutGrantTermsHash(session.checkout) === null) ||
    executionGrant.scopes.length !== 1 ||
    executionGrant.scopes[0] !== walletExecutionPermissionExecutionScope
  ) {
    throw new Error("Slice checkout authorization is incomplete.")
  }
  return { executionGrant, session }
}

const assertManagementAuthorization = (
  authorization: SliceWalletPermissionAuthorization
) => {
  const { executionGrant, session } = authorization
  if (
    session.grantKind !== "management" ||
    session.checkout !== undefined ||
    executionGrant === undefined ||
    executionGrant.scopes.length !== 1 ||
    executionGrant.scopes[0] !== walletExecutionPermissionStoreManagementScope
  ) {
    throw new Error("Slice management authorization is incomplete.")
  }
  return { executionGrant, session }
}

const parseRegistration = (
  value: SliceWalletCheckoutExecutionGrantRegistration
) => {
  if (value.limits !== undefined) parseSliceWalletCheckoutLimits(value.limits)
  if (value.termsVersion !== undefined)
    parseSliceWalletCheckoutTermsVersion(value.termsVersion)
  if (value.termsSalt !== undefined)
    parseSliceWalletCheckoutTermsSalt(value.termsSalt)
  if (value.termsHash !== undefined)
    parseSliceWalletCheckoutTermsHash(value.termsHash)
  if (
    (value.allowanceUsdMicros !== undefined &&
      (typeof value.allowanceUsdMicros !== "string" ||
        !/^\d+$/.test(value.allowanceUsdMicros))) ||
    !isAddress(value.coSignerAddress) ||
    typeof value.walletPermissionId !== "string" ||
    value.walletPermissionId.length === 0 ||
    typeof value.expiresAt !== "string" ||
    Number.isNaN(new Date(value.expiresAt).getTime()) ||
    !isHex(value.permissionId, { strict: true }) ||
    hexToBytes(value.permissionId).length !== 4 ||
    !isAddress(value.signerAddress) ||
    !isValidRegistrationLifecycle(value)
  ) {
    throw new Error("Slice checkout grant response is invalid.")
  }
  return value
}

const isValidRegistrationLifecycle = (value: {
  previousSessions: readonly SliceWalletExecutionSessionDescriptor[]
  requiresFinalization: boolean
}) => {
  if (
    typeof value.requiresFinalization !== "boolean" ||
    !Array.isArray(value.previousSessions)
  ) {
    return false
  }
  value.previousSessions.forEach(parseSliceWalletExecutionSessionDescriptor)
  return true
}

const validateWireDescriptor = (
  descriptor: SliceWalletExecutionSessionDescriptor
) => {
  parseSliceWalletExecutionSessionDescriptor(descriptor)
  return descriptor
}

const stringifyUserOperation = (value: object) =>
  JSON.stringify(value, (_key, field) =>
    typeof field === "bigint" ? `0x${field.toString(16)}` : field
  )

export const createSliceWalletCheckoutExecutionClient = ({
  fetch: fetchImpl = fetch
}: CreateSliceWalletCheckoutExecutionClientParameters = {}): SliceWalletCheckoutExecutionClient => {
  const endpoint = sliceApiV1Endpoint

  const createChallenge: SliceWalletCheckoutCoSignerClient["createChallenge"] =
    async (walletPermissionId) => {
      const body = await readJson<CoSignChallengeWire>(
        await fetchImpl(
          endpoint(
            `/wallet-permissions/execution/p256/${encodeURIComponent(walletPermissionId)}/co-sign/challenge`
          ),
          { method: "POST" }
        )
      )
      return parseChallenge(body)
    }

  const coSign: SliceWalletCheckoutCoSignerClient["coSign"] = async (input) => {
    const body = await readJson<{
      coSignature: string
      proposalHash: string
      remainingUsdMicros: string
      userOperationHash: string
      validUntil: number
    }>(
      await fetchImpl(
        endpoint(
          `/wallet-permissions/execution/p256/${encodeURIComponent(input.walletPermissionId)}/co-sign`
        ),
        {
          body: stringifyUserOperation({
            challenge: input.challenge,
            challengeExpiresAt: input.challengeExpiresAt,
            challengeIssuedAt: input.challengeIssuedAt,
            proofSignature: input.proofSignature,
            validUntil: input.validUntil,
            windowEndExclusive: input.windowEndExclusive,
            windowId: input.windowId,
            windowStart: input.windowStart,
            userOperation: input.userOperation
          }),
          headers: { "content-type": "application/json" },
          method: "POST"
        }
      )
    )
    if (
      !isHex(body.coSignature, { strict: true }) ||
      !isBytes32(body.proposalHash) ||
      !/^\d+$/.test(body.remainingUsdMicros) ||
      !isBytes32(body.userOperationHash) ||
      !Number.isSafeInteger(body.validUntil) ||
      body.validUntil !== input.validUntil
    ) {
      throw new Error("Slice checkout co-sign response is invalid.")
    }
    return {
      coSignature: body.coSignature,
      proposalHash: body.proposalHash,
      remainingUsdMicros: body.remainingUsdMicros,
      userOperationHash: body.userOperationHash,
      validUntil: body.validUntil
    }
  }

  return {
    coSign,
    createChallenge,
    createSessionChallenge: async (walletPermissionId) =>
      parseSessionChallenge(
        await readJson<{ challenge: string; expiresAt: number }>(
          await fetchImpl(
            endpoint(
              `/wallet-permissions/execution/p256/${encodeURIComponent(walletPermissionId)}/session/challenge`
            ),
            { method: "POST" }
          )
        )
      ),
    fetchWalletPermission: async (proof) =>
      readJson<SliceWalletCheckoutExecutionPermissionState>(
        await fetchImpl(
          endpoint(
            `/wallet-permissions/execution/p256/${encodeURIComponent(proof.walletPermissionId)}/session`
          ),
          {
            body: JSON.stringify({
              action: "status",
              challenge: proof.challenge,
              expiresAt: proof.expiresAt,
              proofSignature: proof.proofSignature
            }),
            headers: { "content-type": "application/json" },
            method: "POST"
          }
        )
      ),
    fetchPredecessorDescriptors: async (proof) =>
      readJson<{
        previousSessions: readonly SliceWalletExecutionSessionDescriptor[]
      }>(
        await fetchImpl(
          endpoint(
            `/wallet-permissions/execution/p256/${encodeURIComponent(proof.walletPermissionId)}/session`
          ),
          {
            body: JSON.stringify({
              action: "predecessor_descriptors",
              challenge: proof.challenge,
              expiresAt: proof.expiresAt,
              proofSignature: proof.proofSignature
            }),
            headers: { "content-type": "application/json" },
            method: "POST"
          }
        )
      ).then((body) => ({
        previousSessions: body.previousSessions.map(validateWireDescriptor)
      })),
    finalizeReplacement: async (proof) =>
      readJson<{ finalized: true }>(
        await fetchImpl(
          endpoint(
            `/wallet-permissions/execution/p256/${encodeURIComponent(proof.walletPermissionId)}/session`
          ),
          {
            body: JSON.stringify({
              action: "finalize_replacement",
              challenge: proof.challenge,
              ...(proof.expectedDisableCallHash === undefined
                ? {}
                : {
                    expectedDisableCallHash: proof.expectedDisableCallHash
                  }),
              expiresAt: proof.expiresAt,
              proofSignature: proof.proofSignature,
              ...(proof.userOperationHash === undefined
                ? {}
                : { userOperationHash: proof.userOperationHash })
            }),
            headers: { "content-type": "application/json" },
            method: "POST"
          }
        )
      ),
    getConfiguration: async (chainId) => {
      const url = endpoint("/wallet-permissions/execution/p256/configuration")
      url.searchParams.set("chainId", String(chainId))
      const configuration = await readJson<{ coSignerAddress: Address }>(
        await fetchImpl(url)
      )
      if (!isAddress(configuration.coSignerAddress)) {
        throw new Error("Slice checkout execution configuration is invalid.")
      }
      return configuration
    },
    createGrantChallenge: async (appOrigin) => {
      const body = await readJson<{ nonce: string; expiresAt: string }>(
        await fetchImpl(endpoint("/wallet-permissions/nonce"), {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ appOrigin })
        })
      )
      const expiresAt = Math.floor(Date.parse(body.expiresAt) / 1_000)
      if (
        !isBytes32(body.nonce) ||
        !Number.isSafeInteger(expiresAt) ||
        expiresAt <= Math.floor(Date.now() / 1_000)
      )
        throw new Error("Wallet grant challenge is invalid.")
      return { nonce: body.nonce }
    },
    registerAuthorization: async (
      authorization:
        | SliceWalletPermissionAuthorization
        | SliceWalletCheckoutPaymentAuthorization
    ) => {
      const { executionGrant, session } =
        assertCheckoutAuthorization(authorization)
      const checkout = session.checkout
      if (checkout === undefined) {
        throw new Error("Slice checkout authorization is incomplete.")
      }
      const response =
        await readJson<SliceWalletCheckoutExecutionGrantRegistration>(
          await postExecutionGrant(
            fetchImpl,
            !("rootUserOperation" in authorization) &&
              authorization.installUserOperationHash !== undefined,
            endpoint("/wallet-permissions/execution/p256/grant"),
            {
              body: stringifyUserOperation({
                accountAddress: session.account,
                accountIndex: authorization.accountIndex,
                ...(authorization.accountFactory === undefined
                  ? {}
                  : { accountFactory: authorization.accountFactory }),
                ...(authorization.accountFactoryData === undefined
                  ? {}
                  : { accountFactoryData: authorization.accountFactoryData }),
                ...(checkout.allowanceUsdMicros === undefined
                  ? {}
                  : { allowanceUsdMicros: checkout.allowanceUsdMicros }),
                ...(checkout.limits === undefined
                  ? {}
                  : { limits: checkout.limits }),
                ...(checkout.termsVersion === undefined
                  ? {}
                  : { termsVersion: checkout.termsVersion }),
                ...(checkout.termsSalt === undefined
                  ? {}
                  : { termsSalt: checkout.termsSalt }),
                ...(checkout.termsHash === undefined
                  ? {}
                  : { termsHash: checkout.termsHash }),
                appOrigin: authorization.appOrigin,
                chainId: session.chainId,
                coSignerAddress: checkout.coSignerAddress,
                ...(authorization.deviceLabel === undefined
                  ? {}
                  : { deviceLabel: authorization.deviceLabel }),
                expiresAt: new Date(session.expiresAt * 1_000).toISOString(),
                grantKind: "checkout",
                nonce: executionGrant.nonce,
                permissionId: session.permissionId,
                policy: serializeWalletPolicyDescriptor(session.policy),
                publicKey: session.publicKey,
                rootCredentialIdHash:
                  authorization.rootCredential.credentialIdHash,
                rootPublicKey: authorization.rootCredential.publicKey,
                ...("rootUserOperation" in authorization
                  ? {
                      enableNonce: "0",
                      rootUserOperation: authorization.rootUserOperation
                    }
                  : getGrantAuthorization(authorization)),
                signerId: session.signerId,
                signerProof: executionGrant.signerProof,
                signerScheme: "p256"
              }),
              headers: { "content-type": "application/json" },
              method: "POST"
            }
          )
        )
      const registration = parseRegistration(response)
      if (
        registration.allowanceUsdMicros !== checkout.allowanceUsdMicros ||
        registration.limits?.dailyUsdMicros !==
          checkout.limits?.dailyUsdMicros ||
        registration.limits?.monthlyUsdMicros !==
          checkout.limits?.monthlyUsdMicros ||
        registration.termsVersion !== checkout.termsVersion ||
        registration.termsSalt !== checkout.termsSalt ||
        registration.termsHash !== checkout.termsHash ||
        registration.coSignerAddress.toLowerCase() !==
          checkout.coSignerAddress.toLowerCase() ||
        registration.permissionId.toLowerCase() !==
          session.permissionId.toLowerCase() ||
        registration.signerAddress.toLowerCase() !==
          session.signerId.toLowerCase()
      ) {
        throw new Error(
          "Slice checkout grant response does not match its request."
        )
      }
      return registration
    },
    revokeWalletPermission: async (proof) =>
      readJson<{ revoked: true }>(
        await fetchImpl(
          endpoint(
            `/wallet-permissions/execution/p256/${encodeURIComponent(proof.walletPermissionId)}/session`
          ),
          {
            body: JSON.stringify({
              action: "revoke",
              challenge: proof.challenge,
              expectedDisableCallHash: proof.expectedDisableCallHash,
              expiresAt: proof.expiresAt,
              proofSignature: proof.proofSignature,
              userOperationHash: proof.userOperationHash
            }),
            headers: { "content-type": "application/json" },
            method: "POST"
          }
        )
      )
  }
}

export const createSliceWalletManagementExecutionClient = ({
  fetch: fetchImpl = fetch
}: CreateSliceWalletCheckoutExecutionClientParameters = {}): SliceWalletManagementExecutionClient => ({
  createSessionChallenge: async (walletPermissionId) =>
    parseSessionChallenge(
      await readJson<{ challenge: string; expiresAt: number }>(
        await fetchImpl(
          sliceApiV1Endpoint(
            `/wallet-permissions/execution/p256/${encodeURIComponent(walletPermissionId)}/session/challenge`
          ),
          { method: "POST" }
        )
      )
    ),
  fetchPredecessorDescriptors: async (proof) =>
    readJson<{
      previousSessions: readonly SliceWalletExecutionSessionDescriptor[]
    }>(
      await fetchImpl(
        sliceApiV1Endpoint(
          `/wallet-permissions/execution/p256/${encodeURIComponent(proof.walletPermissionId)}/session`
        ),
        {
          body: JSON.stringify({
            action: "predecessor_descriptors",
            challenge: proof.challenge,
            expiresAt: proof.expiresAt,
            proofSignature: proof.proofSignature
          }),
          headers: { "content-type": "application/json" },
          method: "POST"
        }
      )
    ).then((body) => ({
      previousSessions: body.previousSessions.map(validateWireDescriptor)
    })),
  finalizeReplacement: async (proof) =>
    readJson<{ finalized: true }>(
      await fetchImpl(
        sliceApiV1Endpoint(
          `/wallet-permissions/execution/p256/${encodeURIComponent(proof.walletPermissionId)}/session`
        ),
        {
          body: JSON.stringify({
            action: "finalize_replacement",
            challenge: proof.challenge,
            ...(proof.expectedDisableCallHash === undefined
              ? {}
              : { expectedDisableCallHash: proof.expectedDisableCallHash }),
            expiresAt: proof.expiresAt,
            proofSignature: proof.proofSignature,
            ...(proof.userOperationHash === undefined
              ? {}
              : { userOperationHash: proof.userOperationHash })
          }),
          headers: { "content-type": "application/json" },
          method: "POST"
        }
      )
    ),
  registerAuthorization: async (authorization) => {
    const { executionGrant, session } =
      assertManagementAuthorization(authorization)
    const registration =
      await readJson<SliceWalletManagementExecutionGrantRegistration>(
        await postExecutionGrant(
          fetchImpl,
          authorization.installUserOperationHash !== undefined,
          sliceApiV1Endpoint("/wallet-permissions/execution/p256/grant"),
          {
            body: JSON.stringify({
              accountAddress: session.account,
              accountIndex: authorization.accountIndex,
              ...(authorization.accountFactory === undefined
                ? {}
                : { accountFactory: authorization.accountFactory }),
              ...(authorization.accountFactoryData === undefined
                ? {}
                : { accountFactoryData: authorization.accountFactoryData }),
              appOrigin: authorization.appOrigin,
              chainId: session.chainId,
              expiresAt: new Date(session.expiresAt * 1_000).toISOString(),
              grantKind: "management",
              nonce: executionGrant.nonce,
              permissionId: session.permissionId,
              policy: serializeWalletPolicyDescriptor(session.policy),
              publicKey: session.publicKey,
              rootCredentialIdHash:
                authorization.rootCredential.credentialIdHash,
              rootPublicKey: authorization.rootCredential.publicKey,
              ...getGrantAuthorization(authorization),
              signerId: session.signerId,
              signerProof: executionGrant.signerProof,
              signerScheme: "p256"
            }),
            headers: { "content-type": "application/json" },
            method: "POST"
          }
        )
      )
    if (
      typeof registration.walletPermissionId !== "string" ||
      registration.walletPermissionId.length === 0 ||
      Number.isNaN(new Date(registration.expiresAt).getTime()) ||
      !isHex(registration.permissionId, { strict: true }) ||
      hexToBytes(registration.permissionId).length !== 4 ||
      !isAddress(registration.signerAddress) ||
      registration.permissionId.toLowerCase() !==
        session.permissionId.toLowerCase() ||
      registration.signerAddress.toLowerCase() !==
        session.signerId.toLowerCase() ||
      !isValidRegistrationLifecycle(registration)
    ) {
      throw new Error(
        "Slice management grant response does not match its request."
      )
    }
    return registration
  },
  revokeWalletPermission: async (proof) =>
    readJson<{ revoked: true }>(
      await fetchImpl(
        sliceApiV1Endpoint(
          `/wallet-permissions/execution/p256/${encodeURIComponent(proof.walletPermissionId)}/session`
        ),
        {
          body: JSON.stringify({
            action: "revoke",
            challenge: proof.challenge,
            expectedDisableCallHash: proof.expectedDisableCallHash,
            expiresAt: proof.expiresAt,
            proofSignature: proof.proofSignature,
            userOperationHash: proof.userOperationHash
          }),
          headers: { "content-type": "application/json" },
          method: "POST"
        }
      )
    )
})
