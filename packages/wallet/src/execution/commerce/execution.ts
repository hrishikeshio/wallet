import { getSliceServiceOrigin } from "@slicekit/wallet/service-origins"
import {
  type Address,
  type Hex,
  hexToBytes,
  isAddress,
  isAddressEqual,
  isHex,
  zeroAddress
} from "viem"
import {
  type SliceWalletExecutionSessionDescriptor,
  walletExecutionPermissionExecutionScope,
  walletExecutionPermissionStoreManagementScope
} from "../../protocol/execution"
import {
  getSliceWalletCheckoutGrantTermsHash,
  isSameSliceWalletCheckoutLimits,
  sliceWalletCheckoutCurrencies
} from "../../protocol/execution/checkoutLimits"
import type {
  SliceUserOperationPolicyFetch,
  SliceWalletCheckoutPaymentAuthorization,
  SliceWalletPermissionAuthorization
} from "../../protocol/index"
import { getSliceWalletSessionCoSigner } from "../../protocol/permission"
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
import {
  isValidRegistrationLifecycle,
  parseRegistration,
  validateWireDescriptor
} from "./grantRegistration"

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
  const coSignerAddress =
    session.grantKind === "management"
      ? getSliceWalletSessionCoSigner(session)
      : null
  if (
    session.grantKind !== "management" ||
    session.checkout !== undefined ||
    coSignerAddress === null ||
    executionGrant === undefined ||
    executionGrant.scopes.length !== 1 ||
    executionGrant.scopes[0] !== walletExecutionPermissionStoreManagementScope
  ) {
    throw new Error("Slice management authorization is incomplete.")
  }
  return { coSignerAddress, executionGrant, session }
}

const stringifyUserOperation = (value: object) =>
  JSON.stringify(value, (_key, field) =>
    typeof field === "bigint" ? `0x${field.toString(16)}` : field
  )

/** Slice's co-signer on a chain, which a checkout or store-management key names. */
const readCoSignerConfiguration = async (
  fetchImpl: SliceUserOperationPolicyFetch,
  chainId: number,
  grantKind: "checkout" | "management"
) => {
  const url = sliceApiV1Endpoint(
    "/wallet-permissions/execution/p256/configuration"
  )
  url.searchParams.set("chainId", String(chainId))
  const configuration = await readJson<{
    coSignerAddress: Address
    walletsPreview?: boolean
  }>(await fetchImpl(url))
  if (
    !isAddress(configuration.coSignerAddress) ||
    isAddressEqual(configuration.coSignerAddress, zeroAddress)
  ) {
    throw new Error("Slice execution configuration is invalid.")
  }
  return {
    coSignerAddress: configuration.coSignerAddress,
    ...(grantKind === "management" &&
      configuration.walletsPreview === true && {
        walletsPreview: true as const
      })
  }
}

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
      currency: string
      proposalHash: string
      remainingMicros: string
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
    const currency = sliceWalletCheckoutCurrencies.find(
      (supported) => supported === body.currency
    )
    if (
      !isHex(body.coSignature, { strict: true }) ||
      currency === undefined ||
      !isBytes32(body.proposalHash) ||
      !/^\d+$/.test(body.remainingMicros) ||
      !isBytes32(body.userOperationHash) ||
      !Number.isSafeInteger(body.validUntil) ||
      body.validUntil !== input.validUntil
    ) {
      throw new Error("Slice checkout co-sign response is invalid.")
    }
    return {
      coSignature: body.coSignature,
      currency,
      proposalHash: body.proposalHash,
      remainingMicros: body.remainingMicros,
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
    getConfiguration: (chainId) =>
      readCoSignerConfiguration(fetchImpl, chainId, "checkout"),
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
      const coSignerAddress = getSliceWalletSessionCoSigner(session)
      if (checkout === undefined || coSignerAddress === null) {
        throw new Error("Slice checkout authorization is incomplete.")
      }
      const response =
        await readJson<SliceWalletCheckoutExecutionGrantRegistration>(
          await fetchImpl(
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
                coSignerAddress,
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
                  : {
                      enableNonce: authorization.enableNonce,
                      enableSignature: authorization.enableSignature
                    }),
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
        !isSameSliceWalletCheckoutLimits(
          registration.limits,
          checkout.limits
        ) ||
        registration.termsVersion !== checkout.termsVersion ||
        registration.termsSalt !== checkout.termsSalt ||
        registration.termsHash !== checkout.termsHash ||
        registration.coSignerAddress.toLowerCase() !==
          coSignerAddress.toLowerCase() ||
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
  coSign: async ({
    signature,
    userOperation,
    validUntil,
    walletPermissionId
  }) => {
    const body = await readJson<{
      coSignature: string
      feeQuote?: { currency: string; price: number } | null
      proposalHash: string
      userOperationHash: string
      validUntil: number
    }>(
      await fetchImpl(
        sliceApiV1Endpoint(
          `/wallet-permissions/execution/p256/${encodeURIComponent(walletPermissionId)}/management/co-sign`
        ),
        {
          body: stringifyUserOperation({
            signature,
            userOperation,
            validUntil
          }),
          headers: { "content-type": "application/json" },
          method: "POST"
        }
      )
    )
    if (
      !isHex(body.coSignature, { strict: true }) ||
      hexToBytes(body.coSignature).length !== 65 ||
      !isBytes32(body.proposalHash) ||
      !isBytes32(body.userOperationHash) ||
      body.validUntil !== validUntil
    )
      throw new Error("Slice co-signer response is invalid.")
    const currency = sliceWalletCheckoutCurrencies.find(
      (currency) => currency === body.feeQuote?.currency
    )
    const price = body.feeQuote?.price
    return {
      coSignature: body.coSignature,
      ...(currency &&
      typeof price === "number" &&
      Number.isFinite(price) &&
      price > 0
        ? { feeQuote: { currency, price } }
        : {}),
      proposalHash: body.proposalHash,
      userOperationHash: body.userOperationHash,
      validUntil: body.validUntil
    }
  },
  getConfiguration: (chainId) =>
    readCoSignerConfiguration(fetchImpl, chainId, "management"),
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
  registerAuthorization: async (authorization, transport) => {
    const { coSignerAddress, executionGrant, session } =
      assertManagementAuthorization(authorization)
    const registerThroughSliceId = transport === "slice-id-preview"
    const registration =
      await readJson<SliceWalletManagementExecutionGrantRegistration>(
        await fetchImpl(
          registerThroughSliceId
            ? new URL(
                "/v1/api/wallet-permissions/execution/p256/grant",
                getSliceServiceOrigin("id")
              )
            : sliceApiV1Endpoint("/wallet-permissions/execution/p256/grant"),
          {
            ...(registerThroughSliceId ? { credentials: "include" } : {}),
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
              coSignerAddress,
              expiresAt: new Date(session.expiresAt * 1_000).toISOString(),
              grantKind: "management",
              nonce: executionGrant.nonce,
              permissionId: session.permissionId,
              policy: serializeWalletPolicyDescriptor(session.policy),
              publicKey: session.publicKey,
              rootCredentialIdHash:
                authorization.rootCredential.credentialIdHash,
              rootPublicKey: authorization.rootCredential.publicKey,
              enableNonce: authorization.enableNonce,
              enableSignature: authorization.enableSignature,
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
      typeof registration.coSignerAddress !== "string" ||
      registration.coSignerAddress.toLowerCase() !==
        coSignerAddress.toLowerCase() ||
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
