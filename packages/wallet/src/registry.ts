import { getSliceServiceOrigin } from "@slicekit/wallet/service-origins"
import {
  concat,
  type Hex,
  hexToBytes,
  isHex,
  keccak256,
  sha256,
  stringToHex
} from "viem"
import {
  assertSliceWalletAccountIndex,
  encodeSliceWalletRecoveryGuardians,
  type RegisterSliceWalletCredentialInput,
  type SliceWalletCredentialProof,
  type SliceWalletCredentialRegistrationKind,
  type SliceWalletRecoveryGuardians
} from "./protocol/index"
import type {
  SliceWalletCredentialAccountsChallenge,
  SliceWalletCredentialListAuthorization,
  SliceWalletCredentialListChallenge,
  SliceWalletRegistryChallenge,
  SliceWalletRegistryCredential,
  SliceWalletRegistryOwnCredential
} from "./types/registry"

const base64UrlToBytes = (value: string) => {
  const normalized = value.replaceAll("-", "+").replaceAll("_", "/")
  const padded = normalized.padEnd(
    normalized.length + ((4 - (normalized.length % 4)) % 4),
    "="
  )
  const binary = atob(padded)
  return Uint8Array.from(binary, (character) => character.charCodeAt(0))
}

export const getSliceWalletCredentialIdHash = (credentialId: string): Hex => {
  const bytes = base64UrlToBytes(credentialId)
  if (bytes.length < 13) {
    throw new Error(
      "Wallet credential id must contain at least 100 bits of entropy."
    )
  }
  return keccak256(bytes)
}

export const formatSliceWalletExistingCredentialAuthorization = ({
  accountAddress,
  accountIndex,
  challenge,
  chainId,
  credentialIdHash,
  factoryVersion,
  publicKey,
  registrationKind = "existing_account"
}: {
  accountAddress: string
  accountIndex: number
  challenge: Hex
  chainId: number
  credentialIdHash: Hex
  factoryVersion: string
  publicKey: Hex
  registrationKind?: "device" | "existing_account"
}) =>
  [
    "Slice Wallet Root Credential",
    "",
    registrationKind === "device"
      ? "Authorize this credential as a root-equivalent device for the existing wallet."
      : "Authorize this credential as a root for the existing wallet.",
    "",
    "Version: 1",
    `Account: ${accountAddress.toLowerCase()}`,
    `Chain ID: ${chainId}`,
    `Credential ID Hash: ${credentialIdHash}`,
    `Public Key Hash: ${keccak256(publicKey)}`,
    `Factory Version: ${factoryVersion}`,
    `Account Index: ${accountIndex}`,
    `Challenge: ${challenge}`
  ].join("\n")

export const formatSliceWalletCredentialListAuthorization = ({
  accountAddress,
  challenge,
  chainId,
  expiresAt
}: Omit<SliceWalletCredentialListAuthorization, "signature">) =>
  [
    "Slice Wallet Credential List",
    "",
    "Authorize a private list of credentials registered to this wallet.",
    "",
    "Version: 1",
    `Account: ${accountAddress.toLowerCase()}`,
    `Chain ID: ${chainId}`,
    "Purpose: credential-list",
    `Expires At: ${expiresAt}`,
    `Nonce: ${challenge}`
  ].join("\n")

export class SliceWalletRegistryRequestError extends Error {
  constructor(
    readonly status: number,
    readonly responseBody: string
  ) {
    let reason = ""
    try {
      const parsed = JSON.parse(responseBody) as {
        error?: string | { message?: string }
      }
      const errorReason =
        typeof parsed.error === "string" ? parsed.error : parsed.error?.message
      if (errorReason !== undefined) reason = ` (${errorReason})`
    } catch {
      // The response body remains available to callers for non-JSON failures.
    }
    super(
      `Slice wallet registry request failed with status ${status}${reason}.`
    )
  }
}

const readJson = async <T>(
  responsePromise: Response | Promise<Response>
): Promise<T> => {
  const response = await responsePromise
  if (!response.ok) {
    throw new SliceWalletRegistryRequestError(
      response.status,
      await response.text()
    )
  }
  return (await response.json()) as T
}

/** Slice ID's credential registry, reached through `fetch` (default: global). */
export const createSliceWalletRegistryClient = ({
  fetch: fetchImpl = fetch
}: {
  fetch?: typeof fetch
} = {}) => {
  const url = (path: string) => new URL(path, getSliceServiceOrigin("id"))
  return {
    createCredentialListChallenge: (accountAddress: string, chainId: number) =>
      readJson<SliceWalletCredentialListChallenge>(
        fetchImpl(url("/v1/registry/credential-list/challenges"), {
          body: JSON.stringify({ accountAddress, chainId }),
          headers: { "content-type": "application/json" },
          method: "POST"
        })
      ),
    createChallenge: (
      registrationKind: SliceWalletCredentialRegistrationKind,
      chainId: number,
      accountAddress?: string,
      credentialIdHash?: Hex,
      accountIndex?: number,
      challenge?: Hex
    ) =>
      readJson<SliceWalletRegistryChallenge>(
        fetchImpl(url("/v1/registry/challenges"), {
          body: JSON.stringify({
            ...(accountAddress === undefined ? {} : { accountAddress }),
            ...(credentialIdHash === undefined ? {} : { credentialIdHash }),
            ...(accountIndex === undefined
              ? {}
              : { accountIndex: assertSliceWalletAccountIndex(accountIndex) }),
            ...(challenge === undefined ? {} : { challenge }),
            chainId,
            registrationKind
          }),
          headers: { "content-type": "application/json" },
          method: "POST"
        })
      ),
    lookupCredential: async ({
      accountAddress,
      credentialIdHash
    }: {
      accountAddress: string
      credentialIdHash: Hex
    }) => {
      if (
        !isHex(credentialIdHash, { strict: true }) ||
        hexToBytes(credentialIdHash).length !== 32
      ) {
        throw new Error("Credential id hash must be 32-byte hex.")
      }
      const response = await fetchImpl(url("/v1/registry/credentials/lookup"), {
        body: JSON.stringify({ accountAddress, credentialIdHash }),
        headers: { "content-type": "application/json" },
        method: "POST"
      })
      if (response.status === 404) return null
      return readJson<SliceWalletRegistryCredential>(response)
    },
    createCredentialAccountsChallenge: (chainId: number) =>
      readJson<SliceWalletCredentialAccountsChallenge>(
        fetchImpl(url("/v1/registry/credential-accounts/challenges"), {
          body: JSON.stringify({ chainId }),
          headers: { "content-type": "application/json" },
          method: "POST"
        })
      ),
    listCredentialAccounts: ({
      afterBlock,
      assertionResponse,
      chainId,
      challenge,
      credentialId
    }: {
      /**
       * The block of the caller's own root change on `chainId` (a recovery
       * or a promotion it just made): the registry waits for its index to
       * reach it before answering from it.
       */
      afterBlock?: bigint
      assertionResponse: SliceWalletCredentialProof
      chainId: number
      challenge: Hex
      credentialId: string
    }) =>
      // The passkey asserted itself: its rows come with its device
      // approvals and its removal. Beside the accounts it holds on
      // `chainId`, the answer has each account it is an approved device of
      // and not removed from, whatever that chain holds: it installs itself
      // there with its first operation.
      readJson<readonly SliceWalletRegistryOwnCredential[]>(
        fetchImpl(url("/v1/registry/credential-accounts"), {
          body: JSON.stringify({
            ...(afterBlock === undefined
              ? {}
              : { afterBlock: Number(afterBlock) }),
            assertionResponse,
            chainId,
            challenge,
            credentialId
          }),
          headers: { "content-type": "application/json" },
          method: "POST"
        })
      ),
    listAuthorizedAccountCredentials: (
      authorization: SliceWalletCredentialListAuthorization
    ) =>
      readJson<readonly SliceWalletRegistryCredential[]>(
        fetchImpl(url("/v1/registry/credential-list"), {
          body: JSON.stringify(authorization),
          headers: { "content-type": "application/json" },
          method: "POST"
        })
      ),
    registerCredential: <Input extends RegisterSliceWalletCredentialInput>(
      input: Input
    ) =>
      readJson<SliceWalletRegistryCredential>(
        fetchImpl(url("/v1/registry/credentials"), {
          body: JSON.stringify(input),
          headers: { "content-type": "application/json" },
          method: "POST"
        })
      )
  }
}

/** A registry nonce authorizes discovery alone, never an account signature. */
export const getSliceWalletRegistryDiscoveryChallenge = (challenge: Hex) =>
  sha256(concat([stringToHex("Slice ID discovery v1"), challenge]))

export const getSliceWalletRegistryProofChallenge = ({
  challenge,
  chainId,
  credentialIdHash,
  accountIndex,
  publicKey,
  recoveryGuardians,
  registrationKind
}: {
  challenge: Hex
  accountIndex: number
  chainId: number
  credentialIdHash: Hex
  publicKey: Hex
  recoveryGuardians?: SliceWalletRecoveryGuardians
  registrationKind: SliceWalletCredentialRegistrationKind
}) =>
  // This commits the assertion to the submitted credential tuple. WebAuthn
  // assertions do not attest that an authenticator assigned an id to a key;
  // immutable first-registration remains protected by the trusted ceremony
  // registering the high-entropy id before disclosing it.
  sha256(
    concat([
      stringToHex("Slice ID credential registration v1"),
      keccak256(
        stringToHex(
          [
            "Slice Wallet Credential Registration v1",
            registrationKind,
            String(chainId),
            challenge,
            credentialIdHash,
            String(assertSliceWalletAccountIndex(accountIndex)),
            keccak256(publicKey),
            recoveryGuardians === undefined
              ? "none"
              : keccak256(encodeSliceWalletRecoveryGuardians(recoveryGuardians))
          ].join("\n")
        )
      )
    ])
  )
