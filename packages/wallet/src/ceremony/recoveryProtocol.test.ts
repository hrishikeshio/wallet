import { describe, expect, it } from "bun:test"
import { testOwnerKey } from "../protocol/test/testOwnerKey"
import { formatSliceWalletExistingCredentialAuthorization } from "../registry"
import {
  parseSliceWalletRecoveryHandoffAuthorizationRequest,
  parseSliceWalletRecoveryHandoffAuthorizationResponse,
  parseSliceWalletRecoveryHandoffResult
} from "./recoveryProtocol"

const account = "0x1000000000000000000000000000000000000001" as const
const challenge = `0x${"11".repeat(32)}` as const
const chainId = 8453
const credentialIdHash = `0x${"22".repeat(32)}` as const
const nonce = `0x${"33".repeat(32)}` as const
/** The owner's key: its passkey's, then its leanSPHINCS key. */
const publicKey = testOwnerKey(`0x04${"44".repeat(64)}`)
const factoryVersion = "slice-kernel-v4-ep09-r1"
const message = formatSliceWalletExistingCredentialAuthorization({
  accountAddress: account,
  accountIndex: 0,
  challenge,
  chainId,
  credentialIdHash,
  factoryVersion,
  publicKey
})

describe("recovery handoff protocol", () => {
  it("parses the exact root authorization and rejects injected fields", () => {
    const request = {
      account,
      accountIndex: 0,
      challenge,
      chainId,
      credentialIdHash,
      factoryVersion,
      message,
      nonce,
      publicKey,
      type: "slice-wallet:recovery-root-authorization",
      version: 1
    } as const
    expect(
      parseSliceWalletRecoveryHandoffAuthorizationRequest(request)
    ).toMatchObject({ account, chainId, credentialIdHash, nonce })
    expect(() =>
      parseSliceWalletRecoveryHandoffAuthorizationRequest({
        ...request,
        digest: challenge
      })
    ).toThrow("invalid fields")
  })

  it("accepts only complete signatures and existing-account credentials", () => {
    const rootSalt = `0x${"5a".repeat(32)}` as const
    const response = {
      nonce,
      recoveryGuardians: {
        guardians: [{ address: account, weight: 1 }],
        threshold: 1
      },
      recoveryPermissionId: "0x01020304",
      rootSalt,
      rootSignature: "0x01",
      type: "slice-wallet:recovery-root-signature",
      version: 1
    } as const
    expect(
      parseSliceWalletRecoveryHandoffAuthorizationResponse(response)
    ).toMatchObject({
      nonce,
      recoveryGuardians: {
        guardians: [{ address: account, weight: 1 }],
        threshold: 1
      },
      rootSalt
    })
    // A guardian set nobody can use is refused.
    expect(() =>
      parseSliceWalletRecoveryHandoffAuthorizationResponse({
        ...response,
        recoveryGuardians: {
          guardians: [{ address: account, weight: 1 }],
          threshold: 2
        }
      })
    ).toThrow("reachable")
    // The salt the handover installs the root under is whole, and required.
    const { rootSalt: _rootSalt, ...unsalted } = response
    expect(() =>
      parseSliceWalletRecoveryHandoffAuthorizationResponse(unsalted)
    ).toThrow("invalid fields")
    expect(() =>
      parseSliceWalletRecoveryHandoffAuthorizationResponse({
        ...response,
        rootSalt: `0x${"5a".repeat(31)}`
      })
    ).toThrow("Root salt is invalid.")

    const result = {
      credentialId: "credential-id-with-entropy",
      nonce,
      registry: {
        accountAddress: account,
        accountIndex: 0,
        createdAt: "2026-07-11T00:00:00.000Z",
        credentialIdHash,
        factoryVersion,
        publicKey,
        recoveryGuardians: null,
        recoveryPermissionId: null,
        registrationKind: "existing_account"
      },
      type: "slice-wallet:recovery-credential",
      version: 1
    } as const
    expect(parseSliceWalletRecoveryHandoffResult(result)).toMatchObject({
      credentialId: result.credentialId,
      registry: { registrationKind: "existing_account" }
    })
    expect(() =>
      parseSliceWalletRecoveryHandoffResult({
        ...result,
        registry: { ...result.registry, registrationKind: "initial" }
      })
    ).toThrow("existing account")
  })
})
