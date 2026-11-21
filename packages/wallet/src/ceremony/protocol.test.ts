import { describe, expect, it } from "bun:test"
import { type Address, type Hex, zeroAddress } from "viem"
import {
  createErc20ApproveCallRule,
  getSliceWalletP256SignerId,
  getWalletPermissionId,
  type SliceWalletProtocolValue
} from "../protocol/index"
import {
  parseSliceWalletBridgeEndResponse,
  parseSliceWalletBridgeRecord,
  parseSliceWalletBridgeRegistrationProofResponse,
  parseSliceWalletCeremonyAccountMessage,
  parseSliceWalletCeremonyAccountResponse,
  parseSliceWalletCeremonyActivateMessage,
  parseSliceWalletCeremonyConnectMessage,
  parseSliceWalletCeremonyExtensionRequestMessage,
  parseSliceWalletCeremonyLeaveWarningMessage,
  parseSliceWalletCeremonyResponse,
  parseSliceWalletCeremonyRevealMessage,
  parseSliceWalletCeremonyRootSignRequest,
  parseSliceWalletCeremonyWalletListBackMessage,
  parseSliceWalletCeremonyWalletListMessage,
  parseSliceWalletPermissionAuthorization
} from "./protocol"

const account = "0x1000000000000000000000000000000000000001" as Address
const coSigner = "0x2000000000000000000000000000000000000002" as Address
const token = "0x3000000000000000000000000000000000000003" as Address
const spender = "0x4000000000000000000000000000000000000004" as Address
const publicKey = `0x04${"11".repeat(64)}` as Hex
const rootCredential = {
  credentialIdHash: `0x${"44".repeat(32)}` as Hex,
  publicKey: `0x04${"55".repeat(64)}` as Hex
}
const signerId = getSliceWalletP256SignerId(publicKey)
const nonce = `0x${"22".repeat(32)}` as Hex

it("parses activation with a strict version, nonce and field set", () => {
  const message = {
    type: "slice-wallet:ceremony-activate",
    version: 1,
    nonce
  } as const
  expect(parseSliceWalletCeremonyActivateMessage(message)).toEqual(message)
  for (const invalid of [
    { ...message, nonce: "0x01" },
    { ...message, version: 2 },
    { ...message, type: "other" },
    { ...message, extra: true }
  ])
    expect(() => parseSliceWalletCeremonyActivateMessage(invalid)).toThrow()
})
const policy = {
  account,
  calls: [createErc20ApproveCallRule({ maximumAmount: 100n, spender, token })],
  chainId: 8453,
  grantKind: "checkout",
  validAfter: 100,
  validUntil: 200,
  version: 1
} as const
const session = {
  account,
  chainId: 8453,
  checkout: { allowanceUsdMicros: "100000000" },
  coSignerAddress: coSigner,
  expiresAt: 200,
  grantKind: "checkout",
  permissionId: getWalletPermissionId(policy, signerId),
  policy,
  publicKey,
  signerId
} as const
const authorization = {
  accountIndex: 3,
  appOrigin: "https://shop.example",
  enableNonce: "0",
  enableSignature: "0x01",
  executionGrant: {
    expiresAt: 200,
    nonce,
    scopes: ["wallet_execution"],
    signerProof: `0x${"33".repeat(64)}`
  },
  rootCredential,
  session
} as const satisfies SliceWalletProtocolValue

const managementPolicy = {
  ...policy,
  grantKind: "management"
} as const
const managementSession = {
  account: session.account,
  chainId: session.chainId,
  coSignerAddress: coSigner,
  expiresAt: session.expiresAt,
  grantKind: "management",
  permissionId: getWalletPermissionId(managementPolicy, signerId),
  policy: managementPolicy,
  publicKey: session.publicKey,
  signerId: session.signerId
} as const
const managementAuthorization = {
  ...authorization,
  executionGrant: {
    ...authorization.executionGrant,
    scopes: ["store_management"]
  },
  session: managementSession
} as const satisfies SliceWalletProtocolValue

describe("wallet ceremony protocol parser", () => {
  it("strictly parses extension-routed ceremony connections", () => {
    expect(
      parseSliceWalletCeremonyConnectMessage({
        extensionRoute: {
          channel: "chromium-extension",
          id: "connection-1",
          origin: "http://localhost:3001",
          version: 1
        },
        nonce,
        type: "slice-wallet:ceremony-connect",
        version: 1
      })
    ).toEqual({
      extensionRoute: {
        channel: "chromium-extension",
        id: "connection-1",
        origin: "http://localhost:3001",
        version: 1
      },
      nonce,
      type: "slice-wallet:ceremony-connect",
      version: 1
    })
    expect(() =>
      parseSliceWalletCeremonyConnectMessage({
        extensionRoute: {
          channel: "chromium-extension",
          id: "connection-1",
          origin: "http://shop.example",
          version: 1
        },
        nonce,
        type: "slice-wallet:ceremony-connect",
        version: 1
      })
    ).toThrow("Ceremony extension route is invalid")
  })

  it("strictly parses requests to reveal a deferred ceremony", () => {
    expect(
      parseSliceWalletCeremonyRevealMessage({
        nonce,
        type: "slice-wallet:ceremony-reveal",
        version: 1
      })
    ).toEqual({
      nonce,
      type: "slice-wallet:ceremony-reveal",
      version: 1
    })
    expect(() =>
      parseSliceWalletCeremonyRevealMessage({
        nonce,
        reason: "untrusted",
        type: "slice-wallet:ceremony-reveal",
        version: 1
      })
    ).toThrow("unknown field")
  })

  it("strictly parses a ceremony's leave warning", () => {
    expect(
      parseSliceWalletCeremonyLeaveWarningMessage({
        active: true,
        nonce,
        type: "slice-wallet:ceremony-leave-warning",
        version: 1
      })
    ).toEqual({
      active: true,
      nonce,
      type: "slice-wallet:ceremony-leave-warning",
      version: 1
    })
    expect(() =>
      parseSliceWalletCeremonyLeaveWarningMessage({
        active: "yes",
        nonce,
        type: "slice-wallet:ceremony-leave-warning",
        version: 1
      })
    ).toThrow("Ceremony leave warning is invalid")
    expect(() =>
      parseSliceWalletCeremonyLeaveWarningMessage({
        active: true,
        message: "Unsaved changes",
        nonce,
        type: "slice-wallet:ceremony-leave-warning",
        version: 1
      })
    ).toThrow("unknown field")
  })

  it("strictly parses the hand-over to the host's wallet list and its Back", () => {
    const bounds = { height: 868.5, width: 600 }
    for (const [parse, type] of [
      [
        parseSliceWalletCeremonyWalletListMessage,
        "slice-wallet:ceremony-wallet-list"
      ],
      [
        parseSliceWalletCeremonyWalletListBackMessage,
        "slice-wallet:ceremony-wallet-list-back"
      ]
    ] as const) {
      expect(parse({ bounds, nonce, type, version: 1 })).toEqual({
        bounds,
        nonce,
        type,
        version: 1
      })
      for (const invalid of [
        { height: 0, width: 600 },
        { height: -1, width: 600 },
        { height: 868, width: Number.POSITIVE_INFINITY },
        { height: "868", width: 600 },
        { height: 100_001, width: 600 }
      ])
        expect(() =>
          parse({ bounds: invalid, nonce, type, version: 1 })
        ).toThrow("bounds is invalid")
      expect(() =>
        parse({ bounds: { ...bounds, top: 0 }, nonce, type, version: 1 })
      ).toThrow("unknown field")
      expect(() =>
        parse({
          bounds,
          nonce,
          origin: "https://app.example",
          type,
          version: 1
        })
      ).toThrow("unknown field")
      expect(() => parse({ bounds, nonce, type, version: 2 })).toThrow(
        "is invalid"
      )
    }
    // Neither reads as the other.
    expect(() =>
      parseSliceWalletCeremonyWalletListBackMessage({
        bounds,
        nonce,
        type: "slice-wallet:ceremony-wallet-list",
        version: 1
      })
    ).toThrow("is invalid")
  })

  const extensionMessage = () =>
    ({
      account,
      accountIndex: 0,
      credentialIdHash: rootCredential.credentialIdHash,
      name: null,
      nonce,
      extension: { result: "opaque", status: "granted" },
      type: "slice-wallet:ceremony-account",
      version: 1
    }) satisfies SliceWalletProtocolValue

  it("carries the account's name and nothing else about the user", () => {
    for (const name of [
      null,
      "Personal",
      "Personal - Shopping 🛒",
      "x".repeat(64)
    ])
      expect(
        parseSliceWalletCeremonyAccountMessage({ ...extensionMessage(), name })
          .name
      ).toBe(name)
    // The name is part of every connection, even an unnamed one.
    const { name: _name, ...unnamed } = extensionMessage()
    expect(() => parseSliceWalletCeremonyAccountMessage(unnamed)).toThrow(
      "missing a required field"
    )
    for (const name of [
      "",
      " Personal",
      "x".repeat(65),
      "Personal\u202e",
      "Per\u0000sonal",
      7
    ])
      expect(() =>
        parseSliceWalletCeremonyAccountMessage({ ...extensionMessage(), name })
      ).toThrow("Account name")
    // Recovery is not part of a connection: the registry record carries the
    // account's factory recovery, and nothing later reaches a host.
    expect(() =>
      parseSliceWalletCeremonyAccountMessage({
        ...extensionMessage(),
        recovery: {
          permissionId: "0x12345678",
          signerAddress: "0x2000000000000000000000000000000000000002"
        }
      })
    ).toThrow("unknown field")
  })

  it("uses one unversioned ceremony-extension request shape", () => {
    expect(
      parseSliceWalletCeremonyExtensionRequestMessage({
        status: "preparing",
        type: "slice-wallet:ceremony-extension-request"
      })
    ).toEqual({
      status: "preparing",
      type: "slice-wallet:ceremony-extension-request"
    })
    expect(() =>
      parseSliceWalletCeremonyExtensionRequestMessage({
        status: "preparing",
        type: "slice-wallet:ceremony-extension-request",
        version: 1
      })
    ).toThrow("unknown field")
  })

  it("accepts a terminal account cancellation response", () => {
    expect(
      parseSliceWalletCeremonyAccountResponse({
        code: "authorization_failed",
        message: "User rejected the request",
        nonce,
        type: "slice-wallet:ceremony-error",
        version: 1
      })
    ).toMatchObject({
      code: "authorization_failed",
      type: "slice-wallet:ceremony-error"
    })
  })

  it("accepts a sign-out the person chose instead of signing in, and no unknown code", () => {
    const error = (code: string) => ({
      code,
      message: "User asked to sign out.",
      nonce,
      type: "slice-wallet:ceremony-error",
      version: 1
    })
    expect(
      parseSliceWalletCeremonyAccountResponse(error("sign_out_requested"))
    ).toMatchObject({ code: "sign_out_requested" })
    expect(() =>
      parseSliceWalletCeremonyAccountResponse(error("signed_out"))
    ).toThrow()
  })

  it("preserves opaque extension values at the popup boundary", () => {
    expect(
      parseSliceWalletCeremonyAccountResponse(extensionMessage())
    ).toMatchObject({
      extension: { result: "opaque", status: "granted" }
    })
  })

  it("accepts a canonical checkout authorization", () => {
    expect(
      parseSliceWalletPermissionAuthorization(authorization)
    ).toMatchObject({
      accountIndex: 3,
      appOrigin: "https://shop.example",
      session: { account, signerId }
    })
  })

  it("accepts a non-empty batch of per-chain authorizations", () => {
    expect(
      parseSliceWalletCeremonyResponse({
        authorizations: [authorization],
        nonce,
        type: "slice-wallet:ceremony-authorizations",
        version: 1
      })
    ).toMatchObject({
      authorizations: [{ session: { chainId: 8453 } }],
      type: "slice-wallet:ceremony-authorizations"
    })
    expect(() =>
      parseSliceWalletCeremonyResponse({
        authorizations: [],
        nonce,
        type: "slice-wallet:ceremony-authorizations",
        version: 1
      })
    ).toThrow("batch response")
  })

  it("pins the complete popup-required reason contract", () => {
    for (const reason of [
      "capability_unsupported",
      "io_v2_unsupported",
      "popup_blocked",
      "user_activation_expired",
      "visibility_unstable"
    ]) {
      expect(
        parseSliceWalletCeremonyResponse({
          nonce,
          reason,
          type: "slice-wallet:popup-required",
          version: 1
        })
      ).toMatchObject({ reason })
    }
    expect(() =>
      parseSliceWalletCeremonyResponse({
        nonce,
        reason: "unknown_reason",
        type: "slice-wallet:popup-required",
        version: 1
      })
    ).toThrow("Ceremony popup response is invalid")
  })

  it("requires an execution proof for management authorizations", () => {
    expect(
      parseSliceWalletPermissionAuthorization(managementAuthorization)
    ).toMatchObject({
      session: { coSignerAddress: coSigner, grantKind: "management" }
    })
    const { executionGrant: _executionGrant, ...withoutProof } =
      managementAuthorization
    expect(() => parseSliceWalletPermissionAuthorization(withoutProof)).toThrow(
      "does not match the wallet grant kind"
    )
  })

  it("takes the account's own install operation only in place of a root approval", () => {
    const installUserOperationHash = `0x${"66".repeat(32)}`
    const installed = {
      ...managementAuthorization,
      enableSignature: "0x",
      installUserOperationHash
    }
    expect(parseSliceWalletPermissionAuthorization(installed)).toMatchObject({
      enableSignature: "0x",
      installUserOperationHash
    })
    // Beside a root approval, or naming a factory.
    expect(() =>
      parseSliceWalletPermissionAuthorization({
        ...installed,
        enableSignature: "0x01"
      })
    ).toThrow("Install operation does not match")
    expect(() =>
      parseSliceWalletPermissionAuthorization({
        ...installed,
        accountFactory: `0x${"77".repeat(20)}`,
        accountFactoryData: "0x01"
      })
    ).toThrow("Install operation does not match")
    expect(() =>
      parseSliceWalletPermissionAuthorization({
        ...installed,
        installUserOperationHash: "0x01"
      })
    ).toThrow("Install operation hash")
  })

  it("reads a co-signed key's co-signer from its session, never from its checkout terms", () => {
    expect(
      parseSliceWalletPermissionAuthorization(authorization).session
    ).toMatchObject({
      checkout: { allowanceUsdMicros: "100000000" },
      coSignerAddress: coSigner
    })
    const { coSignerAddress: _coSignerAddress, ...withoutCoSigner } =
      managementSession
    for (const [refused, reason] of [
      [
        { ...managementAuthorization, session: withoutCoSigner },
        "names its co-signer"
      ],
      [
        {
          ...managementAuthorization,
          session: { ...managementSession, coSignerAddress: zeroAddress }
        },
        "zero address"
      ],
      [
        {
          ...authorization,
          session: {
            ...session,
            checkout: { ...session.checkout, coSignerAddress: coSigner }
          }
        },
        "unknown field"
      ]
    ] as const)
      expect(() => parseSliceWalletPermissionAuthorization(refused)).toThrow(
        reason
      )
  })

  it("rejects parent-controlled authority fields and inconsistent sessions", () => {
    expect(() =>
      parseSliceWalletPermissionAuthorization({
        ...authorization,
        privateKey: "0x01"
      })
    ).toThrow("unknown field")
    expect(() =>
      parseSliceWalletPermissionAuthorization({
        ...authorization,
        session: { ...session, permissionId: "0x12345678" }
      })
    ).toThrow("does not match its policy")
    expect(() =>
      parseSliceWalletPermissionAuthorization({
        accountIndex: authorization.accountIndex,
        appOrigin: authorization.appOrigin,
        enableNonce: authorization.enableNonce,
        enableSignature: authorization.enableSignature,
        rootCredential,
        session
      })
    ).toThrow("does not match the wallet grant kind")
  })

  it("rejects malformed bridge records without trusting nested data", () => {
    const challenge = {
      account,
      chainId: 8453,
      grantKind: "checkout",
      nonce,
      type: "slice-wallet:bridge-challenge",
      version: 1
    } as const
    expect(() => parseSliceWalletBridgeRecord(null, challenge)).toThrow(
      "must be an object"
    )
    expect(() =>
      parseSliceWalletBridgeRecord(
        {
          nonce,
          origin: "https://shop.example",
          session: { ...session, account: coSigner },
          type: "slice-wallet:bridge-record",
          version: 1
        },
        challenge
      )
    ).toThrow("does not match its policy")
    expect(() =>
      parseSliceWalletBridgeRecord(
        {
          nonce: `0x${"44".repeat(32)}`,
          origin: "https://shop.example",
          session,
          type: "slice-wallet:bridge-record",
          version: 1
        },
        challenge
      )
    ).toThrow("invalid")
    expect(() =>
      parseSliceWalletBridgeRecord(
        {
          nonce,
          origin: "https://shop.example/path",
          session,
          type: "slice-wallet:bridge-record",
          version: 1
        },
        challenge
      )
    ).toThrow("normalized origin")
  })

  it("strictly parses pending-key registration proofs", () => {
    const signature = `0x${"66".repeat(64)}` as Hex
    expect(
      parseSliceWalletBridgeRegistrationProofResponse({
        signature,
        type: "slice-wallet:bridge-registration-proof",
        version: 1
      })
    ).toEqual({
      signature,
      type: "slice-wallet:bridge-registration-proof",
      version: 1
    })
    expect(() =>
      parseSliceWalletBridgeRegistrationProofResponse({
        signature: "0x12",
        type: "slice-wallet:bridge-registration-proof",
        version: 1
      })
    ).toThrow("invalid length")
    expect(() =>
      parseSliceWalletBridgeRegistrationProofResponse({
        extra: true,
        signature,
        type: "slice-wallet:bridge-registration-proof",
        version: 1
      })
    ).toThrow("unknown field")
  })

  it("binds management bridge records to the account-wide challenge", () => {
    const challenge = {
      account,
      chainId: 8453,
      grantKind: "management",
      nonce,
      type: "slice-wallet:bridge-challenge",
      version: 1
    } as const
    const record = {
      nonce,
      origin: "https://shop.example",
      session: managementSession,
      type: "slice-wallet:bridge-record",
      version: 1
    } as const

    expect(parseSliceWalletBridgeRecord(record, challenge).session).toEqual(
      managementSession
    )
    expect(() =>
      parseSliceWalletBridgeRecord(
        {
          ...record,
          session: { ...managementSession, slicerId: 0 }
        },
        challenge
      )
    ).toThrow("unknown field")
  })

  it("reads a frame's answer to a new end as its key's record, or its error", () => {
    const challenge = {
      account,
      chainId: 8453,
      grantKind: "management",
      nonce,
      type: "slice-wallet:bridge-challenge",
      version: 1
    } as const
    const record = {
      nonce,
      origin: "https://shop.example",
      session: managementSession,
      type: "slice-wallet:bridge-record",
      version: 1
    } as const
    expect(parseSliceWalletBridgeEndResponse(record, challenge)).toEqual(record)
    expect(
      parseSliceWalletBridgeEndResponse(
        {
          error: "Wallet policy is already expired.",
          type: "slice-wallet:bridge-error",
          version: 1
        },
        challenge
      )
    ).toEqual({
      error: "Wallet policy is already expired.",
      type: "slice-wallet:bridge-error",
      version: 1
    })
    // Another account's key is no answer to this challenge.
    expect(() =>
      parseSliceWalletBridgeEndResponse(record, {
        ...challenge,
        account: coSigner
      })
    ).toThrow("does not match the ceremony request")
    expect(() =>
      parseSliceWalletBridgeEndResponse(
        {
          error: "No.",
          extra: true,
          type: "slice-wallet:bridge-error",
          version: 1
        },
        challenge
      )
    ).toThrow("unknown field")
  })

  it("takes a store-management offer on an app's operation alone, by its four-byte permission id", () => {
    const request = {
      account,
      chainId: 8453,
      managementOffer: { permissionId: "0xa1b2c3d4" },
      nonce,
      request: {
        purpose: "user_operation",
        userOperation: {
          callData: "0x1234",
          callGasLimit: 1n,
          maxFeePerGas: 2n,
          maxPriorityFeePerGas: 1n,
          nonce: 3n,
          preVerificationGas: 4n,
          sender: account,
          verificationGasLimit: 5n
        }
      },
      type: "slice-wallet:root-sign-request",
      version: 1
    } as const satisfies SliceWalletProtocolValue

    expect(
      parseSliceWalletCeremonyRootSignRequest(request).managementOffer
    ).toEqual({ permissionId: "0xa1b2c3d4" })
    expect(() =>
      parseSliceWalletCeremonyRootSignRequest({
        ...request,
        surface: "checkout_frame"
      })
    ).toThrow("Only an app's operation carries a management offer")
    expect(() =>
      parseSliceWalletCeremonyRootSignRequest({
        ...request,
        managementOffer: { permissionId: "0xa1b2" }
      })
    ).toThrow()
    expect(() =>
      parseSliceWalletCeremonyRootSignRequest({
        ...request,
        managementOffer: { permissionId: "0xa1b2c3d4", policy: "0x" }
      })
    ).toThrow("unknown field")
  })

  it("accepts complete root requests and rejects parent-provided digests", () => {
    const request = {
      account,
      chainId: 8453,
      nonce,
      request: {
        purpose: "user_operation",
        userOperation: {
          callData: "0x1234",
          callGasLimit: 1n,
          maxFeePerGas: 2n,
          maxPriorityFeePerGas: 1n,
          nonce: 3n,
          preVerificationGas: 4n,
          sender: account,
          verificationGasLimit: 5n
        }
      },
      type: "slice-wallet:root-sign-request",
      version: 1
    } as const satisfies SliceWalletProtocolValue

    expect(parseSliceWalletCeremonyRootSignRequest(request)).toMatchObject({
      account,
      request: { purpose: "user_operation" }
    })
    expect(
      parseSliceWalletCeremonyRootSignRequest({
        ...request,
        surface: "checkout_frame"
      })
    ).toMatchObject({ surface: "checkout_frame" })
    expect(() =>
      parseSliceWalletCeremonyRootSignRequest({
        ...request,
        surface: "host_review"
      })
    ).toThrow("Root signature surface is invalid")
    expect(
      parseSliceWalletCeremonyRootSignRequest({
        ...request,
        extensionRoute: {
          channel: "chromium-extension",
          id: "operation-1",
          origin: "https://shop.example",
          version: 1
        }
      })
    ).toMatchObject({
      extensionRoute: {
        channel: "chromium-extension",
        id: "operation-1",
        origin: "https://shop.example",
        version: 1
      }
    })
    expect(() =>
      parseSliceWalletCeremonyRootSignRequest({
        ...request,
        extensionRoute: {
          channel: "chromium-extension",
          id: "operation-1",
          origin: "http://shop.example",
          version: 1
        }
      })
    ).toThrow("Root extension route is invalid")
    expect(() =>
      parseSliceWalletCeremonyRootSignRequest({
        ...request,
        hash: nonce
      })
    ).toThrow("unknown field")
  })

  it("takes an operation's grant revocation proofs only whole and well formed", () => {
    const request = {
      account,
      chainId: 8453,
      nonce,
      request: {
        purpose: "user_operation",
        userOperation: {
          callData: "0x1234",
          callGasLimit: 1n,
          maxFeePerGas: 2n,
          maxPriorityFeePerGas: 1n,
          nonce: 3n,
          preVerificationGas: 4n,
          sender: account,
          verificationGasLimit: 5n
        }
      },
      type: "slice-wallet:root-sign-request",
      version: 1
    } as const satisfies SliceWalletProtocolValue
    const proof = {
      permissionId: "0x01020304",
      signature: `0x${"ab".repeat(64)}`
    } as const
    const withProofs = (grantRevocationProofs: SliceWalletProtocolValue) =>
      parseSliceWalletCeremonyRootSignRequest({
        ...request,
        grantRevocationProofs
      })
    expect(withProofs([proof]).grantRevocationProofs).toEqual([proof])
    for (const proofs of [[], Array.from({ length: 17 }, () => proof)])
      expect(() => withProofs(proofs)).toThrow(
        "Root grant revocation proofs are invalid."
      )
    expect(() => withProofs([{ ...proof, extra: "0x" }])).toThrow(
      "unknown field"
    )
    expect(() =>
      withProofs([{ ...proof, permissionId: "0x0102030405" }])
    ).toThrow("Revoked permission id has an invalid length.")
    expect(() =>
      withProofs([{ ...proof, signature: `0x${"ab".repeat(65)}` }])
    ).toThrow("Grant revocation proof has an invalid length.")
    // Proofs revoke through an operation's calls; typed data has none.
    expect(() =>
      parseSliceWalletCeremonyRootSignRequest({
        ...request,
        grantRevocationProofs: [proof],
        request: {
          purpose: "typed_data",
          source: {
            message: "Sign in to app",
            messageFormat: "text",
            purpose: "message"
          },
          typedData: {
            domain: {
              chainId: 8453,
              name: "Kernel",
              verifyingContract: account,
              version: "0.4.0"
            },
            message: { prefixed: "0x1234" },
            primaryType: "PersonalSign",
            types: { PersonalSign: [{ name: "prefixed", type: "bytes" }] }
          }
        }
      })
    ).toThrow("Only an operation carries grant revocation proofs.")
  })

  it("accepts a message only inside the Kernel envelope that signs it", () => {
    const envelope = {
      domain: {
        chainId: 8453,
        name: "Kernel",
        verifyingContract: account,
        version: "0.4.0"
      },
      message: { prefixed: "0x1234" },
      primaryType: "PersonalSign",
      types: { PersonalSign: [{ name: "prefixed", type: "bytes" }] }
    } as const
    const sign = (request: SliceWalletProtocolValue) =>
      parseSliceWalletCeremonyRootSignRequest({
        account,
        chainId: 8453,
        nonce,
        request,
        type: "slice-wallet:root-sign-request",
        version: 1
      }).request
    for (const source of [
      { message: "Sign in to app", messageFormat: "text", purpose: "message" },
      { message: "0x1234", messageFormat: "hex", purpose: "message" }
    ] as const)
      expect(
        sign({ purpose: "typed_data", source, typedData: envelope })
      ).toEqual({ purpose: "typed_data", source, typedData: envelope })
    expect(() =>
      sign({
        purpose: "typed_data",
        source: { message: "text", messageFormat: "hex", purpose: "message" },
        typedData: envelope
      })
    ).toThrow("Root source message")
    // The message by itself is no request: the passkey would sign its hash,
    // which the account accepts from no one.
    expect(() =>
      sign({
        message: "Sign in to app",
        messageFormat: "text",
        purpose: "message"
      })
    ).toThrow("unknown field")
    expect(() => sign({ purpose: "message" })).toThrow()
  })

  it("takes only hex of whole bytes in a root request", () => {
    const sign = (request: SliceWalletProtocolValue) =>
      parseSliceWalletCeremonyRootSignRequest({
        account,
        chainId: 8453,
        nonce,
        request,
        type: "slice-wallet:root-sign-request",
        version: 1
      }).request
    const envelope = (prefixed: string) => ({
      domain: {
        chainId: 8453,
        name: "Kernel",
        verifyingContract: account,
        version: "0.4.0"
      },
      message: { prefixed },
      primaryType: "PersonalSign",
      types: { PersonalSign: [{ name: "prefixed", type: "bytes" }] }
    })
    const message = (hex: string, prefixed = "0x1234") => ({
      purpose: "typed_data",
      source: { message: hex, messageFormat: "hex", purpose: "message" },
      typedData: envelope(prefixed)
    })
    expect(sign(message("0x68656c6c6f"))).toMatchObject({
      source: { message: "0x68656c6c6f" }
    })
    // Decoded it reads "\nhello"; hashed, its digits shift by one.
    expect(() => sign(message("0xa68656c6c6f"))).toThrow(
      "Root source message must have an even number of hex digits."
    )
    expect(() => sign(message("0x68656c6c6f", "0x123"))).toThrow(
      "Root typed-data bytes must have an even number of hex digits."
    )

    const application = (data: string, id: string) => ({
      domain: { chainId: 8453, name: "Notes" },
      message: { note: { data, id } },
      primaryType: "Entry",
      types: {
        Entry: [{ name: "note", type: "Note" }],
        Note: [
          { name: "data", type: "bytes" },
          { name: "id", type: "bytes4" }
        ]
      }
    })
    const typedData = (data: string, id: string) => ({
      purpose: "typed_data",
      source: {
        purpose: "application_typed_data",
        typedDataJson: JSON.stringify(application(data, id))
      },
      typedData: envelope("0x1234")
    })
    expect(sign(typedData("0x0abc", "0x12345678"))).toMatchObject({
      source: { purpose: "application_typed_data" }
    })
    for (const [data, id] of [
      ["0xabc", "0x12345678"],
      ["0x0abc", "0x1234567"]
    ] as const)
      expect(() => sign(typedData(data, id))).toThrow(
        "Application typed data bytes must have an even number of hex digits."
      )

    const userOperation = {
      callData: "0x1234",
      callGasLimit: 1n,
      maxFeePerGas: 2n,
      maxPriorityFeePerGas: 1n,
      nonce: 3n,
      preVerificationGas: 4n,
      sender: account,
      verificationGasLimit: 5n
    }
    for (const [field, label] of [
      ["callData", "User operation calldata"],
      ["factoryData", "User operation factory data"],
      ["paymasterData", "User operation paymaster data"]
    ] as const)
      expect(() =>
        sign({
          purpose: "user_operation",
          userOperation: { ...userOperation, [field]: "0x123" }
        })
      ).toThrow(`${label} must have an even number of hex digits.`)
    // A value one digit short of its length is not that length.
    expect(() =>
      parseSliceWalletCeremonyRootSignRequest({
        account,
        chainId: 8453,
        nonce: nonce.slice(0, -1),
        request: { purpose: "user_operation", userOperation },
        type: "slice-wallet:root-sign-request",
        version: 1
      })
    ).toThrow("Ceremony nonce must have an even number of hex digits.")
  })
})
