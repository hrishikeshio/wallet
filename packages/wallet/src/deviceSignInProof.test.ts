import { describe, expect, test } from "bun:test"
import { erc6492BootstrapFactoryAbi } from "@slicekit/abi/wallet"
import {
  decodeFunctionData,
  type Hex,
  keccak256,
  parseErc6492Signature,
  size,
  toHex,
  zeroAddress
} from "viem"
import { toAccount } from "viem/accounts"
import { getSliceWalletDeviceApprovalChallenge } from "./deviceApproval"
import { buildSliceWalletDeviceSignInProof } from "./deviceSignInProof"
import { toSliceWalletDeviceSigner } from "./deviceValidator"
import { serializeKernelErc6492Signature } from "./kernel/erc6492Bootstrap"
import { signKernelPermissionTypedData } from "./kernel/signatures"
import { encodeSliceWalletWebAuthnAssertion } from "./p256"
import { parseSliceWalletAccountSignature } from "./protocol/accountSignature"
import { sliceWalletKernelAddresses } from "./protocol/constants"
import {
  getSliceWalletDeviceInstallNonceKey,
  getSliceWalletDevicePermissionData
} from "./protocol/devicePermission"
import {
  getKernelPermissionInstalls,
  kernelFactoryAbi,
  kernelInstallByApprovalAbi
} from "./protocol/kernel"
import { decompressKernelErc6492BootstrapCalldata } from "./protocol/kernel/calldataCompression"
import {
  buildRecoveryPermissionInitConfig,
  createSliceWalletRecoveryKeyGuardians
} from "./protocol/recovery"
import { withUndeployedSliceFactories } from "./protocol/test/undeployedSliceFactories"
import {
  encodeSliceWalletPasskeyApproval,
  getSliceWalletRootConfigurationHash,
  sliceWalletRootCreationSalt
} from "./protocol/weightedRoot"
import {
  getSliceWalletAccountCreation,
  SliceWalletAccountCreationError
} from "./rotation/creation"
import {
  permissionSignature,
  placeholderAssertion,
  signInAccount,
  signInApproval,
  signInChainId,
  signInCreation,
  signInDevice,
  signInDevicePermissionId,
  signInDeviceSignature,
  signInRoot,
  signInRootSignature
} from "./test/deviceSignIn"

const chainId = signInChainId
const given = {
  account: signInAccount,
  approval: signInApproval,
  chainId,
  credential: signInDevice,
  signature: signInDeviceSignature
} as const
const installNonce =
  getSliceWalletDeviceInstallNonceKey({
    permissionId: signInDevicePermissionId
  }) << 64n
const devicePackages = getKernelPermissionInstalls(
  getSliceWalletDevicePermissionData(signInDevice)
)

/** A preparation's hand-in, taken apart. */
const decodeHandIn = (data: Hex) =>
  decodeFunctionData({ abi: kernelInstallByApprovalAbi, data }).args

describe("a device passkey's sign-in proof", () => {
  // The same literals as DeviceSignInProof.t.sol's
  // testTheWalletSdksSignInProofEncodingIsTheOneTheVerifiersTake, whose
  // helpers build what viem's validator and DelegationVerifier take in that
  // suite, with Solady's own compressor.
  test("is the bytes the contract tests build, in both layouts", () => {
    expect(signInAccount).toBe("0x4f3ec07B1a6c5C1d9101FFa481ad3D2d6A74d914")
    const throughHelper = buildSliceWalletDeviceSignInProof({
      ...given,
      creation: signInCreation
    })
    expect(size(throughHelper)).toBe(1216)
    expect(keccak256(throughHelper)).toBe(
      "0x6296d3fc5897c012095a9d231e2c78caece82f593df498a47a99d6a9047658a5"
    )
    const toTheAccount = buildSliceWalletDeviceSignInProof(given)
    expect(size(toTheAccount)).toBe(1920)
    expect(keccak256(toTheAccount)).toBe(
      "0x5df5014e3d210712e97e92873e241f095526f1d70fcb15bd96e6d74b93feaf10"
    )
  })

  test("goes through the bootstrap factory with the account's creation", () => {
    const proof = parseErc6492Signature(
      buildSliceWalletDeviceSignInProof({ ...given, creation: signInCreation })
    )
    expect(proof.address).toBe(
      sliceWalletKernelAddresses.erc6492BootstrapFactory
    )
    // The device's own signature, as it was given.
    expect(proof.signature).toBe(signInDeviceSignature)
    const call = decodeFunctionData({
      abi: erc6492BootstrapFactoryAbi,
      data: decompressKernelErc6492BootstrapCalldata(proof.data as Hex)
    })
    if (call.functionName !== "deployAndCall")
      throw new Error(`Unexpected bootstrap call: ${call.functionName}.`)
    const [packages, index, handIn] = call.args
    // The creation: what KernelFactory's deploy call names.
    expect([packages, index]).toEqual(
      decodeFunctionData({
        abi: kernelFactoryAbi,
        data: signInCreation.factoryData
      }).args as never
    )
    // The hand-in: the approval, checked without a chain id, at the first
    // nonce of the device's own key.
    expect(decodeHandIn(handIn)).toEqual([
      true,
      installNonce,
      devicePackages as never,
      signInApproval.signature
    ])
    expect(toHex(installNonce, { size: 32 })).toBe(
      "0x01f2fd7058000000000000000000000000000000000000000000000000000000"
    )
  })

  test("goes to the account itself without a creation", () => {
    const proof = parseErc6492Signature(
      buildSliceWalletDeviceSignInProof(given)
    )
    expect(proof.address).toBe(signInAccount)
    expect(proof.signature).toBe(signInDeviceSignature)
    expect(decodeHandIn(proof.data as Hex)).toEqual([
      true,
      installNonce,
      devicePackages as never,
      signInApproval.signature
    ])
    // It names no bootstrap factory, so any chain's deployment builds it.
    expect(buildSliceWalletDeviceSignInProof({ ...given, chainId: 8453 })).toBe(
      buildSliceWalletDeviceSignInProof(given)
    )
  })

  test("hands in the approval it is given, at that approval's index", () => {
    const approval = { ...signInApproval, index: 3 }
    for (const creation of [signInCreation, undefined]) {
      const read = parseSliceWalletAccountSignature({
        account: signInAccount,
        signature: buildSliceWalletDeviceSignInProof({
          ...given,
          approval,
          ...(creation === undefined ? {} : { creation })
        })
      })
      expect(read).toMatchObject({
        kind: "device",
        proof: {
          approvalIndex: 3,
          installNonce:
            getSliceWalletDeviceInstallNonceKey({
              approvalIndex: 3,
              permissionId: signInDevicePermissionId
            }) << 64n
        }
      })
    }
  })

  test("goes through the bootstrap factory on every production chain", () => {
    // Slice deployed it on each of them on 2026-11-12; the proof reads no
    // chain, so it is the same bytes everywhere.
    const local = buildSliceWalletDeviceSignInProof({
      ...given,
      creation: signInCreation
    })
    for (const chain of [1, 10, 8453, 42161]) {
      const creation = getSliceWalletAccountCreation({
        chainId: chain,
        credential: signInRoot,
        index: 0n
      })
      expect(creation).toEqual(signInCreation)
      const proof = buildSliceWalletDeviceSignInProof({
        ...given,
        chainId: chain,
        creation
      })
      expect(parseErc6492Signature(proof).address).toBe(
        "0x2A0937A0b159B78E0c28944d98a96685882E9c40"
      )
      expect(proof).toBe(local)
    }
  })

  test("refuses the creation where the chain has no bootstrap factory deployed", async () => {
    // Base's manifest before Slice deployed there, as every chain added later
    // starts: the address, without its runtime.
    await withUndeployedSliceFactories(8453, () => {
      expect(() =>
        buildSliceWalletDeviceSignInProof({
          ...given,
          chainId: 8453,
          creation: signInCreation
        })
      ).toThrow(
        "No Slice bootstrap factory is provisioned on chain 8453, so a sign-in proof cannot carry the account's creation there."
      )
      // Without the creation, the account itself takes the approval.
      expect(
        parseErc6492Signature(
          buildSliceWalletDeviceSignInProof({ ...given, chainId: 8453 })
        ).address
      ).toBe(signInAccount)
    })
  })

  test("refuses a creation that is not the account's", () => {
    const build = (creation: typeof signInCreation) => () =>
      buildSliceWalletDeviceSignInProof({ ...given, creation })
    // Another factory than this chain's KernelFactory.
    expect(
      build({
        ...signInCreation,
        factory: sliceWalletKernelAddresses.erc6492BootstrapFactory
      })
    ).toThrow(SliceWalletAccountCreationError)
    // Another index: it derives another account.
    const elsewhere = getSliceWalletAccountCreation({
      chainId,
      credential: signInRoot,
      index: 1n
    })
    expect(build(elsewhere)).toThrow("names another account")
    expect(build({ ...elsewhere, account: signInAccount })).toThrow(
      "does not derive the account"
    )
    // Bytes after KernelFactory's call.
    expect(
      build({
        ...signInCreation,
        factoryData: `${signInCreation.factoryData}00`
      })
    ).toThrow("not KernelFactory's deploy call")
  })

  test("refuses a signature that is not the device's own", () => {
    const build = (signature: Hex) => () =>
      buildSliceWalletDeviceSignInProof({
        ...given,
        creation: signInCreation,
        signature
      })
    for (const signature of [
      // The root's.
      signInRootSignature,
      // Another permission's.
      permissionSignature(
        "0xf2fd7059",
        placeholderAssertion("bb", "grant", 7n, 8n)
      ),
      // The device's, already inside the account's creation.
      serializeKernelErc6492Signature({
        factory: signInCreation.factory,
        factoryData: signInCreation.factoryData,
        kernelFactory: sliceWalletKernelAddresses.factory,
        signature: signInDeviceSignature
      }),
      "0x"
    ] as Hex[])
      expect(build(signature)).toThrow("the device passkey's own signature")
  })

  test("refuses an approval that is not one", () => {
    const build = (approval: unknown) => () =>
      buildSliceWalletDeviceSignInProof({
        ...given,
        approval: approval as never
      })
    expect(build({ ...signInApproval, index: -1 })).toThrow(
      "integer from 0 to 3"
    )
    expect(build({ ...signInApproval, signature: "0x1234" })).toThrow(
      "not a passkey approval"
    )
    expect(build({ ...signInApproval, root: undefined })).toThrow(
      "not an object naming its root"
    )
  })
})

/**
 * A sign-in grant as Slice ID's own session signs it, and the widest
 * assertions the grant's signature bound was measured with: a 267-byte top
 * origin, Chrome's padding member, an unknown client member and 175 bytes of
 * authenticator data. Their size is what matters here, not their validity.
 */
describe("a sign-in proof's size", () => {
  const origin = "https://id.slice.so"
  const grant = {
    domain: {
      chainId: 1,
      name: "ERC-8128 Delegation",
      verifyingContract: "0x00000000000000000000000000000000000d3134",
      version: "1"
    },
    message: {
      audienceScopes: [
        {
          audience: "https://api.slice.so",
          scopes: ["base", "id:session:manage"]
        }
      ],
      delegate: `urn:ietf:params:oauth:jwk-thumbprint:sha-256:${"A".repeat(43)}`,
      delegateProfile: "ecdsa-p256-sha256",
      epoch: 0n,
      id: `0x${"11".repeat(32)}`,
      issuer: `eip155:1:0x${"22".repeat(20)}`,
      maxRequestValiditySeconds: 60,
      parentGrantHash: `0x${"00".repeat(32)}`,
      remainingDelegations: 1,
      requiredComponents: ["@authority", "@method", "@path"],
      validAfter: 0n,
      validUntil: 1_900_000_000n
    },
    primaryType: "Delegation",
    types: {
      AudienceScope: [
        { name: "audience", type: "string" },
        { name: "scopes", type: "string[]" }
      ],
      Delegation: [
        { name: "issuer", type: "string" },
        { name: "delegate", type: "string" },
        { name: "audienceScopes", type: "AudienceScope[]" },
        { name: "id", type: "bytes32" },
        { name: "epoch", type: "uint64" },
        { name: "validAfter", type: "uint64" },
        { name: "validUntil", type: "uint64" },
        { name: "maxRequestValiditySeconds", type: "uint32" },
        { name: "remainingDelegations", type: "uint32" },
        { name: "delegateProfile", type: "string" },
        { name: "requiredComponents", type: "string[]" },
        { name: "parentGrantHash", type: "bytes32" }
      ]
    }
  } as const
  const challengeOf = (hash: Hex) =>
    Buffer.from(hash.slice(2), "hex").toString("base64url")
  /** A typical assertion's parts: what a browser's passkey returns. */
  const typicalParts = (challenge: Hex) => ({
    authenticatorData: `0x${"cd".repeat(32)}0500000000` as Hex,
    clientDataJSON: JSON.stringify({
      type: "webauthn.get",
      challenge: challengeOf(challenge),
      origin,
      crossOrigin: false
    }),
    r: BigInt(`0x${"1b".repeat(32)}`),
    s: BigInt(`0x${"2c".repeat(32)}`)
  })
  /** The widest assertion's parts a passkey returns. */
  const widestParts = (challenge: Hex) => ({
    authenticatorData: `0x${"ab".repeat(175)}` as Hex,
    clientDataJSON: JSON.stringify({
      type: "webauthn.get",
      challenge: challengeOf(challenge),
      origin,
      crossOrigin: true,
      topOrigin: `https://${"a".repeat(267 - 8)}`,
      other_keys_can_be_added_here:
        "do not compare clientDataJSON against a template. See https://goo.gl/yabPex",
      unknownClientMember: "an-unknown-member-a-client-may-add"
    }),
    r: (1n << 255n) - 19n,
    s: (1n << 254n) - 3n
  })
  const root = {
    credentialIdHash: `0x${"a1".repeat(32)}`,
    publicKey: `0x04${"1a".repeat(64)}`
  } as const
  const device = {
    credentialIdHash: `0x${"d1".repeat(32)}`,
    publicKey: `0x04${"2b".repeat(64)}`
  } as const

  /**
   * Both layouts' sizes, for an account created with a recovery method: the
   * device's assertions in its WebAuthn signer's encoding, the root's
   * approval of it in the weighted modules' packed form.
   */
  const measure = async (
    parts: (challenge: Hex) => {
      authenticatorData: Hex
      clientDataJSON: string
      r: bigint
      s: bigint
    }
  ) => {
    const assertion = (challenge: Hex) =>
      encodeSliceWalletWebAuthnAssertion({
        ...parts(challenge),
        responseTypeLocation: 1n,
        usePrecompiled: false
      })
    const { initConfig } = await buildRecoveryPermissionInitConfig({
      chainId,
      recoveryGuardians: createSliceWalletRecoveryKeyGuardians(
        "0x0000000000000000000000000000000000000abc"
      )
    })
    const creation = getSliceWalletAccountCreation({
      chainId,
      credential: root,
      index: 0n,
      initConfig
    })
    const { account } = creation
    const signature = await signKernelPermissionTypedData({
      account,
      chainId,
      permission: {
        ...getSliceWalletDevicePermissionData(device),
        signer: toSliceWalletDeviceSigner({
          account: toAccount({
            address: zeroAddress,
            signMessage: async ({ message }) =>
              assertion((message as { raw: Hex }).raw),
            signTransaction: async () => "0x",
            signTypedData: async () => "0x"
          }),
          credential: device
        })
      },
      source: grant as never
    })
    const configuration = getSliceWalletRootConfigurationHash({
      publicKey: root.publicKey,
      salt: sliceWalletRootCreationSalt
    })
    const challenge = getSliceWalletDeviceApprovalChallenge({
      account,
      approvalIndex: 0,
      configuration,
      credential: device
    })
    const proof = {
      account,
      approval: {
        configuration,
        index: 0,
        root,
        signature: encodeSliceWalletPasskeyApproval({
          ...parts(challenge),
          challenge,
          publicKey: root.publicKey
        })
      },
      chainId,
      credential: device,
      signature
    }
    return {
      throughHelper: size(
        buildSliceWalletDeviceSignInProof({ ...proof, creation })
      ),
      toTheAccount: size(buildSliceWalletDeviceSignInProof(proof))
    }
  }

  // A grant reserves 4,096 bytes for its issuer's signature.
  test("stays under 4,096 bytes with the widest assertions", async () => {
    expect(await measure(typicalParts)).toEqual({
      throughHelper: 2_112,
      toTheAccount: 2_368
    })
    expect(await measure(widestParts)).toEqual({
      throughHelper: 3_200,
      toTheAccount: 3_552
    })
  })
})
