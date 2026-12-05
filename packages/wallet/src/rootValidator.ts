import {
  type Address,
  concat,
  encodeAbiParameters,
  type Hex,
  hexToBigInt,
  numberToHex,
  size,
  slice,
  toHex
} from "viem"
import type { UserOperation, WebAuthnAccount } from "viem/account-abstraction"
import { assertSliceWalletExecutionSafety } from "./executionSafety"
import { createKernelV4Account } from "./kernel/account"
import { encodeSliceWalletRootValidatorData } from "./protocol/accountPrediction"
import { readSliceWalletRoot } from "./protocol/authorization"
import { sliceWalletDevelopmentChainIds } from "./protocol/chains"
import {
  encodeSliceWalletCompositeSignature,
  getSliceWalletCompositeKeyDigest,
  getSliceWalletCompositeKeySigner
} from "./protocol/compositeKey"
import { normalizeSliceWalletUserOperation } from "./protocol/execution/utils/normalizeUserOperation"
import type {
  SliceKernelSignatureContext,
  SliceKernelValidator,
  SliceWalletRegisteredRootCredential
} from "./protocol/index"
import { resolveSliceWalletDeployment } from "./protocol/kernel"
import {
  sliceWalletLeanSphincsKeyBytes,
  sliceWalletLeanSphincsSignatureBytes
} from "./protocol/leanSphincs"
import {
  encodeSliceWalletOwnerKey,
  getSliceWalletOwnerCompositeKey
} from "./protocol/ownerKey"
import { encodeSliceWalletKeyApproval } from "./protocol/weightedApproval"
import {
  encodeSliceWalletRootApproval,
  getSliceWalletRootApprovalHash,
  getSliceWalletRootInstallHash,
  sliceWalletRootCreationSalt
} from "./protocol/weightedRoot"
import { getSliceWalletRootVerificationGas } from "./rotation/estimate"
import type {
  CreateSliceWalletRegisteredKernelAccountParameters,
  SliceWalletOwnerSigner,
  SliceWalletPasskeyAssertion,
  SliceWalletPublicClient,
  SliceWalletRootSigner
} from "./types/account"

const missingRootSigner: SliceWalletRootSigner = async () => {
  throw new Error("A visible Slice ID root ceremony is required.")
}

/**
 * The client data after the challenge in an estimation approval, at the
 * longest a prompt makes it: in a dialog another site embeds
 * (`crossOrigin`, with a top origin up to 64 characters long), and with
 * the key Chrome adds to some assertions. The signed operation is then
 * never larger than the one its gas was estimated for, whose
 * preVerificationGas grows with every byte.
 */
const getSliceWalletEstimationClientDataTail = (origin: string) =>
  `","origin":"${origin}","crossOrigin":true,"topOrigin":"https://${"0".repeat(56)}","other_keys_can_be_added_here":"do not compare clientDataJSON against a template. See https://goo.gl/yabPex"}`

// The fixed coordinates are deliberately invalid for authorization but
// preserve realistic P-256 verification gas during bundler estimation.
const sliceWalletWebAuthnDummySignatureParameters = [
  { name: "authenticatorData", type: "bytes" },
  { name: "clientDataJSON", type: "string" },
  { name: "responseTypeLocation", type: "uint256" },
  { name: "r", type: "uint256" },
  { name: "s", type: "uint256" },
  { name: "usePrecompiled", type: "bool" }
] as const

const encodeSliceWalletWebAuthnDummySignature = ({
  origin,
  rpIdHash
}: {
  origin: string
  rpIdHash: Hex
}) =>
  encodeAbiParameters(sliceWalletWebAuthnDummySignatureParameters, [
    `${rpIdHash}1d00000000`,
    `{"type":"webauthn.get","challenge":"tbxXNFS9X_4Byr1cMwqKrIGB-_30a0QhZ6y7ucM0BOE${getSliceWalletEstimationClientDataTail(origin)}`,
    1n,
    44941127272049826721201904734628716258498742255959991581049806490182030242267n,
    9910254599581058084911561569808925251374718953855182016200087235935345969636n,
    false
  ])

export const sliceWalletWebAuthnDummySignature =
  encodeSliceWalletWebAuthnDummySignature({
    origin: "https://id.slice.so",
    rpIdHash:
      "0x13085a59125258551c2c6c1a9a2dfe55b47f15da2771433e9280f0083916e2a4"
  })

/**
 * A root approval for estimation, as long as an owner's real one: one
 * approval, its signer a composite key's length (`getSliceWalletOwnerCompositeKey`)
 * and its signature both keys' (its passkey's at the largest an assertion
 * is, then its leanSPHINCS key's), each after its index and length, but by
 * a signer no root holds: the validator refuses it without calling a
 * verifier. An approval before the last that fails reverts the operation,
 * and no estimate can make a signature that passes, so the validator
 * soft-fails on this one and the root's verification gas is fixed
 * (`getSliceWalletRootVerificationGas`), never estimated.
 */
const encodeSliceWalletRootDummySignature = (origin: string, rpIdHash: Hex) => {
  const clientDataTail = toHex(getSliceWalletEstimationClientDataTail(origin))
  const signature = encodeSliceWalletCompositeSignature([
    {
      index: 0,
      signature: concat([
        numberToHex(
          44941127272049826721201904734628716258498742255959991581049806490182030242267n,
          { size: 32 }
        ),
        numberToHex(
          9910254599581058084911561569808925251374718953855182016200087235935345969636n,
          { size: 32 }
        ),
        numberToHex(37, { size: 2 }),
        `${rpIdHash}1d00000000`,
        clientDataTail
      ])
    },
    {
      index: 1,
      signature: `0x${"ff".repeat(sliceWalletLeanSphincsSignatureBytes)}`
    }
  ])
  // An owner's signer, of any owner: only its length counts.
  const signer = getSliceWalletCompositeKeySigner(
    getSliceWalletOwnerCompositeKey(
      encodeSliceWalletOwnerKey({
        leanSphincs: `0x${"ff".repeat(sliceWalletLeanSphincsKeyBytes)}`,
        passkey: `0x04${"ff".repeat(64)}`
      })
    )
  )
  // No byte is zero, so its call data costs at least what a real approval's
  // does.
  return encodeSliceWalletKeyApproval({
    signature: `0x${"ff".repeat(size(signature))}`,
    signer: `0x${"ff".repeat(size(signer))}`
  })
}

const sliceWalletRootDummySignature = encodeSliceWalletRootDummySignature(
  "https://id.slice.so",
  "0x13085a59125258551c2c6c1a9a2dfe55b47f15da2771433e9280f0083916e2a4"
)

const sliceWalletDevelopmentRootDummySignature =
  encodeSliceWalletRootDummySignature(
    "http://localhost",
    "0x49960de5880e8c687434170f6476605b8fe4aeb9a28632c7995cf3ba831d9763"
  )

/** The root's estimation approval on `chainId`. */
export const getSliceWalletRootDummySignature = (chainId: number) =>
  sliceWalletDevelopmentChainIds.includes(
    chainId as (typeof sliceWalletDevelopmentChainIds)[number]
  )
    ? sliceWalletDevelopmentRootDummySignature
    : sliceWalletRootDummySignature

export const toSliceWalletUnsignedUserOperation = (
  prepared: UserOperation<"0.9">
) => {
  const userOperation = normalizeSliceWalletUserOperation(prepared)
  return {
    callData: userOperation.callData,
    callGasLimit: userOperation.callGasLimit,
    ...(userOperation.factory === undefined
      ? {}
      : { factory: userOperation.factory }),
    ...(userOperation.factoryData === undefined
      ? {}
      : { factoryData: userOperation.factoryData }),
    maxFeePerGas: userOperation.maxFeePerGas,
    maxPriorityFeePerGas: userOperation.maxPriorityFeePerGas,
    nonce: userOperation.nonce,
    ...(userOperation.paymaster === undefined
      ? {}
      : { paymaster: userOperation.paymaster }),
    ...(userOperation.paymasterData === undefined
      ? {}
      : { paymasterData: userOperation.paymasterData }),
    ...(userOperation.paymasterPostOpGasLimit === undefined
      ? {}
      : { paymasterPostOpGasLimit: userOperation.paymasterPostOpGasLimit }),
    ...(userOperation.paymasterSignature === undefined
      ? {}
      : { paymasterSignature: userOperation.paymasterSignature }),
    ...(userOperation.paymasterVerificationGasLimit === undefined
      ? {}
      : {
          paymasterVerificationGasLimit:
            userOperation.paymasterVerificationGasLimit
        }),
    preVerificationGas: userOperation.preVerificationGas,
    sender: userOperation.sender,
    verificationGasLimit: userOperation.verificationGasLimit
  }
}

const normalizeMessageRequest = (
  context: Extract<SliceKernelSignatureContext, { purpose: "message" }>
) =>
  typeof context.message === "string"
    ? { message: context.message, messageFormat: "text" as const }
    : {
        message:
          typeof context.message.raw === "string"
            ? context.message.raw
            : toHex(context.message.raw),
        messageFormat: "hex" as const
      }

const stringifyTypedData = (
  value: Extract<
    SliceKernelSignatureContext,
    { purpose: "typed_data" }
  >["source"]
) =>
  JSON.stringify(value, (_key, item) =>
    typeof item === "bigint" ? item.toString() : item
  )

export const createSliceWalletRootValidator = ({
  chainId,
  credential,
  factoryVersion,
  rootSigner = missingRootSigner
}: {
  chainId: number
  credential: SliceWalletRegisteredRootCredential
  factoryVersion?: string
  rootSigner?: SliceWalletRootSigner
}): SliceKernelValidator => {
  const deployment = resolveSliceWalletDeployment({ chainId, factoryVersion })
  return {
    address: deployment.rootValidator,
    getVerificationGas: (creation) =>
      getSliceWalletRootVerificationGas({ chainId, creation }),
    getEnableData: async () => encodeSliceWalletRootValidatorData(credential),
    getStubSignature: async () => getSliceWalletRootDummySignature(chainId),
    signHash: async (hash, context) => {
      if (context.purpose === "user_operation") {
        const userOperation = toSliceWalletUnsignedUserOperation(
          context.userOperation
        )
        assertSliceWalletExecutionSafety({ chainId, userOperation })
        return rootSigner(hash, "user_operation", {
          purpose: "user_operation",
          userOperation
        })
      }
      if (context.purpose === "message") {
        return rootSigner(hash, "typed_data", {
          purpose: "typed_data",
          source: { purpose: "message", ...normalizeMessageRequest(context) },
          typedData: context.typedData
        })
      }
      return rootSigner(hash, "typed_data", {
        purpose: "typed_data",
        source: {
          purpose: "application_typed_data",
          typedDataJson: stringifyTypedData(context.source)
        },
        typedData: context.typedData
      })
    }
  }
}

/** A WebAuthn account's signature of a challenge, as the passkey's assertion. */
export const toSliceWalletPasskeyAssertion = ({
  signature,
  webauthn
}: Awaited<
  ReturnType<WebAuthnAccount["sign"]>
>): SliceWalletPasskeyAssertion => ({
  authenticatorData: webauthn.authenticatorData,
  clientDataJSON: webauthn.clientDataJSON,
  r: hexToBigInt(slice(signature, 0, 32)),
  s: hexToBigInt(slice(signature, 32, 64))
})

/**
 * A root signer for an owner this code holds (a recovery's, a script's): it
 * reads the root's install hash on the chain, has both keys sign the
 * composite digest of what the root checks
 * (`getSliceWalletCompositeKeyDigest`) and packs the owner's approval.
 * Where the account has no code, the install hash is its creation's, with
 * this owner as its one owner (pass `rootInstallHash` for any other
 * creation). The account is the request's (the operation's sender, or
 * Kernel's domain for typed data). A Slice ID ceremony needs none: it reads
 * the install hash and wraps Kernel's hash itself.
 */
export const createSliceWalletLocalRootSigner =
  ({
    chainId,
    client,
    factoryVersion,
    publicKey,
    rootInstallHash,
    sign
  }: {
    chainId: number
    client: SliceWalletPublicClient
    factoryVersion?: string
    /** The owner's key. */
    publicKey: Hex
    /** The root's install hash, when known: no read then. */
    rootInstallHash?: Hex
    sign: SliceWalletOwnerSigner
  }): SliceWalletRootSigner =>
  async (hash, purpose, request) => {
    if (request === undefined || request.purpose !== purpose) {
      throw new Error("A root approval needs its request.")
    }
    const account =
      request.purpose === "user_operation"
        ? request.userOperation.sender
        : request.typedData.domain?.verifyingContract
    if (account === undefined) {
      throw new Error("The root request does not name its account.")
    }
    const deployment = resolveSliceWalletDeployment({ chainId, factoryVersion })
    const installHash =
      rootInstallHash ??
      (await readSliceWalletRoot({ account, chainId, client, owners: [] }))
        .installHash ??
      getSliceWalletRootInstallHash({
        owners: [{ publicKey }],
        salt: sliceWalletRootCreationSalt
      })
    const challenge = getSliceWalletCompositeKeyDigest({
      hash: getSliceWalletRootApprovalHash({
        chainId,
        hash,
        installHash,
        ...(request.purpose === "user_operation"
          ? { nonce: request.userOperation.nonce }
          : {}),
        validator: deployment.rootValidator
      })
    })
    return encodeSliceWalletRootApproval({
      ...(await sign(challenge)),
      challenge,
      publicKey
    })
  }

export const createSliceWalletRegisteredKernelAccount = async ({
  address,
  chainId,
  client,
  credential,
  factoryVersion,
  index = 0n,
  initConfig,
  rootSigner
}: CreateSliceWalletRegisteredKernelAccountParameters) => {
  const deployment = resolveSliceWalletDeployment({ chainId, factoryVersion })
  return createKernelV4Account({
    ...(address === undefined ? {} : { address }),
    client,
    entryPoint: deployment.entryPoint,
    ...(deployment.erc6492BootstrapFactory === undefined
      ? {}
      : {
          erc6492BootstrapFactory: deployment.erc6492BootstrapFactory
        }),
    factory: deployment.factory,
    implementation: deployment.implementation,
    staker: deployment.staker,
    ...(initConfig === undefined ? {} : { initialPackages: initConfig }),
    nonce: index,
    rootValidator: createSliceWalletRootValidator({
      chainId,
      credential,
      factoryVersion: deployment.profile.id,
      ...(rootSigner === undefined ? {} : { rootSigner })
    })
  })
}

export const getSliceWalletRegisteredKernelAccountAddress = async (
  parameters: CreateSliceWalletRegisteredKernelAccountParameters
): Promise<Address> =>
  (await createSliceWalletRegisteredKernelAccount(parameters)).address
