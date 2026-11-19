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
import { multicall } from "viem/actions"
import { assertSliceWalletExecutionSafety } from "./executionSafety"
import { createKernelV4Account } from "./kernel/account"
import { encodeSliceWalletRootValidatorData } from "./protocol/accountPrediction"
import { sliceWalletDevelopmentChainIds } from "./protocol/chains"
import { normalizeSliceWalletUserOperation } from "./protocol/execution/utils/normalizeUserOperation"
import type {
  SliceKernelSignatureContext,
  SliceKernelValidator,
  SliceWalletRegisteredRootCredential
} from "./protocol/index"
import { resolveSliceWalletDeployment } from "./protocol/kernel"
import {
  encodeSliceWalletPasskeyApproval,
  getSliceWalletRootApprovalHash,
  getSliceWalletRootStateReads,
  parseSliceWalletRootState,
  toSliceWalletRootConfiguration
} from "./protocol/weightedRoot"
import type {
  CreateSliceWalletRegisteredKernelAccountParameters,
  SliceWalletPasskeyAssertion,
  SliceWalletPublicClient,
  SliceWalletRootSigner
} from "./types/account"

const missingRootSigner: SliceWalletRootSigner = async () => {
  throw new Error("A visible Slice ID root ceremony is required.")
}

/**
 * The account's root on a chain, in one call: the owner that holds it alone
 * (null where it has none or several) and the configuration hash approvals
 * sign (zero where none is installed, as for an account without code:
 * `toSliceWalletRootConfiguration` gives its creation's).
 */
export const getSliceWalletRoot = async ({
  account,
  chainId,
  factoryVersion,
  client
}: {
  account: Address
  chainId: number
  factoryVersion?: string
  client: SliceWalletPublicClient
}) => {
  const deployment = resolveSliceWalletDeployment({ chainId, factoryVersion })
  const [owner, configuration] = await multicall(client, {
    allowFailure: false,
    contracts: getSliceWalletRootStateReads({
      account,
      validator: deployment.rootValidator
    })
  })
  return parseSliceWalletRootState([owner, configuration])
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

const sliceWalletDevelopmentWebAuthnDummySignature =
  encodeSliceWalletWebAuthnDummySignature({
    origin: "http://localhost",
    rpIdHash:
      "0x49960de5880e8c687434170f6476605b8fe4aeb9a28632c7995cf3ba831d9763"
  })

export const getSliceWalletWebAuthnDummySignature = (chainId: number) =>
  sliceWalletDevelopmentChainIds.includes(
    chainId as (typeof sliceWalletDevelopmentChainIds)[number]
  )
    ? sliceWalletDevelopmentWebAuthnDummySignature
    : sliceWalletWebAuthnDummySignature

/**
 * A root approval for estimation: a passkey approval in the packed form, at
 * the largest size a real assertion has, from a valid key whose signature
 * fails, so the validator spends what a real approval costs and soft-fails.
 */
const encodeSliceWalletRootDummySignature = (origin: string, rpIdHash: Hex) => {
  const clientDataTail = toHex(getSliceWalletEstimationClientDataTail(origin))
  return concat([
    "0x01",
    "0x036b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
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
    numberToHex(size(clientDataTail), { size: 2 }),
    clientDataTail
  ])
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
 * A root signer for a passkey this code holds (a recovery's, a script's): it
 * reads the root's configuration hash on the chain, signs the approval the
 * validator checks and packs it. The account is the request's (the
 * operation's sender, or Kernel's domain for typed data). A Slice ID
 * ceremony needs none: it reads the configuration and wraps Kernel's hash
 * itself.
 */
export const createSliceWalletLocalRootSigner =
  ({
    chainId,
    client,
    factoryVersion,
    publicKey,
    rootConfiguration,
    sign
  }: {
    chainId: number
    client: SliceWalletPublicClient
    factoryVersion?: string
    publicKey: Hex
    /** The root's configuration hash, when known: no read then. */
    rootConfiguration?: Hex
    /** The passkey's WebAuthn assertion of `challenge`. */
    sign: (challenge: Hex) => Promise<SliceWalletPasskeyAssertion>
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
    const configuration =
      rootConfiguration ??
      toSliceWalletRootConfiguration({
        publicKey,
        read: (
          await getSliceWalletRoot({
            account,
            chainId,
            client,
            factoryVersion
          })
        ).configuration
      })
    const challenge = getSliceWalletRootApprovalHash({
      chainId,
      configuration,
      hash,
      ...(request.purpose === "user_operation"
        ? { nonce: request.userOperation.nonce }
        : {}),
      validator: deployment.rootValidator
    })
    return encodeSliceWalletPasskeyApproval({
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
