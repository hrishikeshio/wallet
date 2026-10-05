import {
  type Address,
  bytesToBigInt,
  encodeAbiParameters,
  type Hex,
  hexToBytes,
  toHex
} from "viem"
import type { UserOperation } from "viem/account-abstraction"
import { readContract } from "viem/actions"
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
import type {
  CreateSliceWalletRegisteredKernelAccountParameters,
  SliceWalletPublicClient,
  SliceWalletRootSigner
} from "./types/account"

const missingRootSigner: SliceWalletRootSigner = async () => {
  throw new Error("A visible Slice ID root ceremony is required.")
}

export const sliceWalletRootValidatorStorageAbi = [
  {
    inputs: [{ name: "kernel", type: "address" }],
    name: "webAuthnValidatorStorage",
    outputs: [
      { name: "pubKeyX", type: "uint256" },
      { name: "pubKeyY", type: "uint256" }
    ],
    stateMutability: "view",
    type: "function"
  }
] as const

export const parseSliceWalletUncompressedPublicKey = (publicKey: Hex) => {
  const bytes = hexToBytes(publicKey)
  if (bytes.length !== 65 || bytes[0] !== 4) {
    throw new Error("Expected an uncompressed P-256 root public key.")
  }
  return {
    x: bytesToBigInt(bytes.slice(1, 33)),
    y: bytesToBigInt(bytes.slice(33, 65))
  }
}

export const getSliceWalletRootValidatorPublicKey = async ({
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
  const [x, y] = await readContract(client, {
    abi: sliceWalletRootValidatorStorageAbi,
    address: deployment.rootValidator,
    args: [account],
    functionName: "webAuthnValidatorStorage"
  })
  return x === 0n && y === 0n ? null : { x, y }
}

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
  clientDataJSON,
  rpIdHash
}: {
  clientDataJSON: string
  rpIdHash: Hex
}) =>
  encodeAbiParameters(sliceWalletWebAuthnDummySignatureParameters, [
    `${rpIdHash}1d00000000`,
    clientDataJSON,
    1n,
    44941127272049826721201904734628716258498742255959991581049806490182030242267n,
    9910254599581058084911561569808925251374718953855182016200087235935345969636n,
    false
  ])

export const sliceWalletWebAuthnDummySignature =
  encodeSliceWalletWebAuthnDummySignature({
    clientDataJSON:
      '{"type":"webauthn.get","challenge":"tbxXNFS9X_4Byr1cMwqKrIGB-_30a0QhZ6y7ucM0BOE","origin":"https://id.slice.so","crossOrigin":false}',
    rpIdHash:
      "0x13085a59125258551c2c6c1a9a2dfe55b47f15da2771433e9280f0083916e2a4"
  })

const sliceWalletDevelopmentWebAuthnDummySignature =
  encodeSliceWalletWebAuthnDummySignature({
    clientDataJSON:
      '{"type":"webauthn.get","challenge":"tbxXNFS9X_4Byr1cMwqKrIGB-_30a0QhZ6y7ucM0BOE","origin":"http://localhost","crossOrigin":false}',
    rpIdHash:
      "0x49960de5880e8c687434170f6476605b8fe4aeb9a28632c7995cf3ba831d9763"
  })

export const getSliceWalletWebAuthnDummySignature = (chainId: number) =>
  sliceWalletDevelopmentChainIds.includes(
    chainId as (typeof sliceWalletDevelopmentChainIds)[number]
  )
    ? sliceWalletDevelopmentWebAuthnDummySignature
    : sliceWalletWebAuthnDummySignature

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
    getStubSignature: async () => getSliceWalletWebAuthnDummySignature(chainId),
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
