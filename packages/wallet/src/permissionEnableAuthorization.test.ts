import { describe, expect, it } from "bun:test"
import { weightedValidatorAbi } from "@slicekit/abi/wallet"
import { Base64, P256, PublicKey, WebAuthnP256 } from "ox"
import {
  type Address,
  createPublicClient,
  custom,
  decodeFunctionData,
  encodeFunctionResult,
  type Hex,
  hashTypedData,
  hexToBigInt,
  isAddressEqual,
  multicall3Abi,
  stringToBytes,
  toHex,
  zeroAddress,
  zeroHash
} from "viem"
import { getCode } from "viem/actions"
import {
  parseSliceWalletFrameSession,
  parseSliceWalletPermissionAuthorization
} from "./ceremony/protocol"
import {
  createSliceWalletCheckoutExecutionClient,
  SliceWalletExecutionRequestError
} from "./execution/commerce/execution"
import { parseSliceWalletFrameRequest } from "./frame/protocol"
import { generateSliceWalletP256KeyPair, signSliceWalletP256 } from "./p256"
import {
  deriveSliceWalletRecoveryBootstrap,
  predictSliceWalletKernelAccountAddressFromInitConfig
} from "./protocol/accountPrediction"
import {
  readSliceWalletRoot,
  verifySliceWalletPermissionAuthorization
} from "./protocol/authorization"
import { getSliceWalletChainPolicy } from "./protocol/chains"
import { getSliceWalletCompositeKeyDigest } from "./protocol/compositeKey"
import { sliceWalletKernelAddresses } from "./protocol/constants"
import { createSliceCheckoutPolicyDescriptor } from "./protocol/execution/commerce/policies"
import {
  prepareSliceWalletExecutionGrant,
  resolveSliceWalletExecutionPolicy,
  verifySliceWalletExecutionP256Proof
} from "./protocol/execution/grant"
import { walletExecutionPermissionExecutionScope } from "./protocol/executionPermission"
import { formatSliceWalletExecutionGrantMessage } from "./protocol/frame/messages"
import { kernelAccountAbi, kernelRootAbi } from "./protocol/kernel/abi"
import { sliceWalletCurrentDeploymentProfileId } from "./protocol/kernel/deploymentProfiles"
import { getKernelValidatorValidationId } from "./protocol/kernel/permissionState"
import {
  encodeSliceWalletOwnerKey,
  getSliceWalletOwnerId
} from "./protocol/ownerKey"
import { buildSliceWalletPermissionEnableTypedData } from "./protocol/permission"
import { getWalletPermissionId } from "./protocol/policy"
import { createSliceWalletRecoveryGuardians } from "./protocol/recovery"
import type { SliceWalletPermissionAuthorization } from "./protocol/types/frame"
import {
  encodeSliceWalletRootApproval,
  getSliceWalletRootInstallHash,
  getSliceWalletRootMessageApprovalHash,
  sliceWalletRootCreationSalt
} from "./protocol/weightedRoot"
import { getSliceWalletRegistryRecoveryInitConfig } from "./recovery"
import { getSliceWalletCredentialIdHash } from "./registry"
import { createSliceWalletRegisteredKernelAccount } from "./rootValidator"
import { createTestOwner } from "./test/testOwner"
import type { SliceWalletRegistryCredential } from "./types/registry"

// Slice ID in development serves every ceremony from https://localhost:3003,
// and the local API maps its own host to that origin (getApiSliceIdOrigin).
const localIdOrigin = "https://localhost:3003"
const productionIdOrigin = "https://id.slice.so"
const shopOrigin = "http://localhost:3001"
const coSignerAddress = "0x7300000000000000000000000000000000000003" as Address
const recoveryGuardians = createSliceWalletRecoveryGuardians({
  keys: [
    { address: "0x7200000000000000000000000000000000000002", kind: "wallet" }
  ],
  threshold: 1
})
const deployedCode = "0x6080604052" as Hex

type ChainState = {
  account: Address
  /** The installed root's install hash, where the account has code. */
  installHash: Hex
  deployed: boolean
  kernelNonce: bigint
  /** The root owner's key: its passkey's, then its leanSPHINCS key. */
  root: Hex
}

/** Answers the reads the Slice ID ceremony and the API make against a chain. */
const answerCall = (state: ChainState, to: Address, data: Hex): Hex => {
  if (isAddressEqual(to, sliceWalletKernelAddresses.weightedValidator)) {
    const view = decodeFunctionData({
      abi: weightedValidatorAbi,
      data
    })
    // The root owner is WeightedValidator's one owner where it is
    // installed.
    if (view.functionName === "installHash")
      return encodeFunctionResult({
        abi: weightedValidatorAbi,
        functionName: "installHash",
        result:
          state.deployed && isAddressEqual(view.args[0], state.account)
            ? state.installHash
            : zeroHash
      })
    if (view.functionName === "weightedStorage")
      return encodeFunctionResult({
        abi: weightedValidatorAbi,
        functionName: "weightedStorage",
        // One owner at weight 1, threshold 1.
        result: [1, 1, zeroAddress, 1]
      })
    if (view.functionName !== "owners")
      throw new Error(`Unexpected root view: ${view.functionName}.`)
    const [owner, kernel] = view.args
    const held =
      state.deployed &&
      isAddressEqual(kernel, state.account) &&
      isAddressEqual(owner, getSliceWalletOwnerId(state.root))
    return encodeFunctionResult({
      abi: weightedValidatorAbi,
      functionName: "owners",
      result: [held ? 1 : 0, state.account, false]
    })
  }
  if (state.deployed && isAddressEqual(to, state.account)) {
    const call = decodeFunctionData({
      abi: [...kernelAccountAbi, ...kernelRootAbi],
      data
    })
    // Kernel's root is WeightedValidator.
    if (call.functionName === "root")
      return encodeFunctionResult({
        abi: kernelRootAbi,
        functionName: "root",
        result: getKernelValidatorValidationId(
          sliceWalletKernelAddresses.weightedValidator
        )
      })
    if (call.functionName === "nonce") {
      return encodeFunctionResult({
        abi: kernelAccountAbi,
        functionName: "nonce",
        result: state.kernelNonce
      })
    }
    if (call.functionName === "isModuleInstalled") {
      return encodeFunctionResult({
        abi: kernelAccountAbi,
        functionName: "isModuleInstalled",
        result: false
      })
    }
  }
  // An address without code answers nothing, successfully.
  if (!state.deployed && isAddressEqual(to, state.account)) return "0x"
  throw new Error(`Unexpected eth_call to ${to}.`)
}

const createChainClient = (chainId: number, state: ChainState) => {
  const chain = getSliceWalletChainPolicy(chainId).chain
  const multicall3 = chain.contracts?.multicall3?.address
  return createPublicClient({
    chain,
    transport: custom({
      request: async ({ method, params }) => {
        if (method === "eth_chainId") return toHex(chainId)
        if (method === "eth_getCode") {
          return state.deployed && isAddressEqual(params[0], state.account)
            ? deployedCode
            : "0x"
        }
        if (method === "eth_call") {
          const { data, to } = params[0] as { data: Hex; to: Address }
          if (multicall3 !== undefined && isAddressEqual(to, multicall3)) {
            const { args } = decodeFunctionData({ abi: multicall3Abi, data })
            const [calls] = args as unknown as [
              readonly { callData: Hex; target: Address }[]
            ]
            return encodeFunctionResult({
              abi: multicall3Abi,
              functionName: "aggregate3",
              result: calls.map((call) => ({
                returnData: answerCall(state, call.target, call.callData),
                success: true
              }))
            })
          }
          return answerCall(state, to, data)
        }
        throw new Error(`Unexpected RPC method: ${method}`)
      }
    })
  })
}

/**
 * A software passkey that signs exactly like ox `WebAuthnP256.sign` in a
 * browser, and the leanSPHINCS key the same prompt gives. `publicKey` is the
 * owner's key: the passkey's, then the leanSPHINCS key.
 */
const createSoftwarePasskey = async () => {
  const privateKey = P256.randomPrivateKey()
  const leanSphincs = await createTestOwner()
  const publicKey = encodeSliceWalletOwnerKey({
    leanSphincs: leanSphincs.leanSphincsKey,
    passkey: PublicKey.toHex(P256.getPublicKey({ privateKey }))
  })
  const credentialId = Base64.fromBytes(
    crypto.getRandomValues(new Uint8Array(32)),
    {
      pad: false,
      url: true
    }
  )
  return {
    credentialId,
    publicKey,
    /** apps/id/lib/rootSigner.ts `signSliceIdRootApproval`, past the prompt. */
    approve: ({ hash, origin }: { hash: Hex; origin: string }) => {
      // Both keys sign the owner's challenge of the root's hash.
      const challenge = getSliceWalletCompositeKeyDigest({ hash })
      const { metadata, payload } = WebAuthnP256.getSignPayload({
        challenge,
        origin,
        // getSliceIdRpId() is `location.hostname` of the Slice ID page.
        rpId: new URL(origin).hostname,
        userVerification: "required"
      })
      const signature = P256.sign({ hash: true, payload, privateKey })
      return encodeSliceWalletRootApproval({
        assertion: {
          authenticatorData: metadata.authenticatorData,
          clientDataJSON: metadata.clientDataJSON,
          r: hexToBigInt(signature.r),
          s: hexToBigInt(signature.s)
        },
        challenge,
        leanSphincsSignature: leanSphincs.signLeanSphincs(challenge),
        publicKey
      })
    }
  }
}

type WalletLineage =
  | "deployed"
  | "counterfactual"
  | "counterfactual-no-recovery"

const createWallet = async ({
  chainId,
  lineage
}: {
  chainId: number
  lineage: WalletLineage
}) => {
  const passkey = await createSoftwarePasskey()
  const credential = {
    credentialIdHash: getSliceWalletCredentialIdHash(passkey.credentialId),
    publicKey: passkey.publicKey
  }
  const withRecovery = lineage !== "counterfactual-no-recovery"
  // apps/id/lib/enrollmentWorkflow.ts prepareSliceIdWalletEnrollment
  const bootstrap = withRecovery
    ? await deriveSliceWalletRecoveryBootstrap({
        chainId,
        credential,
        recoveryGuardians
      })
    : {
        account: predictSliceWalletKernelAccountAddressFromInitConfig({
          chainId,
          credential
        }),
        permissionId: null
      }
  const registry: SliceWalletRegistryCredential = {
    accountAddress: bootstrap.account,
    accountIndex: 0,
    createdAt: new Date(0).toISOString(),
    credentialIdHash: credential.credentialIdHash,
    factoryVersion: sliceWalletCurrentDeploymentProfileId,
    publicKey: credential.publicKey,
    recoveryGuardians: withRecovery ? recoveryGuardians : null,
    recoveryPermissionId: bootstrap.permissionId,
    registrationKind: "initial"
  }
  const state: ChainState = {
    account: bootstrap.account,
    // A deployed root has changed once: its salt is no longer the creation's.
    installHash: getSliceWalletRootInstallHash({
      owners: [{ publicKey: passkey.publicKey }],
      salt: `0x${"77".repeat(32)}`
    }),
    deployed: lineage === "deployed",
    kernelNonce: lineage === "deployed" ? 3n : 0n,
    root: passkey.publicKey
  }
  return { passkey, registry, state }
}

/** The signer frame's `createSession` (frame/controller.ts), after protocol parsing. */
const createFrameCheckoutSession = async ({
  account,
  chainId
}: {
  account: Address
  chainId: number
}) => {
  const now = Math.floor(Date.now() / 1000)
  const policy = createSliceCheckoutPolicyDescriptor({
    account,
    chainId,
    expiresAt: now + 7 * 24 * 60 * 60
  })
  const request = parseSliceWalletFrameRequest({
    id: "1",
    method: "createSession",
    params: {
      checkout: { allowanceUsdMicros: "25000000" },
      coSignerAddress,
      policy
    },
    version: 1
  })
  if (request.method !== "createSession") throw new Error("Unexpected request.")
  const keyPair = await generateSliceWalletP256KeyPair()
  const requested = request.params.policy
  const session = parseSliceWalletFrameSession({
    account: requested.account,
    chainId: requested.chainId,
    ...(request.params.checkout === undefined
      ? {}
      : { checkout: request.params.checkout }),
    ...(request.params.coSignerAddress === undefined
      ? {}
      : { coSignerAddress: request.params.coSignerAddress }),
    expiresAt: requested.validUntil,
    grantKind: requested.grantKind,
    permissionId: getWalletPermissionId(requested, keyPair.signerId),
    policy: requested,
    publicKey: keyPair.publicKeyHex,
    signerId: keyPair.signerId
  })
  return { keyPair, session }
}

/**
 * apps/id/lib/permissionCeremony.ts `authorizeSliceWalletPermission` for a
 * passkey that is the wallet root (createSliceIdRootAccount signer mode "root").
 */
const authorizeLikeSliceId = async ({
  chainId,
  installHash: signedConfiguration,
  frame,
  idOrigin,
  passkey,
  registry,
  state
}: Awaited<ReturnType<typeof createWallet>> & {
  chainId: number
  /** The installHash the root signs under, when not the chain's. */
  installHash?: Hex
  frame: Awaited<ReturnType<typeof createFrameCheckoutSession>>
  idOrigin: string
}) => {
  const { session } = frame
  const client = createChainClient(chainId, state)
  const credential = {
    credentialIdHash: registry.credentialIdHash,
    publicKey: registry.publicKey
  }
  // apps/id/lib/rootAuthority.ts resolveSliceIdRootAuthority
  const initConfig = await getSliceWalletRegistryRecoveryInitConfig({
    chainId,
    client,
    credential: registry
  })
  const code = await getCode(client, { address: session.account })
  const deployed = code !== undefined && code !== "0x"
  if (!deployed) {
    const derived = await createSliceWalletRegisteredKernelAccount({
      chainId,
      client,
      credential,
      factoryVersion: registry.factoryVersion,
      index: BigInt(registry.accountIndex),
      ...(initConfig === undefined ? {} : { initConfig })
    })
    expect(derived.address.toLowerCase()).toBe(session.account.toLowerCase())
  }
  // apps/id/lib/rootAccount.ts createSliceIdRootAccount (root signer mode)
  const rootAccount = await createSliceWalletRegisteredKernelAccount({
    address: session.account,
    chainId,
    client,
    credential,
    factoryVersion: registry.factoryVersion,
    index: BigInt(registry.accountIndex),
    ...(initConfig === undefined ? {} : { initConfig })
  })
  const enableTypedData = await buildSliceWalletPermissionEnableTypedData({
    address: session.account,
    client,
    session
  })
  // apps/id/lib/rootAuthority.ts resolveSliceIdRootAuthority reads the
  // root's installHash with the root itself (its creation's without code),
  // and its root signer wraps the enable digest as a message.
  const installHash =
    signedConfiguration ??
    (
      await readSliceWalletRoot({
        account: session.account,
        chainId,
        client,
        owners: []
      })
    ).installHash ??
    getSliceWalletRootInstallHash({
      owners: [credential],
      salt: sliceWalletRootCreationSalt
    })
  const enableSignature = passkey.approve({
    hash: getSliceWalletRootMessageApprovalHash({
      installHash,
      hash: hashTypedData(
        enableTypedData as Parameters<typeof hashTypedData>[0]
      ),
      validator: sliceWalletKernelAddresses.weightedValidator
    }),
    origin: idOrigin
  })
  const factoryArgs = deployed
    ? {}
    : await rootAccount.getCounterfactualFactoryArgs()
  const nonce = toHex(crypto.getRandomValues(new Uint8Array(32)))
  const scopes = [walletExecutionPermissionExecutionScope] as const
  // The signer frame's `slice-wallet:bridge-sign-grant` (frame/controller.ts).
  const signerProof = await signSliceWalletP256({
    key: frame.keyPair.privateKey,
    message: stringToBytes(
      formatSliceWalletExecutionGrantMessage({
        appOrigin: shopOrigin,
        expiresAt: session.expiresAt,
        nonce,
        scopes,
        session
      })
    )
  })
  const authorization = {
    accountIndex: registry.accountIndex,
    ...(factoryArgs.factory === undefined
      ? {}
      : { accountFactory: factoryArgs.factory }),
    ...(factoryArgs.factoryData === undefined
      ? {}
      : { accountFactoryData: factoryArgs.factoryData }),
    appOrigin: shopOrigin,
    enableNonce: enableTypedData.message.nonce.toString(),
    enableSignature,
    executionGrant: {
      expiresAt: session.expiresAt,
      nonce,
      scopes,
      signerProof
    },
    rootCredential: credential,
    session
  } satisfies SliceWalletPermissionAuthorization
  // The ceremony result crosses a MessagePort and is parsed by the app client.
  return parseSliceWalletPermissionAuthorization(structuredClone(authorization))
}

type GrantBody = {
  accountAddress: Address
  accountFactory?: Address
  accountFactoryData?: Hex
  accountIndex: number
  allowanceUsdMicros: string
  appOrigin: string
  chainId: number
  coSignerAddress: Address
  enableNonce: string
  enableSignature: Hex
  expiresAt: string
  grantKind: "checkout"
  nonce: Hex
  permissionId: Hex
  policy: Parameters<
    typeof resolveSliceWalletExecutionPolicy
  >[0]["serializedPolicy"]
  publicKey: Hex
  rootCredentialIdHash: Hex
  rootPublicKey: Hex
  signerId: Address
  signerProof: Hex
}

/**
 * The verification half of POST /v1/wallet-permissions/execution/p256/grant
 * (apps/api/src/routes/v1/wallet-permissions/executionP256.ts), including its
 * zod address normalization.
 */
const verifyLikeApi = async ({
  body,
  client,
  idOrigin
}: {
  body: GrantBody
  client: ReturnType<typeof createChainClient>
  idOrigin: string
}) => {
  const lower = <Value extends string>(value: Value) =>
    value.toLowerCase() as Value
  const policy = resolveSliceWalletExecutionPolicy({
    grantKind: body.grantKind,
    serializedPolicy: body.policy
  })
  const prepared = prepareSliceWalletExecutionGrant({
    account: lower(body.accountAddress),
    appOrigin: new URL(body.appOrigin).origin,
    chainId: body.chainId,
    checkout: { allowanceUsdMicros: body.allowanceUsdMicros },
    coSignerAddress: lower(body.coSignerAddress),
    expiresAt: Math.floor(new Date(body.expiresAt).getTime() / 1000),
    grantKind: body.grantKind,
    nonce: body.nonce,
    policy,
    publicKey: body.publicKey
  })
  if (
    !isAddressEqual(prepared.session.signerId, body.signerId) ||
    prepared.session.permissionId.toLowerCase() !==
      body.permissionId.toLowerCase()
  ) {
    return { error: "invalid_signer_binding", status: 400 } as const
  }
  const rootAuthorization = await verifySliceWalletPermissionAuthorization({
    account: lower(body.accountAddress),
    accountIndex: body.accountIndex,
    ...(body.accountFactory === undefined
      ? {}
      : { accountFactory: lower(body.accountFactory) }),
    ...(body.accountFactoryData === undefined
      ? {}
      : { accountFactoryData: body.accountFactoryData }),
    chainId: body.chainId,
    client,
    enableNonce: BigInt(body.enableNonce).toString(),
    enableSignature: body.enableSignature,
    idOrigin,
    rootCredential: {
      credentialIdHash: body.rootCredentialIdHash,
      publicKey: body.rootPublicKey
    },
    session: prepared.session
  }).then(
    (valid) => ({ valid }) as const,
    (error: Error) => ({ error: error.message, valid: false }) as const
  )
  if (!rootAuthorization.valid) {
    return {
      cause: "error" in rootAuthorization ? rootAuthorization.error : "false",
      error: "bad_signature",
      status: 401
    } as const
  }
  const validSignerProof = await verifySliceWalletExecutionP256Proof({
    message: prepared.message,
    publicKey: body.publicKey,
    signature: body.signerProof
  }).catch(() => false)
  if (!validSignerProof) {
    return { error: "bad_signer_signature", status: 400 } as const
  }
  return { prepared, status: 200 } as const
}

/** Registers the ceremony authorization through the real checkout client. */
const registerThroughApi = async ({
  authorization,
  client,
  idOrigin
}: {
  authorization: SliceWalletPermissionAuthorization
  client: ReturnType<typeof createChainClient>
  idOrigin: string
}) => {
  const outcomes: Awaited<ReturnType<typeof verifyLikeApi>>[] = []
  const checkoutClient = createSliceWalletCheckoutExecutionClient({
    fetch: async (_input, init) => {
      const body = JSON.parse(String(init?.body)) as GrantBody
      const outcome = await verifyLikeApi({ body, client, idOrigin })
      outcomes.push(outcome)
      if (outcome.status !== 200) {
        return Response.json(
          { error: outcome.error },
          { status: outcome.status }
        )
      }
      return Response.json({
        allowanceUsdMicros: body.allowanceUsdMicros,
        coSignerAddress: body.coSignerAddress,
        walletPermissionId: "permission-1",
        expiresAt: body.expiresAt,
        permissionId: outcome.prepared.session.permissionId,
        previousSessions: [],
        requiresFinalization: false,
        signerAddress: outcome.prepared.session.signerId
      })
    }
  })
  const registration = await checkoutClient
    .registerAuthorization(authorization)
    .catch((error: Error) => error)
  return { outcome: outcomes[0], registration }
}

const cases = [
  { chainId: 31337, idOrigin: localIdOrigin, name: "local anvil" },
  { chainId: 8453, idOrigin: productionIdOrigin, name: "Base" }
] as const
const lineages = [
  "deployed",
  "counterfactual",
  "counterfactual-no-recovery"
] as const satisfies readonly WalletLineage[]

describe("Slice ID checkout permission enable authorization", () => {
  for (const { chainId, idOrigin, name } of cases) {
    for (const lineage of lineages) {
      it(`is accepted by the API for a ${lineage} wallet on ${name}`, async () => {
        const wallet = await createWallet({ chainId, lineage })
        const frame = await createFrameCheckoutSession({
          account: wallet.state.account,
          chainId
        })
        const authorization = await authorizeLikeSliceId({
          ...wallet,
          chainId,
          frame,
          idOrigin
        })
        expect(authorization.accountFactory === undefined).toBe(
          lineage === "deployed"
        )

        const { outcome, registration } = await registerThroughApi({
          authorization,
          client: createChainClient(chainId, wallet.state),
          idOrigin
        })

        expect(outcome).toMatchObject({ status: 200 })
        expect(registration).not.toBeInstanceOf(Error)
        expect(registration).toMatchObject({
          permissionId: frame.session.permissionId,
          signerAddress: frame.session.signerId
        })
      })
    }
  }

  it("rejects an enable approval under a installHash the chain no longer holds", async () => {
    const chainId = 31337
    const wallet = await createWallet({ chainId, lineage: "deployed" })
    const frame = await createFrameCheckoutSession({
      account: wallet.state.account,
      chainId
    })
    const authorization = await authorizeLikeSliceId({
      ...wallet,
      chainId,
      // The creation's root, which the root's change replaced.
      installHash: getSliceWalletRootInstallHash({
        owners: [wallet.registry],
        salt: sliceWalletRootCreationSalt
      }),
      frame,
      idOrigin: localIdOrigin
    })

    const { outcome, registration } = await registerThroughApi({
      authorization,
      client: createChainClient(chainId, wallet.state),
      idOrigin: localIdOrigin
    })

    expect(outcome).toMatchObject({
      cause: "false",
      error: "bad_signature",
      status: 401
    })
    expect(registration).toBeInstanceOf(SliceWalletExecutionRequestError)
  })

  it("rejects a root approval made for another Slice ID origin", async () => {
    const chainId = 31337
    const wallet = await createWallet({ chainId, lineage: "deployed" })
    const frame = await createFrameCheckoutSession({
      account: wallet.state.account,
      chainId
    })
    const authorization = await authorizeLikeSliceId({
      ...wallet,
      chainId,
      frame,
      idOrigin: "https://127.0.0.1:3003"
    })

    const { outcome, registration } = await registerThroughApi({
      authorization,
      client: createChainClient(chainId, wallet.state),
      idOrigin: localIdOrigin
    })

    expect(outcome).toMatchObject({
      cause: "false",
      error: "bad_signature",
      status: 401
    })
    expect(registration).toBeInstanceOf(SliceWalletExecutionRequestError)
    expect(registration).toMatchObject({ code: "bad_signature", status: 401 })
  })
})
