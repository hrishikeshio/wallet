import { describe, expect, it } from "bun:test"
import { weightedValidatorAbi } from "@slicekit/abi/wallet"
import {
  type Address,
  concat,
  createPublicClient,
  custom,
  decodeFunctionData,
  encodeErrorResult,
  encodeFunctionResult,
  type Hex,
  isAddressEqual,
  multicall3Abi,
  numberToHex,
  RpcRequestError,
  stringToHex,
  toFunctionSelector,
  toHex,
  zeroAddress,
  zeroHash
} from "viem"
import { base } from "viem/chains"
import { encodeSliceWalletSyntheticWebAuthnSignature } from "./p256"
import {
  buildRecoveryPermissionInitConfig,
  createSliceWalletRecoveryGuardians,
  encodeSliceWalletCompositeSignature,
  encodeSliceWalletKeyApproval,
  readSliceWalletCompositeSignature,
  readSliceWalletKeyApproval
} from "./protocol/index"
import { kernelRootAbi } from "./protocol/kernel/abi"
import {
  getKernelReplayableRootNonceKey,
  getKernelRootNonceKey
} from "./protocol/kernel/nonce"
import { getKernelValidatorValidationId } from "./protocol/kernel/permissionState"
import { getSliceWalletOwnerId } from "./protocol/ownerKey"
import {
  predictSliceWalletKernelAccountAddress,
  sliceWalletKernelAddresses,
  verifySliceWalletRootAuthorization
} from "./protocol/server"
import {
  decodeSliceWalletRootApproval,
  getSliceWalletRootApprovalHash,
  getSliceWalletRootInstallHash,
  sliceWalletRootCreationSalt
} from "./protocol/weightedRoot"
import { createSliceWalletRegisteredKernelAccount } from "./rootValidator"
import { createTestOwner, signTestOwnerApproval } from "./test/testOwner"

const account = "0x7100000000000000000000000000000000000001" as Address
const credentialIdHash = `0x${"11".repeat(32)}` as Hex
const challenge = `0x${"22".repeat(32)}` as Hex
const idOrigin = "https://id.slice.so"
const p256Order =
  0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n
/** A root's salt after a change: every approval binds it. */
const changedSalt = `0x${"33".repeat(32)}` as Hex
const chainBoundNonce = (getKernelRootNonceKey() << 64n) | 3n
const replayableNonce = (getKernelReplayableRootNonceKey() << 64n) | 3n

/**
 * The answer to one view of WeightedValidator's, where `account` alone has
 * `publicKey`'s owner as an owner of its root, under `installHash`.
 */
const answerRootView = (
  data: Hex,
  { installHash, publicKey }: { installHash: Hex; publicKey: Hex }
) => {
  const view = decodeFunctionData({
    abi: weightedValidatorAbi,
    data
  })
  if (view.functionName === "owners")
    return encodeFunctionResult({
      abi: weightedValidatorAbi,
      functionName: "owners",
      result: [
        isAddressEqual(view.args[1], account) &&
        isAddressEqual(view.args[0], getSliceWalletOwnerId(publicKey))
          ? 1
          : 0,
        account,
        false
      ]
    })
  if (view.functionName === "installHash")
    return encodeFunctionResult({
      abi: weightedValidatorAbi,
      functionName: "installHash",
      result: isAddressEqual(view.args[0], account) ? installHash : zeroHash
    })
  if (view.functionName === "weightedStorage")
    return encodeFunctionResult({
      abi: weightedValidatorAbi,
      functionName: "weightedStorage",
      // One owner at weight 1, threshold 1.
      result: [1, 1, zeroAddress, 1]
    })
  throw new Error(`Unexpected root view: ${view.functionName}.`)
}

/**
 * A chain whose WeightedValidator root, for `account` alone, has
 * `publicKey`'s passkey as an owner under `installHash`, and whose Kernel root is
 * WeightedValidator unless `kernelRoot` names another validator. Its client
 * names no chain, as the registry builds it: the manifest names the chain's
 * Multicall3.
 */
const createInstalledRootClient = ({
  kernelRoot = sliceWalletKernelAddresses.weightedValidator,
  ...root
}: {
  installHash: Hex
  kernelRoot?: Address
  publicKey: Hex
}) =>
  createPublicClient({
    transport: custom({
      request: async ({ method, params }) => {
        if (method === "eth_getCode") return "0x01"
        if (method === "eth_call") {
          const { data, to } = params[0] as { data: Hex; to: Address }
          if (!isAddressEqual(to, base.contracts.multicall3.address))
            throw new Error(`Unexpected eth_call to ${to}.`)
          const decoded = decodeFunctionData({ abi: multicall3Abi, data })
          if (decoded.functionName !== "aggregate3")
            throw new Error(`Unexpected Multicall3 call.`)
          const [calls] = decoded.args
          return encodeFunctionResult({
            abi: multicall3Abi,
            functionName: "aggregate3",
            result: calls.map(({ callData, target }) => {
              // Every account here has code, and answers Kernel's root.
              if (
                !isAddressEqual(
                  target,
                  sliceWalletKernelAddresses.weightedValidator
                )
              ) {
                decodeFunctionData({ abi: kernelRootAbi, data: callData })
                return {
                  returnData: encodeFunctionResult({
                    abi: kernelRootAbi,
                    functionName: "root",
                    result: getKernelValidatorValidationId(kernelRoot)
                  }),
                  success: true
                }
              }
              return {
                returnData: answerRootView(callData, root),
                success: true
              }
            })
          })
        }
        throw new Error(`Unexpected RPC method: ${method}`)
      }
    })
  })

/**
 * The root's approval of `hash`, as Slice ID's root signer makes it: both of
 * the owner's keys.
 */
const approve = ({
  installHash,
  hash = challenge,
  key,
  nonce
}: {
  installHash: Hex
  hash?: Hex
  key: Awaited<ReturnType<typeof createTestOwner>>
  nonce?: bigint
}) =>
  signTestOwnerApproval({
    hash: getSliceWalletRootApprovalHash({
      chainId: base.id,
      installHash,
      hash,
      ...(nonce === undefined ? {} : { nonce }),
      validator: sliceWalletKernelAddresses.weightedValidator
    }),
    owner: key
  })

const installedRoot = async () => {
  // The root's owner: a passkey and its leanSPHINCS key.
  const key = await createTestOwner()
  const installHash = getSliceWalletRootInstallHash({
    owners: [{ publicKey: key.publicKey }],
    salt: changedSalt
  })
  const client = createInstalledRootClient({
    installHash,
    publicKey: key.publicKey
  })
  const input = {
    account,
    accountIndex: 0,
    chainId: base.id,
    challenge,
    client,
    idOrigin,
    rootCredential: { credentialIdHash, publicKey: key.publicKey }
  } as const
  return { installHash, input, key }
}

describe("Slice Wallet root authorization", () => {
  it("accepts the installed root's approval of a message and refuses substituted bindings", async () => {
    const { installHash, input, key } = await installedRoot()
    const authorizationSignature = await approve({
      installHash,
      key
    })
    const signed = { ...input, authorizationSignature }
    await expect(verifySliceWalletRootAuthorization(signed)).resolves.toBe(true)
    await expect(
      verifySliceWalletRootAuthorization({
        ...signed,
        challenge: `0x${"44".repeat(32)}`
      })
    ).resolves.toBe(false)
    await expect(
      verifySliceWalletRootAuthorization({
        ...signed,
        idOrigin: "https://wrong.slice.so"
      })
    ).resolves.toBe(false)
    // A message's approval is no operation's.
    await expect(
      verifySliceWalletRootAuthorization({ ...signed, nonce: chainBoundNonce })
    ).resolves.toBe(false)
    await expect(
      verifySliceWalletRootAuthorization({
        ...signed,
        account: "0x7100000000000000000000000000000000000002"
      })
    ).rejects.toThrow("not an owner")

    const substituted = await createTestOwner()
    await expect(
      verifySliceWalletRootAuthorization({
        ...signed,
        rootCredential: {
          credentialIdHash,
          publicKey: substituted.publicKey
        }
      })
    ).rejects.toThrow("not an owner")
  })

  it("refuses WeightedValidator's sole owner where Kernel's root is another validator", async () => {
    const { installHash, input, key } = await installedRoot()
    const authorizationSignature = await approve({
      installHash,
      key
    })
    const client = createInstalledRootClient({
      installHash,
      kernelRoot: "0x7200000000000000000000000000000000000001",
      publicKey: key.publicKey
    })
    await expect(
      verifySliceWalletRootAuthorization({
        ...input,
        authorizationSignature,
        client
      })
    ).rejects.toThrow("not an owner")
  })

  it("refuses the same owner's approval under another installHash, and its passkey's bare WebAuthn assertion", async () => {
    const { input, key } = await installedRoot()
    for (const salt of [sliceWalletRootCreationSalt, `0x${"55".repeat(32)}`]) {
      const authorizationSignature = await approve({
        installHash: getSliceWalletRootInstallHash({
          owners: [{ publicKey: key.publicKey }],
          salt: salt as Hex
        }),
        key
      })
      await expect(
        verifySliceWalletRootAuthorization({ ...input, authorizationSignature })
      ).resolves.toBe(false)
    }
    // The retired root's encoding: an ABI WebAuthn assertion of the raw hash.
    const assertion = await encodeSliceWalletSyntheticWebAuthnSignature({
      chainId: base.id,
      challenge,
      key: key.key,
      origin: idOrigin,
      rpId: "id.slice.so"
    })
    await expect(
      verifySliceWalletRootAuthorization({
        ...input,
        authorizationSignature: assertion
      })
    ).resolves.toBe(false)
  })

  it("accepts an operation's approval only for its nonce's form", async () => {
    const { installHash, input, key } = await installedRoot()
    const operation = {
      installHash,
      key
    }
    const chainBound = await approve({ ...operation, nonce: chainBoundNonce })
    await expect(
      verifySliceWalletRootAuthorization({
        ...input,
        authorizationSignature: chainBound,
        nonce: chainBoundNonce
      })
    ).resolves.toBe(true)
    // Offered as a message's, or for a replayable nonce.
    await expect(
      verifySliceWalletRootAuthorization({
        ...input,
        authorizationSignature: chainBound
      })
    ).resolves.toBe(false)
    await expect(
      verifySliceWalletRootAuthorization({
        ...input,
        authorizationSignature: chainBound,
        nonce: replayableNonce
      })
    ).resolves.toBe(false)

    // A replayable approval names no chain: it is no chain-bound one.
    const replayable = await approve({ ...operation, nonce: replayableNonce })
    await expect(
      verifySliceWalletRootAuthorization({
        ...input,
        authorizationSignature: replayable,
        nonce: replayableNonce
      })
    ).resolves.toBe(true)
    await expect(
      verifySliceWalletRootAuthorization({
        ...input,
        authorizationSignature: replayable,
        nonce: chainBoundNonce
      })
    ).resolves.toBe(false)
  })

  it("accepts a canonical counterfactual root under its creation installHash and refuses the wrong account", async () => {
    const key = await createTestOwner()
    const rootCredential = {
      credentialIdHash,
      publicKey: key.publicKey
    }
    const recoveryGuardians = createSliceWalletRecoveryGuardians({
      keys: [
        {
          address: "0x7200000000000000000000000000000000000002",
          kind: "wallet"
        }
      ],
      threshold: 1
    })
    const predictedAccount = await predictSliceWalletKernelAccountAddress({
      chainId: base.id,
      credential: rootCredential,
      index: 2n,
      recoveryGuardians
    })
    const client = createPublicClient({
      chain: base,
      transport: custom({
        request: async ({ method }) => {
          if (method === "eth_getCode") return "0x"
          if (method === "eth_call") {
            const data = encodeErrorResult({
              abi: [
                {
                  inputs: [{ name: "sender", type: "address" }],
                  name: "SenderAddressResult",
                  type: "error"
                }
              ],
              args: [predictedAccount],
              errorName: "SenderAddressResult"
            })
            throw new RpcRequestError({
              body: {},
              error: { code: -32_003, data, message: "execution reverted" },
              url: "http://127.0.0.1"
            })
          }
          throw new Error(`Unexpected RPC method: ${method}`)
        }
      })
    })
    const recovery = await buildRecoveryPermissionInitConfig({
      client,
      recoveryGuardians
    })
    const counterfactual = await createSliceWalletRegisteredKernelAccount({
      address: predictedAccount,
      chainId: base.id,
      client,
      credential: rootCredential,
      index: 2n,
      initConfig: recovery.initConfig
    })
    const factoryArgs = await counterfactual.getCounterfactualFactoryArgs()
    if (
      factoryArgs.factory === undefined ||
      factoryArgs.factoryData === undefined
    ) {
      throw new Error("Counterfactual factory arguments are missing.")
    }
    const input = {
      account: predictedAccount,
      accountIndex: 2,
      accountFactory: factoryArgs.factory,
      accountFactoryData: factoryArgs.factoryData,
      chainId: base.id,
      challenge,
      client,
      idOrigin,
      rootCredential
    } as const
    const underSalt = (salt: Hex) =>
      approve({
        installHash: getSliceWalletRootInstallHash({
          owners: [{ publicKey: key.publicKey }],
          salt
        }),
        key
      })

    const created = await underSalt(sliceWalletRootCreationSalt)
    await expect(
      verifySliceWalletRootAuthorization({
        ...input,
        authorizationSignature: created
      })
    ).resolves.toBe(true)
    await expect(
      verifySliceWalletRootAuthorization({
        ...input,
        authorizationSignature: await underSalt(changedSalt)
      })
    ).resolves.toBe(false)
    await expect(
      verifySliceWalletRootAuthorization({
        ...input,
        account,
        authorizationSignature: created
      })
    ).rejects.toThrow("derive")
  })

  it("takes the owners from Slice's index while it answers, and the install hash from the chain", async () => {
    const { installHash, input, key } = await installedRoot()
    const authorizationSignature = await approve({
      installHash,
      key
    })
    // The chain is asked for Kernel's root and the install hash alone.
    const views: string[][] = []
    const chain = createInstalledRootClient({
      installHash,
      publicKey: key.publicKey
    })
    const counted = createPublicClient({
      transport: custom({
        request: async (request) => {
          if (request.method === "eth_call") {
            const [{ data }] = request.params as [{ data: Hex }]
            const [calls] = decodeFunctionData({ abi: multicall3Abi, data })
              .args as readonly [readonly { callData: Hex }[]]
            views.push(calls.map(({ callData }) => callData.slice(0, 10)))
          }
          return chain.request(request as never)
        }
      })
    })
    const indexed = {
      deployed: true,
      owners: [getSliceWalletOwnerId(key.publicKey)],
      signers: [getSliceWalletOwnerId(key.publicKey)]
    }
    const asked: { account: Address; chainId: number }[] = []
    await expect(
      verifySliceWalletRootAuthorization({
        ...input,
        authorizationSignature,
        client: counted,
        readIndexedRoot: async (read) => {
          asked.push(read)
          return indexed
        }
      })
    ).resolves.toBe(true)
    expect(asked).toEqual([{ account, chainId: base.id }])
    expect(views).toEqual([
      [toFunctionSelector("root()"), toFunctionSelector("installHash(address)")]
    ])
    // The index's word on the owners stands: no chain read where it names
    // others.
    let chainReads = 0
    const unread = createPublicClient({
      transport: custom({
        request: async ({ method }) => {
          chainReads++
          throw new Error(`Unexpected RPC method: ${method}`)
        }
      })
    })
    for (const owners of [
      [getSliceWalletOwnerId((await createTestOwner()).publicKey)],
      []
    ])
      await expect(
        verifySliceWalletRootAuthorization({
          ...input,
          authorizationSignature,
          client: unread,
          readIndexedRoot: async () => ({
            deployed: true,
            owners,
            signers: owners
          })
        })
      ).rejects.toThrow("not an owner")
    expect(chainReads).toBe(0)
    // A stale or unreachable index: the chain answers.
    for (const readIndexedRoot of [
      async () => null,
      async () => {
        throw new Error("The index can't be reached.")
      }
    ])
      await expect(
        verifySliceWalletRootAuthorization({
          ...input,
          authorizationSignature,
          readIndexedRoot
        })
      ).resolves.toBe(true)
  })

  it("refuses a high-s approval", async () => {
    const { installHash, input, key } = await installedRoot()
    // The owner's approval with its passkey's `s` in the high half, its
    // leanSPHINCS key's signature as it was.
    const approved = await approve({ installHash, key })
    const { passkey: approval } = decodeSliceWalletRootApproval(approved)
    const { signature, signer } = readSliceWalletKeyApproval(approved)
    const [, leanSphincs] = readSliceWalletCompositeSignature(signature)
    if (leanSphincs === undefined)
      throw new Error("Expected the leanSPHINCS key's signature.")
    const tail = stringToHex(approval.clientDataTail)
    const highS = encodeSliceWalletKeyApproval({
      signature: encodeSliceWalletCompositeSignature([
        {
          index: 0,
          signature: concat([
            toHex(approval.r, { size: 32 }),
            toHex(p256Order - approval.s, { size: 32 }),
            numberToHex((approval.authenticatorData.length - 2) / 2, {
              size: 2
            }),
            approval.authenticatorData,
            tail
          ])
        },
        leanSphincs
      ]),
      signer
    })
    await expect(
      verifySliceWalletRootAuthorization({
        ...input,
        authorizationSignature: highS
      })
    ).resolves.toBe(false)
  })
})
