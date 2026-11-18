import { describe, expect, test } from "bun:test"
import { stakerAbi } from "@slicekit/abi/wallet"
import {
  type Address,
  type Chain,
  decodeAbiParameters,
  decodeFunctionData,
  type Hex,
  hashMessage,
  hashTypedData,
  parseErc6492Signature,
  slice,
  toPrefixedMessage,
  zeroAddress
} from "viem"
import {
  getUserOperationHash,
  type UserOperation
} from "viem/account-abstraction"
import { toAccount } from "viem/accounts"
import { anvil, base } from "viem/chains"
import {
  createSliceWalletDeviceKernelAccount,
  SliceWalletDeviceUnavailableError
} from "./deviceAccount"
import { getSliceWalletDeviceApprovalChallenge } from "./deviceApproval"
import { buildSliceWalletDeviceSignInProof } from "./deviceSignInProof"
import { toSliceWalletDeviceSigner } from "./deviceValidator"
import {
  encodeSliceWalletSyntheticWebAuthnSignature,
  generateSliceWalletP256KeyPair
} from "./p256"
import { parseSliceWalletAccountSignature } from "./protocol/accountSignature"
import { verifySliceWalletWebAuthnAssertion } from "./protocol/authorization"
import { sliceWalletKernelAddresses } from "./protocol/constants"
import {
  getSliceWalletDeviceInstallNonceKey,
  getSliceWalletDevicePermissionData
} from "./protocol/devicePermission"
import {
  decodeKernelNonce,
  getKernelDomain,
  getKernelFactoryArgs,
  getKernelPermissionInstalls,
  getKernelPermissionNonceKey,
  kernelFactoryAbi,
  kernelInstallAbiParameter,
  resolveSliceWalletDeployment
} from "./protocol/kernel"
import { withUndeployedSliceFactories } from "./protocol/test/undeployedSliceFactories"
import {
  getSliceWalletRootConfigurationHash,
  sliceWalletRootCreationSalt
} from "./protocol/weightedRoot"
import { getSliceWalletRegisteredKernelAccountAddress } from "./rootValidator"
import { createDeviceChain, type DeviceChainState } from "./test/deviceChain"
import { signTestPasskeyApproval } from "./test/passkeyApproval"
import type { SliceWalletDeviceApproval } from "./types/device"

/**
 * Local development's chain, where the manifest names a Slice Staker and the
 * bootstrap factory.
 */
const localChain = {
  ...anvil,
  contracts: { multicall3: base.contracts.multicall3 }
} as const
const chain = localChain
const chainId = chain.id
const idOrigin = "https://id.slice.so"
const recipient = "0x0000000000000000000000000000000000008128" as const

/** A root and a device passkey, the root's approval and the account. */
const createFixture = async (chain: Chain = localChain) => {
  const chainId = chain.id
  const rootKey = await generateSliceWalletP256KeyPair()
  const deviceKey = await generateSliceWalletP256KeyPair()
  const rootCredential = {
    credentialIdHash: `0x${"aa".repeat(32)}`,
    publicKey: rootKey.publicKeyHex
  } as const
  const credential = {
    credentialIdHash: `0x${"dd".repeat(32)}`,
    publicKey: deviceKey.publicKeyHex
  } as const
  const account = await getSliceWalletRegisteredKernelAccountAddress({
    chainId,
    client: createDeviceChain({
      account: zeroAddress,
      chain,
      state: { deployed: false, root: rootCredential.publicKey }
    }).client,
    credential: rootCredential
  })
  const signed: Hex[] = []
  const signer = toSliceWalletDeviceSigner({
    account: toAccount({
      address: zeroAddress,
      signMessage: async ({ message }) => {
        if (typeof message === "string" || typeof message.raw !== "string")
          throw new Error("A device signs a hash.")
        signed.push(message.raw)
        return encodeSliceWalletSyntheticWebAuthnSignature({
          chainId,
          challenge: message.raw,
          key: deviceKey.privateKey,
          origin: idOrigin,
          rpId: "id.slice.so"
        })
      },
      signTransaction: async () => {
        throw new Error("not used")
      },
      signTypedData: async () => {
        throw new Error("not used")
      }
    }),
    credential
  })
  // The creation's root: the root passkey under the creation salt.
  const configuration = getSliceWalletRootConfigurationHash({
    publicKey: rootCredential.publicKey,
    salt: sliceWalletRootCreationSalt
  })
  const approval: SliceWalletDeviceApproval = {
    configuration,
    index: 0,
    root: rootCredential,
    signature: await signTestPasskeyApproval({
      challenge: getSliceWalletDeviceApprovalChallenge({
        account,
        approvalIndex: 0,
        configuration,
        credential
      }),
      key: rootKey.privateKey,
      origin: idOrigin,
      publicKey: rootKey.publicKeyHex
    })
  }
  const permission = getSliceWalletDevicePermissionData(credential)
  const installNonceKey = getSliceWalletDeviceInstallNonceKey({
    permissionId: permission.id
  })
  const create = async (
    state: DeviceChainState,
    given: {
      accountIndex?: bigint
      approval?: SliceWalletDeviceApproval
    } = { approval }
  ) => {
    const deviceChain = createDeviceChain({ account, chain, state })
    const deviceAccount = await createSliceWalletDeviceKernelAccount({
      account,
      accountIndex: 0n,
      ...given,
      chainId,
      client: deviceChain.client,
      credential,
      rootCredential,
      signer
    })
    return { chain: deviceChain, deviceAccount }
  }
  return {
    account,
    approval,
    create,
    credential,
    deviceKey,
    installNonceKey,
    permission,
    rootCredential,
    signed
  }
}

const operation = (sender: Address, nonce: bigint) =>
  ({
    callData: "0x1234",
    callGasLimit: 100_000n,
    maxFeePerGas: 2_000_000_000n,
    maxPriorityFeePerGas: 1_000_000_000n,
    nonce,
    preVerificationGas: 30_000n,
    sender,
    signature: "0x",
    verificationGasLimit: 800_000n
  }) satisfies UserOperation<"0.9">

/** `abi.encode(uint256 nonce, Install[] packages, bytes enable, bytes userOp)`. */
const decodeEnvelope = (signature: Hex) => {
  const [installNonce, packages, enableSignature, userOperationSignature] =
    decodeAbiParameters(
      [
        { name: "nonce", type: "uint256" },
        kernelInstallAbiParameter,
        { name: "enableSignature", type: "bytes" },
        { name: "userOpSignature", type: "bytes" }
      ],
      signature
    )
  const [[policySignature, signerSignature]] = decodeAbiParameters(
    [{ type: "bytes[]" }],
    userOperationSignature
  )
  return {
    enableSignature,
    installNonce,
    packages,
    policySignature,
    signerSignature
  }
}

describe("a device passkey's account", () => {
  test("sends a plain operation where the account holds the device", async () => {
    const fixture = await createFixture()
    const { chain, deviceAccount } = await fixture.create({
      deployed: true,
      entryPointSequence: { plain: 4n },
      permission: { publicKey: fixture.credential.publicKey },
      root: fixture.rootCredential.publicKey
    })
    chain.requests.length = 0

    const nonce = await deviceAccount.getNonce()
    // One request tells the mode and the nonce.
    expect(chain.requests).toEqual(["eth_call"])
    expect(nonce).toBe(
      (getKernelPermissionNonceKey({ permissionId: fixture.permission.id }) <<
        64n) |
        4n
    )
    const unsigned = operation(fixture.account, nonce)
    const signature = await deviceAccount.signUserOperation(unsigned)
    const [[policySignature, assertion]] = decodeAbiParameters(
      [{ type: "bytes[]" }],
      signature
    )
    expect(policySignature).toBe("0x")
    expect(fixture.signed).toEqual([
      getUserOperationHash({
        chainId,
        entryPointAddress: deviceAccount.entryPoint.address,
        entryPointVersion: "0.9",
        userOperation: unsigned
      })
    ])
    expect(
      verifySliceWalletWebAuthnAssertion({
        assertion: assertion as Hex,
        challenge: fixture.signed[0] as Hex,
        idOrigin,
        publicKey: fixture.credential.publicKey
      })
    ).toBe(true)
    expect(await deviceAccount.getFactoryArgs()).toEqual({
      factory: undefined,
      factoryData: undefined
    })
  })

  test("enables itself with its approval where the account does not hold it yet", async () => {
    const fixture = await createFixture()
    const { chain, deviceAccount } = await fixture.create({
      deployed: true,
      entryPointSequence: { enabling: 0n, plain: 9n },
      root: fixture.rootCredential.publicKey
    })
    chain.requests.length = 0

    const nonce = await deviceAccount.getNonce()
    expect(chain.requests).toEqual(["eth_call"])
    expect(decodeKernelNonce(nonce)).toMatchObject({
      permissionId: fixture.permission.id,
      sequence: 0n,
      validationMode: 0x0c,
      validationType: 2
    })

    const unsigned = operation(fixture.account, nonce)
    const stub = decodeEnvelope(await deviceAccount.getStubSignature(unsigned))
    const signature = await deviceAccount.signUserOperation(unsigned)
    const envelope = decodeEnvelope(signature)
    for (const { enableSignature, installNonce, packages } of [
      stub,
      envelope
    ]) {
      expect(installNonce).toBe(fixture.installNonceKey << 64n)
      expect(packages).toEqual(
        getKernelPermissionInstalls(fixture.permission) as never
      )
      // The root's approval as it was signed, never asked for again.
      expect(enableSignature).toBe(fixture.approval.signature)
    }
    expect(stub.signerSignature).toBe(
      deviceAccount.permission?.signer.stubSignature as Hex
    )
    // The device signs EntryPoint's hash for this chain, as in any operation.
    expect(fixture.signed).toEqual([
      getUserOperationHash({
        chainId,
        entryPointAddress: deviceAccount.entryPoint.address,
        entryPointVersion: "0.9",
        userOperation: unsigned
      })
    ])
    expect(envelope.policySignature).toBe("0x")
    expect(
      verifySliceWalletWebAuthnAssertion({
        assertion: envelope.signerSignature as Hex,
        challenge: fixture.signed[0] as Hex,
        idOrigin,
        publicKey: fixture.credential.publicKey
      })
    ).toBe(true)
    // A paymaster's fields are part of that hash like any other.
    const sponsored = {
      ...unsigned,
      paymaster: recipient,
      paymasterData: "0x1234",
      paymasterPostOpGasLimit: 1n,
      paymasterVerificationGasLimit: 100_000n
    } satisfies UserOperation<"0.9">
    decodeEnvelope(await deviceAccount.signUserOperation(sponsored))
    expect(fixture.signed[1]).toBe(
      getUserOperationHash({
        chainId,
        entryPointAddress: deviceAccount.entryPoint.address,
        entryPointVersion: "0.9",
        userOperation: sponsored
      })
    )
  })

  test("deploys the account through Slice's Staker in the operation that enables it", async () => {
    const fixture = await createFixture()
    const { deviceAccount } = await fixture.create({
      deployed: false,
      root: fixture.rootCredential.publicKey
    })
    expect(
      decodeKernelNonce(await deviceAccount.getNonce()).validationMode
    ).toBe(0x0c)
    const { factory, factoryData } = await deviceAccount.getFactoryArgs()
    const deployment = resolveSliceWalletDeployment({ chainId })
    expect(factory).toBe(deployment.staker as Address)
    const staked = decodeFunctionData({
      abi: stakerAbi,
      data: factoryData as Hex
    })
    expect(staked.functionName).toBe("deployWithFactory")
    const [kernelFactory, createData] = staked.args as [Address, Hex]
    expect(kernelFactory).toBe(deployment.factory)
    const creation = decodeFunctionData({
      abi: kernelFactoryAbi,
      data: createData
    })
    // The account's creation state: its root passkey, at its index.
    expect(creation.args).toEqual([deviceAccount.initialPackages as never, 0n])
    expect(creation.args?.[0]?.[0]?.module).toBe(
      sliceWalletKernelAddresses.weightedValidator
    )
  })

  test("refuses to deploy an account its creation does not derive", async () => {
    const fixture = await createFixture()
    const deviceChain = createDeviceChain({
      account: fixture.account,
      chain,
      state: { deployed: false, root: fixture.rootCredential.publicKey }
    })
    const deviceAccount = await createSliceWalletDeviceKernelAccount({
      account: fixture.account,
      // Another index than the account's.
      accountIndex: 1n,
      approval: fixture.approval,
      chainId,
      client: deviceChain.client,
      credential: fixture.credential,
      rootCredential: fixture.rootCredential,
      signer: toSliceWalletDeviceSigner({
        account: toAccount({
          address: zeroAddress,
          signMessage: async () => "0x",
          signTransaction: async () => "0x",
          signTypedData: async () => "0x"
        }),
        credential: fixture.credential
      })
    })
    await expect(deviceAccount.getFactoryArgs()).rejects.toThrow(
      "do not create this account"
    )
  })

  test("turns to plain operations once installed, by itself or by anyone holding the approval", async () => {
    const fixture = await createFixture()
    const { chain, deviceAccount } = await fixture.create({
      deployed: true,
      root: fixture.rootCredential.publicKey
    })
    expect(
      decodeKernelNonce(await deviceAccount.getNonce()).validationMode
    ).toBe(0x0c)
    // The approval was used: the device is installed and its key moved on.
    chain.state = {
      deployed: true,
      entryPointSequence: { enabling: 1n },
      installSequences: new Map([[fixture.installNonceKey, 1n]]),
      permission: { publicKey: fixture.credential.publicKey },
      root: fixture.rootCredential.publicKey
    }
    const nonce = await deviceAccount.getNonce()
    expect(decodeKernelNonce(nonce).validationMode).toBe(0x00)
    const signature = await deviceAccount.signUserOperation(
      operation(fixture.account, nonce)
    )
    expect(
      decodeAbiParameters([{ type: "bytes[]" }], signature)[0]
    ).toHaveLength(2)
  })

  test("rejects before signing where the device cannot act", async () => {
    const fixture = await createFixture()
    const expectUnavailable = async (
      state: DeviceChainState,
      reason: SliceWalletDeviceUnavailableError["reason"],
      given?: { approval?: SliceWalletDeviceApproval }
    ) => {
      const { deviceAccount } = await fixture.create(state, given)
      for (const read of [
        () => deviceAccount.getNonce(),
        () => deviceAccount.getStubSignature()
      ]) {
        const error = await read().then(
          () => null,
          (caught: Error) => caught
        )
        expect(error).toBeInstanceOf(SliceWalletDeviceUnavailableError)
        expect(error).toMatchObject({
          account: fixture.account,
          chainId,
          code: "device_unavailable",
          permissionId: fixture.permission.id,
          reason
        })
      }
    }
    const root = fixture.rootCredential.publicKey
    await expectUnavailable({ deployed: true, root }, "no_approval", {})
    await expectUnavailable({ deployed: false, root }, "no_approval", {})
    await expectUnavailable(
      {
        deployed: true,
        installSequences: new Map([[fixture.installNonceKey, 1n]]),
        root
      },
      "approval_spent"
    )
    await expectUnavailable(
      { deployed: true, root: `0x04${"07".repeat(64)}` },
      "approval_of_another_root"
    )
    expect(fixture.signed).toEqual([])
  })

  test("signs no enabling operation it has no approval for, or in another mode", async () => {
    const fixture = await createFixture()
    const state = {
      deployed: true,
      permission: { publicKey: fixture.credential.publicKey },
      root: fixture.rootCredential.publicKey
    }
    const enabling = (flags: {
      enableReplayable?: boolean
      replayable?: boolean
    }) =>
      operation(
        fixture.account,
        getKernelPermissionNonceKey({
          enable: true,
          ...flags,
          permissionId: fixture.permission.id
        }) << 64n
      )
    const withApproval = (await fixture.create(state)).deviceAccount
    for (const flags of [{}, { enableReplayable: true, replayable: true }])
      await expect(
        withApproval.signUserOperation(enabling(flags))
      ).rejects.toThrow("only in mode 0x0c")
    const withoutApproval = (await fixture.create(state, {})).deviceAccount
    await expect(
      withoutApproval.signUserOperation(enabling({ enableReplayable: true }))
    ).rejects.toThrow("with its approval")
    expect(fixture.signed).toEqual([])
    // Another chain's operation is refused as before, and so is its client.
    await expect(
      withApproval.signUserOperation({
        ...operation(fixture.account, 0n),
        chainId: base.id
      })
    ).rejects.toThrow("chain does not match")
    await expect(
      createSliceWalletDeviceKernelAccount({
        account: fixture.account,
        accountIndex: 0n,
        chainId: base.id,
        client: createDeviceChain({ account: fixture.account, chain, state })
          .client,
        credential: fixture.credential,
        rootCredential: fixture.rootCredential,
        signer: withApproval.permission?.signer as never
      })
    ).rejects.toThrow("client is on another chain")
  })
})

/** A sign-in grant's typed data: what the account signs with ERC-1271. */
const grant = {
  domain: {
    chainId: 1,
    name: "ERC-8128 Delegation",
    verifyingContract: recipient,
    version: "1"
  },
  message: {
    audienceScopes: [{ audience: "https://app.example", scopes: ["base"] }],
    delegate: "urn:ietf:params:oauth:jwk-thumbprint:sha-256:device",
    id: `0x${"11".repeat(32)}`,
    issuer: "eip155:1:0x2222222222222222222222222222222222222222"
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
      { name: "id", type: "bytes32" }
    ]
  }
} as const

describe("a device passkey's signature for the account", () => {
  type Fixture = Awaited<ReturnType<typeof createFixture>>
  type DeviceAccount = Awaited<ReturnType<Fixture["create"]>>["deviceAccount"]

  /** The three ways an account is asked to sign, each for its own content. */
  const signers = [
    (deviceAccount: DeviceAccount) => deviceAccount.signTypedData(grant),
    (deviceAccount: DeviceAccount) =>
      deviceAccount.signMessage({ message: "Sign in to Slice" }),
    (deviceAccount: DeviceAccount) =>
      deviceAccount.sign({ hash: `0x${"42".repeat(32)}` })
  ]

  /**
   * The passkey's assertion inside a permission's signature
   * (`0x02 ‖ id ‖ abi.encode(bytes[]) ‖ ERC-7739 trailer, for typed data`),
   * checked against the device's key over the hash it was asked to sign.
   */
  const expectDeviceSigned = (
    fixture: Fixture,
    signature: Hex,
    challenge: Hex | undefined
  ) => {
    expect(slice(signature, 0, 5)).toBe(`0x02${fixture.permission.id.slice(2)}`)
    const [[policySignature, assertion]] = decodeAbiParameters(
      [{ type: "bytes[]" }],
      slice(signature, 5)
    )
    expect(policySignature).toBe("0x")
    expect(
      verifySliceWalletWebAuthnAssertion({
        assertion: assertion as Hex,
        challenge: challenge as Hex,
        idOrigin,
        publicKey: fixture.credential.publicKey
      })
    ).toBe(true)
  }

  test("is its own where the account holds it, from one request", async () => {
    const fixture = await createFixture()
    const { chain: deviceChain, deviceAccount } = await fixture.create({
      deployed: true,
      permission: { publicKey: fixture.credential.publicKey },
      root: fixture.rootCredential.publicKey
    })
    for (const [index, sign] of signers.entries()) {
      deviceChain.requests.length = 0
      const signature = await sign(deviceAccount)
      expect(deviceChain.requests).toEqual(["eth_call"])
      expect(
        parseSliceWalletAccountSignature({
          account: fixture.account,
          signature
        })
      ).toEqual({
        kind: "device",
        permissionId: fixture.permission.id,
        proof: null,
        signature
      })
      expectDeviceSigned(fixture, signature, fixture.signed[index])
    }
    expect(fixture.signed).toHaveLength(3)
    // A message is signed as Kernel nests it: `PersonalSign` of its
    // prefixed form, under the account's own domain.
    const personalSign = (prefixed: Hex) =>
      hashTypedData({
        domain: getKernelDomain({ account: fixture.account, chainId }),
        message: { prefixed },
        primaryType: "PersonalSign",
        types: { PersonalSign: [{ name: "prefixed", type: "bytes" }] }
      })
    expect(fixture.signed[1]).toBe(
      personalSign(toPrefixedMessage("Sign in to Slice"))
    )
    expect(fixture.signed[2]).toBe(
      personalSign(toPrefixedMessage({ raw: `0x${"42".repeat(32)}` }))
    )
    expect(fixture.signed[1]).not.toBe(hashMessage("Sign in to Slice"))
  })

  test("is a sign-in proof through the bootstrap factory where its approval would install it", async () => {
    // Local development, and Base, where Slice deployed the bootstrap factory
    // on 2026-11-12.
    for (const chain of [localChain, base]) {
      const fixture = await createFixture(chain)
      const installed = (
        await fixture.create({
          deployed: true,
          permission: { publicKey: fixture.credential.publicKey },
          root: fixture.rootCredential.publicKey
        })
      ).deviceAccount
      for (const deployed of [true, false]) {
        const { chain: deviceChain, deviceAccount } = await fixture.create({
          deployed,
          root: fixture.rootCredential.publicKey
        })
        const creation = {
          account: fixture.account,
          ...getKernelFactoryArgs({
            factory: resolveSliceWalletDeployment({ chainId: chain.id })
              .factory,
            nonce: 0n,
            packages: deviceAccount.initialPackages
          })
        }
        for (const sign of signers) {
          deviceChain.requests.length = 0
          fixture.signed.length = 0
          const proof = await sign(deviceAccount)
          // One state read, one passkey prompt, nothing sent.
          expect(deviceChain.requests).toEqual(["eth_call"])
          expect(fixture.signed).toHaveLength(1)
          const read = parseSliceWalletAccountSignature({
            account: fixture.account,
            signature: proof
          })
          if (read?.kind !== "device" || read.proof === null)
            throw new Error("Not a sign-in proof.")
          expect(read.permissionId).toBe(fixture.permission.id)
          expect(read.proof).toEqual({
            approvalIndex: 0,
            approvalSignature: fixture.approval.signature,
            creation: {
              index: 0n,
              packages: deviceAccount.initialPackages as never
            },
            credential: fixture.credential,
            installNonce: fixture.installNonceKey << 64n,
            layout: "helper"
          })
          expect(parseErc6492Signature(proof).address).toBe(
            "0x2A0937A0b159B78E0c28944d98a96685882E9c40"
          )
          // It wraps the device's own signature, of the hash it signs once
          // installed.
          expectDeviceSigned(fixture, read.signature, fixture.signed[0])
          expect(proof).toBe(
            buildSliceWalletDeviceSignInProof({
              account: fixture.account,
              approval: fixture.approval,
              chainId: chain.id,
              creation,
              credential: fixture.credential,
              signature: read.signature
            })
          )
          await sign(installed)
          expect(fixture.signed[1]).toBe(fixture.signed[0] as Hex)
        }
      }
    }
  })

  test("goes to the account itself where it has code and the creation or the bootstrap factory is missing", async () => {
    const expectToTheAccount = async (
      fixture: Fixture,
      given: { accountIndex?: bigint }
    ) => {
      const { chain: deviceChain, deviceAccount } = await fixture.create(
        { deployed: true, root: fixture.rootCredential.publicKey },
        { approval: fixture.approval, ...given }
      )
      for (const sign of signers) {
        deviceChain.requests.length = 0
        fixture.signed.length = 0
        const proof = await sign(deviceAccount)
        expect(deviceChain.requests).toEqual(["eth_call"])
        const read = parseSliceWalletAccountSignature({
          account: fixture.account,
          signature: proof
        })
        if (read?.kind !== "device" || read.proof === null)
          throw new Error("Not a sign-in proof.")
        expect(read.proof).toEqual({
          approvalIndex: 0,
          approvalSignature: fixture.approval.signature,
          credential: fixture.credential,
          installNonce: fixture.installNonceKey << 64n,
          layout: "account"
        })
        expect(parseErc6492Signature(proof).address).toBe(fixture.account)
        expectDeviceSigned(fixture, read.signature, fixture.signed[0])
      }
    }
    // Local development, with an index that does not create the account.
    await expectToTheAccount(await createFixture(), { accountIndex: 1n })
    // Base without its bootstrap factory, as every chain added later starts.
    const onBase = await createFixture(base)
    await withUndeployedSliceFactories(base.id, () =>
      expectToTheAccount(onBase, {})
    )
  })

  test("throws before the passkey is asked where no proof can be built", async () => {
    const local = await createFixture()
    const onBase = await createFixture(base)
    const root = local.rootCredential.publicKey
    const expectThrown = async (
      deviceAccount: DeviceAccount,
      message: string
    ) => {
      for (const sign of signers)
        await expect(sign(deviceAccount)).rejects.toThrow(message)
    }
    // No code, and what was given does not create the account.
    await expectThrown(
      (
        await local.create(
          { deployed: false, root },
          { accountIndex: 1n, approval: local.approval }
        )
      ).deviceAccount,
      "do not create this account"
    )
    // No code, on a chain without the bootstrap factory: Base before Slice
    // deployed it, as every chain added later starts.
    await withUndeployedSliceFactories(base.id, async () =>
      expectThrown(
        (
          await onBase.create({
            deployed: false,
            root: onBase.rootCredential.publicKey
          })
        ).deviceAccount,
        "No Slice bootstrap factory is provisioned on chain 8453, so this passkey cannot sign for an account that has no code there."
      )
    )
    // An approval whose signature is no passkey approval.
    await expectThrown(
      (
        await local.create(
          { deployed: true, root },
          { approval: { ...local.approval, signature: "0x1234" } }
        )
      ).deviceAccount,
      "not a passkey approval"
    )
    expect(local.signed).toEqual([])
    expect(onBase.signed).toEqual([])
  })

  test("rejects before the passkey is asked where the device cannot act", async () => {
    const fixture = await createFixture()
    const expectUnavailable = async (
      state: DeviceChainState,
      reason: SliceWalletDeviceUnavailableError["reason"],
      given?: { approval?: SliceWalletDeviceApproval }
    ) => {
      const { deviceAccount } = await fixture.create(state, given)
      for (const sign of signers) {
        const error = await sign(deviceAccount).then(
          () => null,
          (caught: Error) => caught
        )
        expect(error).toBeInstanceOf(SliceWalletDeviceUnavailableError)
        expect(error).toMatchObject({
          account: fixture.account,
          chainId,
          code: "device_unavailable",
          permissionId: fixture.permission.id,
          reason
        })
      }
    }
    const root = fixture.rootCredential.publicKey
    await expectUnavailable({ deployed: true, root }, "no_approval", {})
    await expectUnavailable({ deployed: false, root }, "no_approval", {})
    await expectUnavailable(
      {
        deployed: true,
        installSequences: new Map([[fixture.installNonceKey, 1n]]),
        root
      },
      "approval_spent"
    )
    await expectUnavailable(
      { deployed: true, root: `0x04${"07".repeat(64)}` },
      "approval_of_another_root"
    )
    // No code: the approval must be signed under the creation's root.
    await expectUnavailable(
      { deployed: false, root },
      "approval_of_another_root",
      {
        approval: {
          ...fixture.approval,
          configuration: getSliceWalletRootConfigurationHash({
            publicKey: `0x04${"07".repeat(64)}`,
            salt: sliceWalletRootCreationSalt
          })
        }
      }
    )
    // The same passkey's root, under another salt than the chain's.
    await expectUnavailable(
      { deployed: true, root, rootSalt: `0x${"5a".repeat(32)}` },
      "approval_of_another_root"
    )
    expect(fixture.signed).toEqual([])
  })
})
