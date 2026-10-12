import { describe, expect, test } from "bun:test"
import {
  type Address,
  decodeAbiParameters,
  decodeFunctionData,
  type Hex,
  hashTypedData,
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
import { buildSliceWalletDeviceApprovalTypedData } from "./deviceApproval"
import { toSliceWalletDeviceSigner } from "./deviceValidator"
import {
  encodeSliceWalletSyntheticWebAuthnSignature,
  generateSliceWalletP256KeyPair
} from "./p256"
import { verifySliceWalletRootAssertion } from "./protocol/authorization"
import { sliceWalletKernelAddresses } from "./protocol/constants"
import {
  getSliceWalletDeviceInstallNonceKey,
  getSliceWalletDevicePermissionData
} from "./protocol/devicePermission"
import {
  decodeKernelNonce,
  getKernelPermissionInstalls,
  getKernelPermissionNonceKey,
  kernelFactoryAbi,
  kernelInstallAbiParameter,
  kernelStakerAbi,
  resolveSliceWalletDeployment
} from "./protocol/kernel"
import { getSliceWalletRegisteredKernelAccountAddress } from "./rootValidator"
import { createDeviceChain, type DeviceChainState } from "./test/deviceChain"
import type { SliceWalletDeviceApproval } from "./types/device"

/** Local development's chain, where the manifest names a Slice Staker. */
const chain = {
  ...anvil,
  contracts: { multicall3: base.contracts.multicall3 }
} as const
const chainId = chain.id
const idOrigin = "https://id.slice.so"
const recipient = "0x0000000000000000000000000000000000008128" as const

/** A root and a device passkey, the root's approval and the account. */
const createFixture = async () => {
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
  const approval: SliceWalletDeviceApproval = {
    index: 0,
    root: rootCredential,
    signature: await encodeSliceWalletSyntheticWebAuthnSignature({
      chainId,
      challenge: hashTypedData(
        buildSliceWalletDeviceApprovalTypedData({ account, credential })
      ),
      key: rootKey.privateKey,
      origin: idOrigin,
      rpId: "id.slice.so"
    })
  }
  const permission = getSliceWalletDevicePermissionData(credential)
  const installNonceKey = getSliceWalletDeviceInstallNonceKey({
    permissionId: permission.id
  })
  const create = async (
    state: DeviceChainState,
    given: { approval?: SliceWalletDeviceApproval } = { approval }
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
      verifySliceWalletRootAssertion({
        authorizationSignature: assertion as Hex,
        challenge: fixture.signed[0] as Hex,
        idOrigin,
        rootCredential: fixture.credential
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
      verifySliceWalletRootAssertion({
        authorizationSignature: envelope.signerSignature as Hex,
        challenge: fixture.signed[0] as Hex,
        idOrigin,
        rootCredential: fixture.credential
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
      abi: kernelStakerAbi,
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
      sliceWalletKernelAddresses.webAuthnRootValidator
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
