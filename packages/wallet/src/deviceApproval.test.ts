import { describe, expect, test } from "bun:test"
import {
  decodeFunctionData,
  getAddress,
  type Hex,
  hashTypedData,
  keccak256,
  size,
  toHex
} from "viem"
import {
  buildSliceWalletDeviceApprovalTypedData,
  getSliceWalletDeviceApprovalChallenge,
  parseSliceWalletDeviceApproval,
  serializeSliceWalletDeviceApproval,
  verifySliceWalletDeviceApproval
} from "./deviceApproval"
import {
  buildSliceWalletDeviceApprovalBurnCalls,
  isSliceWalletDeviceApprovalSpentRejection,
  readSliceWalletDeviceState,
  resolveSliceWalletDeviceAction
} from "./deviceState"
import { generateSliceWalletP256KeyPair } from "./p256"
import {
  getSliceWalletAccountTargetKey,
  sliceWalletAccountTargetVersionKey
} from "./protocol/accountTargetMarkers"
import { sliceWalletChainManifests } from "./protocol/chains"
import { sliceWalletKernelAddresses } from "./protocol/constants"
import {
  getSliceWalletDeviceInstallNonceKey,
  getSliceWalletDevicePermissionData,
  getSliceWalletDevicePermissionId
} from "./protocol/devicePermission"
import {
  buildKernelInstallTypedData,
  encodeKernelEnableSignature,
  encodeKernelPermissionSignature,
  getKernelPermissionInstalls,
  kernelAccountAbi,
  kernelEntryPoint
} from "./protocol/kernel"
import { getSliceWalletP256SignerId } from "./protocol/p256Server"
import {
  getSliceWalletRootConfigurationHash,
  getSliceWalletRootMessageApprovalHash,
  sliceWalletRootCreationSalt
} from "./protocol/weightedRoot"
import { createDeviceChain, type DeviceChainState } from "./test/deviceChain"
import { signTestPasskeyApproval } from "./test/passkeyApproval"
import type {
  SliceWalletDeviceApproval,
  SliceWalletDeviceState
} from "./types/device"
import type { SliceWalletP256KeyPair } from "./types/p256"

const account = "0x2222222222222222222222222222222222222222" as const
/** The device of the vectors shared with the contract tests. */
const credential = {
  credentialIdHash: `0x${"11".repeat(32)}`,
  publicKey: `0x04${"00".repeat(31)}01${"00".repeat(31)}02`
} as const
const permissionId = "0xf2fd7058" as const
const firstKey = 0x01f2fd705800000000000000000000000000000000000000n
const root = {
  credentialIdHash: `0x${"aa".repeat(32)}`,
  publicKey: `0x04${"00".repeat(31)}03${"00".repeat(31)}04`
} as const
const otherRoot = {
  credentialIdHash: `0x${"bb".repeat(32)}`,
  publicKey: `0x04${"00".repeat(31)}05${"00".repeat(31)}06`
} as const
const idOrigin = "https://id.slice.so"
/** The configuration of `root` as an account's creation installs it. */
const rootConfiguration = getSliceWalletRootConfigurationHash({
  publicKey: root.publicKey,
  salt: sliceWalletRootCreationSalt
})

const signApproval = async ({
  approvalIndex = 0,
  configuration = rootConfiguration,
  keyPair,
  origin = idOrigin,
  signedAccount = account
}: {
  approvalIndex?: number
  configuration?: Hex
  keyPair: SliceWalletP256KeyPair
  origin?: string
  signedAccount?: typeof account | "0x3333333333333333333333333333333333333333"
}) =>
  signTestPasskeyApproval({
    challenge: getSliceWalletDeviceApprovalChallenge({
      account: signedAccount,
      approvalIndex,
      configuration,
      credential
    }),
    key: keyPair.privateKey,
    origin,
    publicKey: keyPair.publicKeyHex
  })

describe("a device passkey's install-nonce key", () => {
  test("is the tagged permission id and the approval index, as the contract tests derive it", () => {
    expect(getSliceWalletDevicePermissionId(credential.credentialIdHash)).toBe(
      permissionId
    )
    expect(getSliceWalletDeviceInstallNonceKey({ permissionId })).toBe(firstKey)
    expect(
      toHex(
        getSliceWalletDeviceInstallNonceKey({ approvalIndex: 1, permissionId }),
        { size: 24 }
      )
    ).toBe("0x01f2fd705800000000000000000000000000000000000001")
    expect(
      toHex(
        getSliceWalletDeviceInstallNonceKey({
          approvalIndex: 3,
          permissionId: "0xffffffff"
        }),
        { size: 24 }
      )
    ).toBe("0x01ffffffff00000000000000000000000000000000000003")
  })

  test("is never key 0, which app grants are approved on", () => {
    expect(
      getSliceWalletDeviceInstallNonceKey({ permissionId: "0x00000000" })
    ).toBe(1n << 184n)
  })

  test("refuses an index or a permission id that is not one", () => {
    for (const approvalIndex of [-1, 1.5, 4, 0x1_0000_0000, Number.NaN])
      expect(() =>
        getSliceWalletDeviceInstallNonceKey({ approvalIndex, permissionId })
      ).toThrow("integer from 0 to 3")
    for (const id of ["0x1234", "0x1234567890", "0xzzzzzzzz"] as Hex[])
      expect(() =>
        getSliceWalletDeviceInstallNonceKey({ permissionId: id })
      ).toThrow("four bytes")
  })
})

describe("a device approval's typed data", () => {
  test("approves the device's permission at its key's first nonce, with no chain id", () => {
    const typedData = buildSliceWalletDeviceApprovalTypedData({
      account,
      credential
    })
    expect(typedData.domain).toEqual({
      name: "Kernel",
      verifyingContract: account,
      version: "0.4.0"
    })
    expect(typedData.primaryType).toBe("InstallPackages")
    expect(typedData.message.nonce).toBe(firstKey << 64n)
    expect(typedData.message.packages).toEqual([
      {
        internalData: permissionId,
        module: sliceWalletKernelAddresses.devicePolicy,
        moduleData: `${permissionId}${"00".repeat(28)}`,
        moduleType: 5n
      },
      {
        internalData: `${permissionId}e9ae5c53`,
        module: sliceWalletKernelAddresses.webAuthnSigner,
        moduleData: `${permissionId}${"00".repeat(28)}${"00".repeat(31)}01${"00".repeat(31)}02${"11".repeat(32)}`,
        moduleType: 6n
      }
    ])
  })

  // The same literals as DeviceSelfInstall.t.sol's
  // testTheWalletSdksDeviceApprovalEncodingIsTheOneKernelChecks, whose
  // helpers build what Kernel v4 accepts in that suite.
  test("hashes to the digest Kernel checks", () => {
    expect(
      hashTypedData(
        buildSliceWalletDeviceApprovalTypedData({ account, credential })
      )
    ).toBe("0xff274de4eeb221e5b887c9fd4f568c2420e7c441379402ae9616495b5a1c44b7")
    expect(
      hashTypedData(
        buildSliceWalletDeviceApprovalTypedData({
          account,
          approvalIndex: 1,
          credential
        })
      )
    ).toBe("0x8905f5b66e5ef3c03c7532dc13b42d45dbcbe1544f4527d85f3b2c876d164735")
  })

  test("is signed under the root's configuration hash, as WeightedValidator checks an install approval", () => {
    const configuration = keccak256(toHex("configuration"))
    const challenge = getSliceWalletDeviceApprovalChallenge({
      account,
      approvalIndex: 1,
      configuration,
      credential
    })
    expect(challenge).toBe(
      getSliceWalletRootMessageApprovalHash({
        configuration,
        hash: hashTypedData(
          buildSliceWalletDeviceApprovalTypedData({
            account,
            approvalIndex: 1,
            credential
          })
        ),
        validator: sliceWalletKernelAddresses.weightedValidator
      })
    )
    expect(
      getSliceWalletDeviceApprovalChallenge({
        account,
        approvalIndex: 1,
        configuration: rootConfiguration,
        credential
      })
    ).not.toBe(challenge)
  })

  test("is not a chain's own approval of the same packages", () => {
    const typedData = buildSliceWalletDeviceApprovalTypedData({
      account,
      credential
    })
    const chainBound = buildKernelInstallTypedData({
      account,
      chainId: 8453,
      nonce: typedData.message.nonce,
      packages: typedData.message.packages
    })
    expect(chainBound.domain.chainId).toBe(8453)
    expect(hashTypedData(chainBound)).not.toBe(hashTypedData(typedData))
  })

  test("names modules every chain's manifest keeps at the same addresses", () => {
    const permission = getSliceWalletDevicePermissionData(credential)
    for (const { contracts } of Object.values(sliceWalletChainManifests)) {
      expect(contracts.devicePolicy.address).toBe(
        permission.policies[0]?.address as never
      )
      expect(contracts.webAuthnSigner.address).toBe(permission.signer.address)
      expect(contracts.weightedValidator.address).toBe(
        sliceWalletKernelAddresses.weightedValidator
      )
      expect(contracts.entryPoint.address).toBe(kernelEntryPoint.address)
    }
  })

  test("is wrapped in the enable envelope Kernel reads", () => {
    const envelope = encodeKernelEnableSignature({
      enableSignature: `0x${"aa".repeat(40)}`,
      installNonce: firstKey << 64n,
      packages: getKernelPermissionInstalls(
        getSliceWalletDevicePermissionData(credential)
      ),
      userOperationSignature: encodeKernelPermissionSignature({
        policySignatures: ["0x"],
        signerSignature: `0x${"bb".repeat(40)}`
      })
    })
    expect(size(envelope)).toBe(1216)
    expect(keccak256(envelope)).toBe(
      "0x7b9287ae8d1f07a1405c0d9966f4c58dbaeadf8a52bb39d8a8d20fb5443a7855"
    )
  })
})

describe("a stored device approval", () => {
  const approval: SliceWalletDeviceApproval = {
    configuration: `0x${"CC".repeat(32)}`,
    index: 2,
    root: {
      credentialIdHash: `0x${"AA".repeat(32)}`,
      publicKey: `0x04${"0B".repeat(64)}`
    },
    signature: "0x"
  }

  test("is plain JSON that reads back the same, its hex in lowercase", async () => {
    const keyPair = await generateSliceWalletP256KeyPair()
    const signed = {
      ...approval,
      signature: await signApproval({ approvalIndex: 2, keyPair })
    }
    const stored = JSON.parse(
      JSON.stringify(serializeSliceWalletDeviceApproval(signed))
    )
    expect(stored).toEqual({
      configuration: `0x${"cc".repeat(32)}`,
      index: 2,
      root: {
        credentialIdHash: `0x${"aa".repeat(32)}`,
        publicKey: `0x04${"0b".repeat(64)}`
      },
      signature: signed.signature.toLowerCase()
    })
    expect(parseSliceWalletDeviceApproval(stored)).toEqual(stored)
  })

  test("is refused unless every field is what it should be", async () => {
    const keyPair = await generateSliceWalletP256KeyPair()
    const signature = await signApproval({ keyPair })
    const valid = { ...approval, signature }
    expect(() => parseSliceWalletDeviceApproval(valid)).not.toThrow()
    const invalid: [unknown, string][] = [
      [null, "not an object"],
      [[valid], "not an object"],
      [{ ...valid, root: "0x" }, "not an object"],
      [{ ...valid, index: "0" }, "not a number"],
      [{ ...valid, index: -1 }, "integer from 0 to 3"],
      [{ ...valid, index: 0.5 }, "integer from 0 to 3"],
      [
        { ...valid, root: { ...valid.root, credentialIdHash: "0x1234" } },
        "32 bytes"
      ],
      [
        { ...valid, root: { ...valid.root, credentialIdHash: 7 } },
        "root.credentialIdHash is not hex"
      ],
      [
        {
          ...valid,
          root: { ...valid.root, publicKey: `0x02${"0b".repeat(32)}` }
        },
        "uncompressed P-256"
      ],
      [{ ...valid, configuration: "0x1234" }, "configuration is 32 bytes"],
      [{ ...valid, configuration: undefined }, "configuration is not hex"],
      [{ ...valid, signature: "0x1234" }, "not a passkey approval"],
      [{ ...valid, signature: "signature" }, "signature is not hex"],
      [{ ...valid, signature: `0x${"00".repeat(4_097)}` }, "too long"]
    ]
    for (const [value, reason] of invalid)
      expect(() => parseSliceWalletDeviceApproval(value)).toThrow(reason)
    expect(() =>
      serializeSliceWalletDeviceApproval({ ...valid, signature: "0x1234" })
    ).toThrow("not a passkey approval")
  })
})

describe("a device approval's verification", () => {
  test("takes the root passkey's approval over this account, device, index and configuration alone", async () => {
    const rootKey = await generateSliceWalletP256KeyPair()
    const strangerKey = await generateSliceWalletP256KeyPair()
    const rootCredential = {
      credentialIdHash: root.credentialIdHash,
      publicKey: rootKey.publicKeyHex
    }
    const approval = {
      configuration: rootConfiguration,
      index: 0,
      root: rootCredential,
      signature: await signApproval({ keyPair: rootKey })
    }
    const verify = (
      overrides: Partial<Parameters<typeof verifySliceWalletDeviceApproval>[0]>
    ) =>
      verifySliceWalletDeviceApproval({
        account,
        approval,
        credential,
        idOrigin,
        rootCredential,
        ...overrides
      })

    expect(verify({})).toBe(true)
    // Read back from storage, it is the same approval.
    expect(
      verify({
        approval: parseSliceWalletDeviceApproval(
          JSON.parse(
            JSON.stringify(serializeSliceWalletDeviceApproval(approval))
          )
        )
      })
    ).toBe(true)

    expect(
      verify({ account: "0x3333333333333333333333333333333333333333" })
    ).toBe(false)
    expect(
      verify({
        credential: { ...credential, credentialIdHash: `0x${"12".repeat(32)}` }
      })
    ).toBe(false)
    expect(
      verify({
        credential: {
          ...credential,
          publicKey: `0x04${"00".repeat(31)}01${"00".repeat(31)}03`
        }
      })
    ).toBe(false)
    expect(verify({ approval: { ...approval, index: 1 } })).toBe(false)
    // Named under another configuration than the one it was signed under.
    expect(
      verify({
        approval: { ...approval, configuration: keccak256(toHex("another")) }
      })
    ).toBe(false)
    expect(verify({ idOrigin: "https://example.com" })).toBe(false)
    // Made at another origin than Slice ID's.
    expect(
      verify({
        approval: {
          ...approval,
          signature: await signApproval({
            keyPair: rootKey,
            origin: "https://example.com"
          })
        }
      })
    ).toBe(false)
    // Signed by a passkey that is not the root it names.
    expect(
      verify({
        approval: {
          ...approval,
          signature: await signApproval({ keyPair: strangerKey })
        }
      })
    ).toBe(false)
    // Signed by the passkey it names, which is not the root asked about.
    const strangerCredential = {
      credentialIdHash: otherRoot.credentialIdHash,
      publicKey: strangerKey.publicKeyHex
    }
    const strangers = {
      configuration: rootConfiguration,
      index: 0,
      root: strangerCredential,
      signature: await signApproval({ keyPair: strangerKey })
    }
    expect(verify({ approval: strangers })).toBe(false)
    expect(
      verify({ approval: strangers, rootCredential: strangerCredential })
    ).toBe(true)
    // Nothing that isn't an approval throws: it verifies nothing.
    expect(verify({ approval: { ...approval, signature: "0x1234" } })).toBe(
      false
    )
    expect(verify({ approval: { ...approval, index: -1 } })).toBe(false)
  })
})

const stateOf = async (
  state: DeviceChainState,
  approvalIndex?: number
): Promise<SliceWalletDeviceState> =>
  readSliceWalletDeviceState({
    account,
    ...(approvalIndex === undefined ? {} : { approvalIndex }),
    client: createDeviceChain({ account, state }).client,
    credential
  })

describe("a device passkey's state on a chain", () => {
  test("is one request", async () => {
    const chain = createDeviceChain({
      account,
      state: { deployed: true, root: root.publicKey }
    })
    await readSliceWalletDeviceState({
      account,
      client: chain.client,
      credential
    })
    expect(chain.requests).toEqual(["eth_call"])
  })

  test("where the account has no code", async () => {
    expect(await stateOf({ deployed: false, root: root.publicKey })).toEqual({
      approvalIndex: 0,
      deployed: false,
      entryPointNonce: {
        enabling: 0x0c02f2fd7058000000000000000000000000000000000000n << 64n,
        plain: 0x0002f2fd7058000000000000000000000000000000000000n << 64n
      },
      installNonce: firstKey << 64n,
      installNonceFloor: 0n,
      installed: false,
      permissionId,
      rootConfiguration: null,
      rootOwner: null
    })
  })

  test("where the account stands and does not hold the device", async () => {
    expect(
      await stateOf({
        deployed: true,
        entryPointSequence: { enabling: 1n, plain: 5n },
        root: root.publicKey
      })
    ).toEqual({
      approvalIndex: 0,
      deployed: true,
      entryPointNonce: {
        enabling:
          (0x0c02f2fd7058000000000000000000000000000000000000n << 64n) | 1n,
        plain: (0x0002f2fd7058000000000000000000000000000000000000n << 64n) | 5n
      },
      installNonce: firstKey << 64n,
      installNonceFloor: 0n,
      installed: false,
      permissionId,
      rootConfiguration,
      rootOwner: getAddress(getSliceWalletP256SignerId(root.publicKey))
    })
  })

  test("reads the root's configuration under its salt", async () => {
    const salt = keccak256(toHex("salt"))
    expect(
      (
        await stateOf({
          deployed: true,
          root: root.publicKey,
          rootSalt: salt
        })
      ).rootConfiguration
    ).toBe(
      getSliceWalletRootConfigurationHash({ publicKey: root.publicKey, salt })
    )
  })

  test("holds the device only under DevicePolicy with its own key", async () => {
    const held = (permission: DeviceChainState["permission"]) =>
      stateOf({ deployed: true, permission, root: root.publicKey }).then(
        ({ installed }) => installed
      )
    expect(await held({ publicKey: credential.publicKey })).toBe(true)
    expect(await held(null)).toBe(false)
    expect(await held({ publicKey: otherRoot.publicKey })).toBe(false)
    expect(
      await held({
        policies: [
          sliceWalletKernelAddresses.devicePolicy,
          sliceWalletKernelAddresses.scopedCallPolicy
        ],
        publicKey: credential.publicKey
      })
    ).toBe(false)
    expect(
      await held({
        policies: [sliceWalletKernelAddresses.scopedCallPolicy],
        publicKey: credential.publicKey
      })
    ).toBe(false)
    expect(await held({ policies: [], publicKey: credential.publicKey })).toBe(
      false
    )
    expect(
      await held({
        publicKey: credential.publicKey,
        signer: sliceWalletKernelAddresses.weightedEcdsaSigner
      })
    ).toBe(false)
  })

  test("reads the key of the approval asked about, and Kernel's floor", async () => {
    const secondKey = firstKey + 1n
    const state: DeviceChainState = {
      deployed: true,
      installSequences: new Map([[firstKey, 1n]]),
      root: root.publicKey
    }
    expect((await stateOf(state)).installNonce).toBe((firstKey << 64n) | 1n)
    expect(await stateOf(state, 1)).toMatchObject({
      approvalIndex: 1,
      installNonce: secondKey << 64n,
      installNonceFloor: 0n
    })
    expect(await stateOf({ ...state, floor: 3n }, 1)).toMatchObject({
      installNonce: (secondKey << 64n) | 3n,
      installNonceFloor: 3n
    })
  })

  test("reads the account's target in the same request, when asked", async () => {
    const targetHash = `0x${"7e".repeat(32)}` as const
    const chain = createDeviceChain({
      account,
      state: {
        deployed: true,
        installSequences: new Map([
          [sliceWalletAccountTargetVersionKey, 4n],
          [getSliceWalletAccountTargetKey(targetHash), 1n]
        ]),
        root: root.publicKey
      }
    })
    const read = (hash: Hex | null) =>
      readSliceWalletDeviceState({
        account,
        accountTarget: { hash },
        client: chain.client,
        credential
      })
    // The version the chain holds, and whether it holds exactly this target.
    expect((await read(targetHash)).accountTarget).toEqual({
      floor: 0n,
      holdsTarget: true,
      version: 4n
    })
    expect((await read(`0x${"7f".repeat(32)}`)).accountTarget).toEqual({
      floor: 0n,
      holdsTarget: false,
      version: 4n
    })
    expect((await read(null)).accountTarget).toEqual({
      floor: 0n,
      holdsTarget: null,
      version: 4n
    })
    // One request each, and the device's own state beside it as before.
    expect(chain.requests).toEqual(["eth_call", "eth_call", "eth_call"])
    const { accountTarget: _target, ...device } = await read(targetHash)
    expect(device).toEqual(
      await readSliceWalletDeviceState({
        account,
        client: chain.client,
        credential
      })
    )
    // A raised floor answers for every key below it: the version read is
    // then the floor's, and the caller is told.
    chain.state = { ...chain.state, floor: 6n }
    expect((await read(targetHash)).accountTarget).toEqual({
      floor: 6n,
      holdsTarget: false,
      version: 6n
    })
  })

  test("reads no target where the account has no code, or was not asked", async () => {
    const chain = createDeviceChain({
      account,
      state: { deployed: false, root: root.publicKey }
    })
    expect(
      (
        await readSliceWalletDeviceState({
          account,
          accountTarget: { hash: `0x${"7e".repeat(32)}` },
          client: chain.client,
          credential
        })
      ).accountTarget
    ).toEqual({ floor: 0n, holdsTarget: false, version: 0n })
    expect(
      "accountTarget" in
        (await readSliceWalletDeviceState({
          account,
          client: chain.client,
          credential
        }))
    ).toBe(false)
    // An account that answers only some views is never taken in part.
    const partial = createDeviceChain({
      account,
      state: { deployed: true, partial: true, root: root.publicKey }
    })
    await expect(
      readSliceWalletDeviceState({
        account,
        accountTarget: { hash: null },
        client: partial.client,
        credential
      })
    ).rejects.toThrow("only some of its views")
  })

  test("names no root configuration or owner where the root is another validation", async () => {
    const state = await stateOf({ deployed: true, root: "other" })
    expect(state.rootConfiguration).toBeNull()
    expect(state.rootOwner).toBeNull()
  })

  test("is never taken in part", async () => {
    const chain = createDeviceChain({
      account,
      state: { deployed: true, partial: true, root: root.publicKey }
    })
    await expect(
      readSliceWalletDeviceState({ account, client: chain.client, credential })
    ).rejects.toThrow("only some of its views")
  })
})

describe("how a device passkey acts on a chain", () => {
  const approval: SliceWalletDeviceApproval = {
    configuration: rootConfiguration,
    index: 0,
    root,
    signature: "0x1234"
  }
  const act = async (
    state: DeviceChainState,
    given: SliceWalletDeviceApproval | undefined = approval,
    creationRoot: typeof root | typeof otherRoot = root
  ) =>
    resolveSliceWalletDeviceAction({
      approval: given,
      creationRoot,
      state: await stateOf(state, given?.index)
    })
  const installed = { publicKey: credential.publicKey }

  test("plainly once it is installed, with or without an approval", async () => {
    const state = {
      deployed: true,
      permission: installed,
      root: root.publicKey
    }
    expect(await act(state)).toEqual({ mode: "plain" })
    expect(
      resolveSliceWalletDeviceAction({
        creationRoot: root,
        state: await stateOf(state)
      })
    ).toEqual({ mode: "plain" })
    // Installed by its approval, or by anyone who handed the approval in.
    expect(
      await act({ ...state, installSequences: new Map([[firstKey, 1n]]) })
    ).toEqual({ mode: "plain" })
    // Whoever the root is now.
    expect(await act({ ...state, root: otherRoot.publicKey })).toEqual({
      mode: "plain"
    })
  })

  test("by enabling itself with an unused approval of the chain's root", async () => {
    expect(await act({ deployed: true, root: root.publicKey })).toEqual({
      approval,
      installNonce: firstKey << 64n,
      mode: "enable"
    })
    // Where the account has no code, its root is the one it is created with.
    expect(await act({ deployed: false, root: otherRoot.publicKey })).toEqual({
      approval,
      installNonce: firstKey << 64n,
      mode: "enable"
    })
    const second = { ...approval, index: 1 }
    expect(
      await act(
        {
          deployed: true,
          installSequences: new Map([[firstKey, 1n]]),
          root: root.publicKey
        },
        second
      )
    ).toEqual({
      approval: second,
      installNonce: (firstKey + 1n) << 64n,
      mode: "enable"
    })
  })

  test("not at all without an approval", async () => {
    for (const deployed of [true, false])
      expect(
        resolveSliceWalletDeviceAction({
          creationRoot: root,
          state: await stateOf({ deployed, root: root.publicKey })
        })
      ).toEqual({ mode: "unavailable", reason: "no_approval" })
  })

  test("not at all once its approval is spent or burned", async () => {
    const spent = { mode: "unavailable", reason: "approval_spent" } as const
    expect(
      await act({
        deployed: true,
        installSequences: new Map([[firstKey, 1n]]),
        root: root.publicKey
      })
    ).toEqual(spent)
    // Kernel's floor raised under every key.
    expect(
      await act({ deployed: true, floor: 1n, root: root.publicKey })
    ).toEqual(spent)
    // Spent is for good, whoever the root is.
    expect(
      await act({
        deployed: true,
        installSequences: new Map([[firstKey, 2n]]),
        root: otherRoot.publicKey
      })
    ).toEqual(spent)
  })

  test("not at all where another root signs for the account", async () => {
    const another = {
      mode: "unavailable",
      reason: "approval_of_another_root"
    } as const
    expect(await act({ deployed: true, root: otherRoot.publicKey })).toEqual(
      another
    )
    expect(await act({ deployed: true, root: "other" })).toEqual(another)
    // The same passkey, its root reinstalled under another salt.
    expect(
      await act({
        deployed: true,
        root: root.publicKey,
        rootSalt: keccak256(toHex("salt"))
      })
    ).toEqual(another)
    // An account created with another root than the one that approved.
    expect(
      await act({ deployed: false, root: root.publicKey }, approval, otherRoot)
    ).toEqual(another)
  })

  test("only from the state read for its approval", async () => {
    const state = await stateOf({ deployed: true, root: root.publicKey }, 1)
    expect(() =>
      resolveSliceWalletDeviceAction({ approval, creationRoot: root, state })
    ).toThrow("another approval")
  })
})

describe("burning a device's approval", () => {
  const burn = async (state: DeviceChainState, approvalIndex?: number) =>
    buildSliceWalletDeviceApprovalBurnCalls({
      account,
      state: await stateOf(state, approvalIndex)
    })

  test("moves the device's key past the approval's nonce", async () => {
    const [call, ...others] = await burn({
      deployed: true,
      root: root.publicKey
    })
    expect(others).toEqual([])
    expect(call).toMatchObject({ to: account, value: 0n })
    expect(
      decodeFunctionData({ abi: kernelAccountAbi, data: call?.data ?? "0x" })
    ).toEqual({ args: [firstKey, 1n], functionName: "setNonce" })
    // An installed device whose approval is unused loses it the same way.
    expect(
      await burn({
        deployed: true,
        permission: { publicKey: credential.publicKey },
        root: root.publicKey
      })
    ).toEqual([call] as never)
    // In the operation that deploys the account, it burns there too.
    expect(await burn({ deployed: false, root: root.publicKey })).toEqual([
      call
    ] as never)
  })

  test("burns the key of the approval read", async () => {
    const [call] = await burn({ deployed: true, root: root.publicKey }, 1)
    expect(
      decodeFunctionData({ abi: kernelAccountAbi, data: call?.data ?? "0x" })
        .args
    ).toEqual([firstKey + 1n, 1n])
  })

  test("is nothing where the approval is already spent or burned", async () => {
    expect(
      await burn({
        deployed: true,
        installSequences: new Map([[firstKey, 1n]]),
        root: root.publicKey
      })
    ).toEqual([])
    expect(
      await burn({ deployed: true, floor: 2n, root: root.publicKey })
    ).toEqual([])
  })
})

describe("an enabling operation refused for a spent approval", () => {
  test("is Kernel's InvalidNonce() in validation, wherever the error keeps it", () => {
    const rejection = "AA23 reverted 0x756688fe"
    expect(isSliceWalletDeviceApprovalSpentRejection(rejection)).toBe(true)
    expect(
      isSliceWalletDeviceApprovalSpentRejection(
        new Error(`UserOperation reverted during simulation: ${rejection}`)
      )
    ).toBe(true)
    expect(
      isSliceWalletDeviceApprovalSpentRejection(
        Object.assign(new Error("The bundler refused the operation."), {
          details: "AA23 reverted: 0x756688FE"
        })
      )
    ).toBe(true)
    expect(
      isSliceWalletDeviceApprovalSpentRejection(
        new Error("Sending failed.", {
          cause: new Error("Request failed.", { cause: new Error(rejection) })
        })
      )
    ).toBe(true)
  })

  test("is no other refusal", () => {
    for (const other of [
      "AA24 signature error",
      "AA23 reverted 0x3ac16123",
      "AA23 reverted 0x23a6725b",
      "AA25 invalid account nonce",
      "0x756688fe"
    ]) {
      expect(isSliceWalletDeviceApprovalSpentRejection(other)).toBe(false)
      expect(isSliceWalletDeviceApprovalSpentRejection(new Error(other))).toBe(
        false
      )
    }
    expect(isSliceWalletDeviceApprovalSpentRejection(undefined)).toBe(false)
    expect(isSliceWalletDeviceApprovalSpentRejection({ message: "AA23" })).toBe(
      false
    )
  })
})
