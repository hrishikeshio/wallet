import { describe, expect, test } from "bun:test"
import { erc6492BootstrapFactoryAbi } from "@slicekit/abi/wallet"
import {
  type Address,
  concat,
  decodeAbiParameters,
  decodeFunctionData,
  encodeAbiParameters,
  encodeFunctionData,
  type Hex,
  keccak256,
  multicall3Abi,
  serializeErc6492Signature,
  toFunctionSelector,
  toHex
} from "viem"
import { buildSliceWalletDeviceSignInProof } from "./deviceSignInProof"
import { serializeKernelErc6492Signature } from "./kernel/erc6492Bootstrap"
import {
  encodeSliceWalletDeviceSignInProof,
  parseSliceWalletAccountSignature,
  readSliceWalletRootSignaturePasskeys
} from "./protocol/accountSignature"
import { sliceWalletKernelAddresses } from "./protocol/constants"
import {
  getSliceWalletDeviceInstallNonceKey,
  getSliceWalletDevicePermissionData,
  getSliceWalletDevicePermissionId
} from "./protocol/devicePermission"
import {
  getKernelPermissionInstalls,
  getKernelStakerFactoryArgs,
  kernelFactoryAbi,
  kernelInstallByApprovalAbi,
  resolveSliceWalletDeployment
} from "./protocol/kernel"
import {
  compressKernelErc6492BootstrapCalldata,
  decompressKernelErc6492BootstrapCalldata
} from "./protocol/kernel/calldataCompression"
import {
  buildRecoveryPermissionInitConfig,
  createSliceWalletRecoveryKeyGuardians
} from "./protocol/recovery"
import type { SliceKernelInstall } from "./protocol/types/kernel"
import { getSliceWalletAccountCreation } from "./rotation/creation"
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

const account = signInAccount
const { erc6492BootstrapFactory: helper, factory: kernelFactory } =
  sliceWalletKernelAddresses
const multicall3 = "0xcA11bde05977b3631167028862bE2a173976CA11" as const
const erc6492Suffix = `0x${"6492".repeat(16)}` as const

const parse = (signature: unknown, signer: Address = account) =>
  parseSliceWalletAccountSignature({ account: signer, signature })

const devicePackages = getKernelPermissionInstalls(
  getSliceWalletDevicePermissionData(signInDevice)
)
const installNonce =
  getSliceWalletDeviceInstallNonceKey({
    permissionId: signInDevicePermissionId
  }) << 64n
const [creationPackages, creationIndex] = decodeFunctionData({
  abi: kernelFactoryAbi,
  data: signInCreation.factoryData
}).args

/** The approval's hand-in, with any part of it replaced. */
const handIn = ({
  nonce = installNonce,
  packages = devicePackages,
  replayable = true,
  signature = signInApproval.signature
}: {
  nonce?: bigint
  packages?: readonly SliceKernelInstall[]
  replayable?: boolean
  signature?: Hex
} = {}) =>
  encodeFunctionData({
    abi: kernelInstallByApprovalAbi,
    args: [replayable, nonce, packages, signature],
    functionName: "installModule"
  })

/** The helper's call, uncompressed: the creation, then a call to the account. */
const deployAndCall = (
  data: Hex,
  packages: readonly SliceKernelInstall[] = creationPackages,
  index = creationIndex
) =>
  encodeFunctionData({
    abi: erc6492BootstrapFactoryAbi,
    args: [packages, index, data],
    functionName: "deployAndCall"
  })

const wrap = (
  address: Address,
  data: Hex,
  signature: Hex = signInDeviceSignature
) => serializeErc6492Signature({ address, data, signature })

/** A proof in the helper layout around any hand-in. */
const throughHelper = (data: Hex = handIn(), signature?: Hex) =>
  wrap(
    helper,
    compressKernelErc6492BootstrapCalldata(deployAndCall(data)),
    signature
  )
/** A proof in the account layout around any hand-in. */
const toTheAccount = (data: Hex = handIn(), signature?: Hex) =>
  wrap(account, data, signature)

const carried = {
  approvalIndex: 0,
  approvalSignature: signInApproval.signature,
  credential: signInDevice,
  installNonce
}

describe("a Slice account's signature, read alone", () => {
  test("is the root's, bare or inside the account's creation", () => {
    const root = { kind: "root", signature: signInRootSignature } as const
    expect(parse(signInRootSignature)).toEqual(root)
    // KernelFactory's deploy call, as a chain without the helper carries it.
    expect(
      parse(
        serializeKernelErc6492Signature({
          factory: signInCreation.factory,
          factoryData: signInCreation.factoryData,
          kernelFactory,
          signature: signInRootSignature
        })
      )
    ).toEqual(root)
    // The same call compressed through the bootstrap factory.
    const compressed = serializeKernelErc6492Signature({
      bootstrapFactory: helper,
      factory: signInCreation.factory,
      factoryData: signInCreation.factoryData,
      kernelFactory,
      signature: signInRootSignature
    })
    expect(compressed).toContain(helper.slice(2).toLowerCase())
    expect(parse(compressed)).toEqual(root)
  })

  test("is an installed device's, bare or inside the account's creation", () => {
    const device = {
      kind: "device",
      permissionId: signInDevicePermissionId,
      proof: null,
      signature: signInDeviceSignature
    } as const
    expect(
      getSliceWalletDevicePermissionId(signInDevice.credentialIdHash)
    ).toBe(signInDevicePermissionId)
    expect(parse(signInDeviceSignature)).toEqual(device)
    for (const bootstrapFactory of [helper, undefined])
      expect(
        parse(
          serializeKernelErc6492Signature({
            ...(bootstrapFactory === undefined ? {} : { bootstrapFactory }),
            factory: signInCreation.factory,
            factoryData: signInCreation.factoryData,
            kernelFactory,
            signature: signInDeviceSignature
          })
        )
      ).toEqual(device)
    // A typed-data signature ends with its ERC-7739 trailer: the same answer.
    const typed = concat([
      signInDeviceSignature,
      `0x${"ab".repeat(80)}`,
      "0x0010"
    ])
    expect(parse(typed)).toMatchObject({
      kind: "device",
      permissionId: signInDevicePermissionId,
      proof: null
    })
  })

  test("is a device's sign-in proof through the helper", () => {
    const proof = buildSliceWalletDeviceSignInProof({
      account,
      approval: signInApproval,
      chainId: signInChainId,
      creation: signInCreation,
      credential: signInDevice,
      signature: signInDeviceSignature
    })
    expect(proof).toBe(throughHelper())
    const read = parse(proof)
    expect(read).toEqual({
      kind: "device",
      permissionId: signInDevicePermissionId,
      proof: {
        ...carried,
        creation: { index: 0n, packages: creationPackages },
        layout: "helper"
      },
      signature: signInDeviceSignature
    })
    // The creation it names is the account's: its root passkey, at index 0.
    expect(read?.kind === "device" && read.proof?.layout === "helper").toBe(
      true
    )
    expect(creationPackages[0]?.module).toBe(
      sliceWalletKernelAddresses.weightedValidator
    )
  })

  test("is a device's sign-in proof to the account itself", () => {
    const proof = buildSliceWalletDeviceSignInProof({
      account,
      approval: signInApproval,
      chainId: signInChainId,
      credential: signInDevice,
      signature: signInDeviceSignature
    })
    expect(proof).toBe(toTheAccount())
    expect(parse(proof)).toEqual({
      kind: "device",
      permissionId: signInDevicePermissionId,
      proof: { ...carried, layout: "account" },
      signature: signInDeviceSignature
    })
  })

  test("reads a later approval's index, and an account created with recovery", async () => {
    const { initConfig } = await buildRecoveryPermissionInitConfig({
      chainId: signInChainId,
      recoveryGuardians: createSliceWalletRecoveryKeyGuardians(
        "0x0000000000000000000000000000000000000abc"
      )
    })
    const creation = getSliceWalletAccountCreation({
      chainId: signInChainId,
      credential: signInRoot,
      index: 7n,
      initConfig
    })
    const [packages, index] = decodeFunctionData({
      abi: kernelFactoryAbi,
      data: creation.factoryData
    }).args
    const read = parse(
      encodeSliceWalletDeviceSignInProof({
        account: creation.account,
        approvalIndex: 3,
        approvalSignature: signInApproval.signature,
        creation: { index, packages },
        credential: signInDevice,
        signature: signInDeviceSignature
      }),
      creation.account
    )
    expect(read).toMatchObject({
      kind: "device",
      proof: {
        approvalIndex: 3,
        creation: { index: 7n, packages },
        installNonce:
          getSliceWalletDeviceInstallNonceKey({
            approvalIndex: 3,
            permissionId: signInDevicePermissionId
          }) << 64n,
        layout: "helper"
      }
    })
    expect(packages).toHaveLength(1 + initConfig.length)
  })

  test("reads hex in either case to the same answer", () => {
    for (const signature of [
      signInRootSignature,
      signInDeviceSignature,
      throughHelper(),
      toTheAccount()
    ]) {
      const upper = `0x${signature.slice(2).toUpperCase()}`
      expect(parse(upper)).toEqual(parse(signature))
      expect(parse(upper)).not.toBeNull()
    }
    expect(parse(toTheAccount(), account.toLowerCase() as Address)).toEqual(
      parse(toTheAccount())
    )
  })
})

describe("a signature it cannot classify", () => {
  test("is not bytes, or asks for another validation", () => {
    for (const signature of [
      undefined,
      null,
      1,
      "",
      "0x",
      "1234",
      "0xzz",
      // Half a byte.
      `${signInRootSignature}0`,
      // A validator named in the signature, which is not the root.
      concat(["0x01", sliceWalletKernelAddresses.weightedValidator, "0x1234"]),
      "0x03",
      // A permission's type with no room for its id.
      "0x02f2fd70"
    ])
      expect(parse(signature)).toBeNull()
  })

  test("is a key's own 65-byte signature, whatever its first byte", () => {
    // An EOA's signature starts with any byte: 0x00 and 0x02 name no Kernel
    // validation there.
    for (const first of ["00", "02", "1b", "ff"])
      expect(
        parseSliceWalletAccountSignature({
          account,
          signature: `0x${first}${"11".repeat(64)}`
        })
      ).toBeNull()
  })

  test("prepares through a target that is neither the account nor Slice's", () => {
    // Multicall3 creating the account and handing in the approval.
    const aggregate = encodeFunctionData({
      abi: multicall3Abi,
      args: [
        [
          {
            allowFailure: true,
            callData: signInCreation.factoryData,
            target: kernelFactory
          },
          { allowFailure: false, callData: handIn(), target: account }
        ]
      ],
      functionName: "aggregate3"
    })
    expect(parse(wrap(multicall3, aggregate))).toBeNull()
    // The helper's own preparation at another address.
    const compressed = compressKernelErc6492BootstrapCalldata(
      deployAndCall(handIn())
    )
    expect(parse(wrap(helper, compressed))).not.toBeNull()
    for (const target of [
      // One bit from the helper's address.
      "0x2a0937a0b159b78e0c28944d98a96685882e9c41",
      multicall3,
      kernelFactory,
      account
    ] as const)
      expect(parse(wrap(target, compressed))).toBeNull()
    // The hand-in to another account than the signer's.
    expect(
      parse(wrap("0x2222222222222222222222222222222222222222", handIn()))
    ).toBeNull()
    expect(parse(wrap(kernelFactory, handIn()))).toBeNull()
    // The creation through the Staker, as a UserOperation deploys.
    const staker = resolveSliceWalletDeployment({
      chainId: signInChainId
    }).staker
    if (staker === null) throw new Error("Local development names a Staker.")
    const staked = getKernelStakerFactoryArgs({
      factory: signInCreation.factory,
      factoryData: signInCreation.factoryData,
      staker
    })
    expect(
      parse(wrap(staked.factory, staked.factoryData, signInRootSignature))
    ).toBeNull()
  })

  test("hands in more or other than one device permission", () => {
    const other = getKernelPermissionInstalls(
      getSliceWalletDevicePermissionData({
        credentialIdHash: `0x${"22".repeat(32)}`,
        publicKey: signInDevice.publicKey
      })
    )
    const [policy, signer] = devicePackages as [
      SliceKernelInstall,
      SliceKernelInstall
    ]
    for (const packages of [
      // Two device permissions under one approval.
      [...devicePackages, ...other],
      // A validator: the account's own root package.
      creationPackages,
      [...devicePackages, ...creationPackages],
      // Half a permission, or its packages in another order.
      [policy],
      [signer],
      [signer, policy],
      [],
      // The signer granted another selector than Kernel's execute.
      [
        policy,
        { ...signer, internalData: `${signInDevicePermissionId}deadbeef` }
      ],
      // Another policy than DevicePolicy.
      [
        { ...policy, module: sliceWalletKernelAddresses.scopedCallPolicy },
        signer
      ]
    ] as SliceKernelInstall[][]) {
      expect(parse(throughHelper(handIn({ packages })))).toBeNull()
      expect(parse(toTheAccount(handIn({ packages })))).toBeNull()
    }
  })

  test("spends another install nonce than the device's own approval's", () => {
    for (const nonce of [
      // Key 0, where the root approves app grants: its first and a later one.
      0n,
      5n,
      // The device's key past its first nonce.
      installNonce + 1n,
      // Another permission's approval key.
      getSliceWalletDeviceInstallNonceKey({ permissionId: "0xf2fd7059" }) <<
        64n,
      // Bits set between the permission id and the approval index.
      installNonce | (1n << 100n)
    ]) {
      expect(parse(throughHelper(handIn({ nonce })))).toBeNull()
      expect(parse(toTheAccount(handIn({ nonce })))).toBeNull()
    }
  })

  test("is signed under another permission than the one handed in", () => {
    const stranger = permissionSignature(
      "0xf2fd7059",
      placeholderAssertion("bb", "grant", 7n, 8n)
    )
    expect(parse(stranger)).toMatchObject({ permissionId: "0xf2fd7059" })
    for (const signature of [stranger, signInRootSignature]) {
      expect(parse(throughHelper(handIn(), signature))).toBeNull()
      expect(parse(toTheAccount(handIn(), signature))).toBeNull()
    }
  })

  test("carries an approval Kernel would check for one chain, or of no size", () => {
    for (const data of [
      handIn({ replayable: false }),
      handIn({ signature: "0x" }),
      handIn({ signature: `0x${"aa".repeat(4_097)}` })
    ]) {
      expect(parse(throughHelper(data))).toBeNull()
      expect(parse(toTheAccount(data))).toBeNull()
    }
    expect(
      parse(toTheAccount(handIn({ signature: `0x${"aa".repeat(4_096)}` })))
    ).not.toBeNull()
  })

  test("has bytes after any of its parts", () => {
    const more = (hex: Hex) => `${hex}00` as Hex
    // After the hand-in, in both layouts.
    expect(parse(toTheAccount(more(handIn())))).toBeNull()
    expect(parse(throughHelper(more(handIn())))).toBeNull()
    // After the helper's call, compressed as it then is.
    expect(
      parse(
        wrap(
          helper,
          compressKernelErc6492BootstrapCalldata(more(deployAndCall(handIn())))
        )
      )
    ).toBeNull()
    // After the compressed bytes: a run cut short, and one more byte.
    const compressed = compressKernelErc6492BootstrapCalldata(
      deployAndCall(handIn())
    )
    expect(parse(wrap(helper, more(compressed)))).toBeNull()
    expect(parse(wrap(helper, `${compressed}01`))).toBeNull()
    // After the creation's call, raw and compressed.
    expect(
      parse(
        wrap(
          kernelFactory,
          more(signInCreation.factoryData),
          signInRootSignature
        )
      )
    ).toBeNull()
    expect(
      parse(
        wrap(
          helper,
          compressKernelErc6492BootstrapCalldata(
            more(signInCreation.factoryData)
          ),
          signInRootSignature
        )
      )
    ).toBeNull()
    // After the wrapper, before its suffix.
    const proof = toTheAccount()
    const body = proof.slice(0, -64) as Hex
    expect(parse(concat([body, "0x00", erc6492Suffix]))).toBeNull()
    expect(
      parse(concat([body, `0x${"00".repeat(32)}`, erc6492Suffix]))
    ).toBeNull()
  })

  test("is compressed otherwise than the compressor writes it", () => {
    const call = deployAndCall(handIn())
    const compressed = compressKernelErc6492BootstrapCalldata(call)
    // The first run of several zero bytes after the selector, as two runs.
    const bytes = compressed.slice(2)
    const at = bytes.indexOf("001f", 8)
    expect(at % 2).toBe(0)
    const respelled =
      `0x${bytes.slice(0, at)}000f000f${bytes.slice(at + 4)}` as Hex
    expect(respelled).not.toBe(compressed)
    // The contract expands both to the same call.
    expect(decompressKernelErc6492BootstrapCalldata(respelled)).toBe(call)
    expect(parse(wrap(helper, compressed))).not.toBeNull()
    expect(parse(wrap(helper, respelled))).toBeNull()
    // The call itself, not compressed: the helper would run it all the same.
    expect(parse(wrap(helper, call))).toBeNull()
    expect(
      parse(wrap(helper, signInCreation.factoryData, signInRootSignature))
    ).toBeNull()
  })

  test("names a creation that derives another account", () => {
    const elsewhere = getSliceWalletAccountCreation({
      chainId: signInChainId,
      credential: signInRoot,
      index: 1n
    })
    expect(
      parse(wrap(kernelFactory, elsewhere.factoryData, signInRootSignature))
    ).toBeNull()
    expect(
      parse(
        wrap(
          helper,
          compressKernelErc6492BootstrapCalldata(elsewhere.factoryData),
          signInRootSignature
        )
      )
    ).toBeNull()
    expect(
      parse(
        wrap(
          helper,
          compressKernelErc6492BootstrapCalldata(
            deployAndCall(handIn(), creationPackages, 1n)
          )
        )
      )
    ).toBeNull()
    // For that account they are its own.
    expect(
      parse(
        wrap(kernelFactory, elsewhere.factoryData, signInRootSignature),
        elsewhere.account
      )
    ).toMatchObject({ kind: "root" })
    // KernelFactory's other function with the same arguments.
    expect(
      parse(
        wrap(
          kernelFactory,
          encodeFunctionData({
            abi: kernelFactoryAbi,
            args: [creationPackages, creationIndex],
            functionName: "getAddress"
          }),
          signInRootSignature
        )
      )
    ).toBeNull()
  })

  test("is a wrapper inside a wrapper, or one encoded another way", () => {
    // Kernel opens a wrapper too, so the signature it would check is the
    // innermost: a device's, behind what reads as a root's zero byte.
    const inner = wrap(kernelFactory, signInCreation.factoryData)
    expect(parse(inner)).toMatchObject({ kind: "device", proof: null })
    expect(inner.slice(2, 4)).toBe("00")
    expect(
      parse(wrap(kernelFactory, signInCreation.factoryData, inner))
    ).toBeNull()
    expect(parse(toTheAccount(handIn(), toTheAccount()))).toBeNull()
    expect(parse(throughHelper(handIn(), throughHelper()))).toBeNull()

    // The same three values with the two byte strings stored in the other
    // order: Solidity's decoder reads it, and it is not the one encoding.
    const [preparation, signature] = [handIn(), signInDeviceSignature]
    const head = encodeAbiParameters(
      [{ type: "address" }, { type: "uint256" }, { type: "uint256" }],
      [
        account,
        0x60n + 32n + BigInt(Math.ceil((signature.length - 2) / 64) * 32),
        0x60n
      ]
    )
    const tail = (bytes: Hex) =>
      encodeAbiParameters([{ type: "bytes" }], [bytes]).slice(66)
    const reordered = concat([
      head,
      `0x${tail(signature)}`,
      `0x${tail(preparation)}`,
      erc6492Suffix
    ])
    expect(reordered.length).toBe(toTheAccount().length)
    expect(
      decodeAbiParameters(
        [{ type: "address" }, { type: "bytes" }, { type: "bytes" }],
        reordered.slice(0, -64) as Hex
      )
    ).toEqual([account, preparation, signature])
    expect(parse(reordered)).toBeNull()
  })

  test("after its suffix has more bytes: no wrapper to Kernel, which reads a root's type", () => {
    const trailing = `${toTheAccount()}00` as Hex
    expect(parse(trailing)).toEqual({ kind: "root", signature: trailing })
  })
})

describe("the bootstrap factory's compressed calls", () => {
  // A compressed call starts with its selector negated. Were that another of
  // the helper's selectors, the helper would run the bytes as they are and
  // this parser would read them expanded.
  test("cannot be taken for one of its functions", () => {
    const selectors = [
      "deploy((uint256,address,bytes,bytes)[],uint256)",
      "deployAndCall((uint256,address,bytes,bytes)[],uint256,bytes)",
      "KERNEL_FACTORY()"
    ].map((signature) => toFunctionSelector(signature))
    expect(selectors).toEqual(["0x0609747b", "0xfaf4c9a7", "0x02f6c025"])
    const negated = selectors.map(
      (selector) =>
        `0x${(~Number(selector) >>> 0).toString(16).padStart(8, "0")}`
    )
    for (const selector of negated) expect(selectors).not.toContain(selector)
  })
})

describe("the passkeys a root signature names", () => {
  const key = `0x02${"11".repeat(32)}` as const
  const other = `0x03${"22".repeat(32)}` as const
  const approval = (publicKey: Hex) =>
    concat([
      "0x01",
      publicKey,
      `0x${"33".repeat(64)}`,
      "0x0025",
      `0x${"44".repeat(37)}`,
      "0x0002",
      "0x7d7d"
    ])
  // A secp256k1 approval (type 0) names no passkey.
  const ecdsa = concat(["0x00", `0x${"55".repeat(65)}`])
  const tail = concat([
    keccak256(toHex("an app")),
    keccak256(toHex("its contents")),
    toHex("Grant(bytes32 id)"),
    "0x0011"
  ])

  test("reads every passkey approval, with a TypedDataSign tail or without", () => {
    const root = concat(["0x00", approval(key), ecdsa, approval(other)])
    expect(readSliceWalletRootSignaturePasskeys(root)).toEqual([key, other])
    expect(readSliceWalletRootSignaturePasskeys(concat([root, tail]))).toEqual([
      key,
      other
    ])
  })

  test("names nothing for another kind of signature", () => {
    expect(
      readSliceWalletRootSignaturePasskeys(
        concat(["0x02", "0x12345678", approval(key)])
      )
    ).toEqual([])
    expect(readSliceWalletRootSignaturePasskeys("0x00")).toEqual([])
    expect(
      readSliceWalletRootSignaturePasskeys(concat(["0x00", "0xdead"]))
    ).toEqual([])
  })
})
