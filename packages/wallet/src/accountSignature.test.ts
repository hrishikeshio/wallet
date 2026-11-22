import { describe, expect, test } from "bun:test"
import { erc6492BootstrapFactoryAbi } from "@slicekit/abi/wallet"
import {
  type Address,
  concat,
  encodeAbiParameters,
  encodeFunctionData,
  type Hex,
  keccak256,
  numberToHex,
  serializeErc6492Signature,
  stringToHex,
  toFunctionSelector,
  toHex
} from "viem"
import { serializeKernelErc6492Signature } from "./kernel/erc6492Bootstrap"
import {
  parseSliceWalletAccountSignature,
  readSliceWalletRootSignaturePasskeys
} from "./protocol/accountSignature"
import { sliceWalletKernelAddresses } from "./protocol/constants"
import { compressKernelErc6492BootstrapCalldata } from "./protocol/kernel/calldataCompression"
import { compressSliceWalletP256PublicKey } from "./protocol/weightedRoot"
import { getSliceWalletAccountCreation } from "./rotation/creation"

/** An account created at index 0 from a passkey with key coordinates 3 and 4. */
const root = {
  credentialIdHash: `0x${"aa".repeat(32)}`,
  publicKey: `0x04${"00".repeat(31)}03${"00".repeat(31)}04`
} as const
const creation = getSliceWalletAccountCreation({
  chainId: 31_337,
  credential: root,
  index: 0n
})
const account = creation.account
const { erc6492BootstrapFactory: helper, factory: kernelFactory } =
  sliceWalletKernelAddresses

/**
 * A root's ERC-1271 signature, type 0x00 and a packed passkey approval
 * signed by no one: the passkey's compressed key, `r` and `s`, 37 bytes of
 * authenticator data and the client data after its challenge.
 */
const rootSignature = (() => {
  const clientDataTail = stringToHex(
    ',"origin":"https://id.slice.so","crossOrigin":false}'
  )
  return concat([
    "0x00",
    "0x01",
    compressSliceWalletP256PublicKey(root.publicKey),
    toHex(9n, { size: 32 }),
    toHex(10n, { size: 32 }),
    numberToHex(37, { size: 2 }),
    `0x${"cc".repeat(37)}`,
    numberToHex((clientDataTail.length - 2) / 2, { size: 2 }),
    clientDataTail
  ])
})()

/** A permission's ERC-1271 signature: type 0x02, its id and its slots. */
const permissionSignature = concat([
  "0x02",
  "0xf2fd7058",
  encodeAbiParameters([{ type: "bytes[]" }], [["0x", "0x1234"]])
])

const parse = (signature: unknown, signer: Address = account) =>
  parseSliceWalletAccountSignature({ account: signer, signature })

const throughHelper = (call: Hex, signature: Hex = rootSignature) =>
  serializeErc6492Signature({
    address: helper,
    data: compressKernelErc6492BootstrapCalldata(call),
    signature
  })

describe("a Slice account's root signature, read alone", () => {
  test("is the account's own, bare or inside the account's creation", () => {
    expect(parse(rootSignature)).toBe(rootSignature)
    // KernelFactory's deploy call, as a chain without the helper carries it.
    expect(
      parse(
        serializeKernelErc6492Signature({
          factory: creation.factory,
          factoryData: creation.factoryData,
          kernelFactory,
          signature: rootSignature
        })
      )
    ).toBe(rootSignature)
    // The same call compressed through the bootstrap factory.
    const compressed = serializeKernelErc6492Signature({
      bootstrapFactory: helper,
      factory: creation.factory,
      factoryData: creation.factoryData,
      kernelFactory,
      signature: rootSignature
    })
    expect(compressed).toContain(helper.slice(2).toLowerCase())
    expect(parse(compressed)).toBe(rootSignature)
    // Hex in either case reads the same.
    expect(parse(rootSignature.toUpperCase().replace("0X", "0x"))).toBe(
      rootSignature
    )
  })

  test("is nothing for a permission's signature, or a key's own 65 bytes", () => {
    expect(parse(permissionSignature)).toBeNull()
    expect(
      parse(
        serializeKernelErc6492Signature({
          factory: creation.factory,
          factoryData: creation.factoryData,
          kernelFactory,
          signature: permissionSignature
        })
      )
    ).toBeNull()
    expect(parse(`0x00${"11".repeat(64)}`)).toBeNull()
    expect(parse("0x")).toBeNull()
    expect(parse("not hex")).toBeNull()
    expect(parse(42)).toBeNull()
  })

  test("is nothing where the wrapper does more than create the account", () => {
    // The helper's deployAndCall: the creation and a call to the account.
    const deployAndCall = encodeFunctionData({
      abi: erc6492BootstrapFactoryAbi,
      args: [
        [
          {
            internalData: "0x",
            module: sliceWalletKernelAddresses.weightedValidator,
            moduleData: "0x",
            moduleType: 1n
          }
        ],
        0n,
        "0x1234"
      ],
      functionName: "deployAndCall"
    })
    expect(parse(throughHelper(deployAndCall))).toBeNull()
    // A preparation through any target but KernelFactory and the helper.
    expect(
      parse(
        serializeErc6492Signature({
          address: account,
          data: "0x1234",
          signature: rootSignature
        })
      )
    ).toBeNull()
    // KernelFactory's creation of another account.
    const another = getSliceWalletAccountCreation({
      chainId: 31_337,
      credential: root,
      index: 1n
    })
    expect(
      parse(
        serializeKernelErc6492Signature({
          factory: another.factory,
          factoryData: another.factoryData,
          kernelFactory,
          signature: rootSignature
        })
      )
    ).toBeNull()
    // A wrapper inside a wrapper.
    const wrapped = serializeKernelErc6492Signature({
      factory: creation.factory,
      factoryData: creation.factoryData,
      kernelFactory,
      signature: rootSignature
    })
    expect(
      parse(
        serializeKernelErc6492Signature({
          factory: creation.factory,
          factoryData: creation.factoryData,
          kernelFactory,
          signature: wrapped
        })
      )
    ).toBeNull()
    // The creation with bytes after it.
    expect(
      parse(
        serializeErc6492Signature({
          address: kernelFactory,
          data: concat([creation.factoryData, "0x00"]),
          signature: rootSignature
        })
      )
    ).toBeNull()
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
