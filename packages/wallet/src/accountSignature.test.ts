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
  numberToHex,
  serializeErc6492Signature,
  size,
  slice,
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
import {
  getKernelStakerFactoryArgs,
  kernelFactoryAbi,
  resolveSliceWalletDeployment
} from "./protocol/kernel"
import {
  compressKernelErc6492BootstrapCalldata,
  decompressKernelErc6492BootstrapCalldata
} from "./protocol/kernel/calldataCompression"
import { testOwnerKey } from "./protocol/test/testOwnerKey"
import { getSliceWalletAccountCreation } from "./rotation/creation"

/**
 * An account created at index 0 from an owner whose passkey has key
 * coordinates 3 and 4.
 */
const root = {
  credentialIdHash: `0x${"aa".repeat(32)}`,
  publicKey: testOwnerKey(`0x04${"00".repeat(31)}03${"00".repeat(31)}04`)
} as const
const creation = getSliceWalletAccountCreation({
  chainId: 31_337,
  credential: root,
  index: 0n
})
const account = creation.account
const { erc6492BootstrapFactory: helper, factory: kernelFactory } =
  sliceWalletKernelAddresses
const erc6492Suffix = `0x${"6492".repeat(16)}` as const

/**
 * A root's ERC-1271 signature, type 0x00 and a packed passkey approval
 * signed by no one: its signer (P256KeyVerifier, then the passkey's
 * `x ‖ y`), then its signature: `r` and `s`, 37 bytes of authenticator data
 * and the client data after its challenge.
 */
const rootSignature = (() => {
  const clientDataTail = stringToHex(
    ',"origin":"https://id.slice.so","crossOrigin":false}'
  )
  const signature = concat([
    toHex(9n, { size: 32 }),
    toHex(10n, { size: 32 }),
    numberToHex(37, { size: 2 }),
    `0x${"cc".repeat(37)}`,
    clientDataTail
  ])
  return concat([
    "0x00",
    "0x01",
    numberToHex(84, { size: 2 }),
    // Hex as a signature carries it: lowercase.
    sliceWalletKernelAddresses.p256KeyVerifier.toLowerCase() as Hex,
    slice(root.publicKey, 1, 65),
    numberToHex(size(signature), { size: 2 }),
    signature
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

describe("a signature it cannot classify", () => {
  /** A wrapper of `signature` with `preparation` through `target`. */
  const wrap = (target: Address, preparation: Hex, signature = rootSignature) =>
    serializeErc6492Signature({ address: target, data: preparation, signature })
  const compressed = compressKernelErc6492BootstrapCalldata(
    creation.factoryData
  )

  test("is not bytes, or asks for another validation", () => {
    for (const signature of [
      undefined,
      null,
      1,
      "",
      "1234",
      "0xzz",
      // Half a byte.
      `${rootSignature}0`,
      // A validator named in the signature, which is not the root.
      concat(["0x01", sliceWalletKernelAddresses.weightedValidator, "0x1234"]),
      "0x03",
      // A permission's type with no room for its id.
      "0x02f2fd70"
    ])
      expect(parse(signature)).toBeNull()
  })

  test("prepares through a target that is neither KernelFactory nor Slice's bootstrap factory", () => {
    expect(parse(wrap(helper, compressed))).toBe(rootSignature)
    for (const target of [
      // One bit from the helper's address.
      "0x2a0937a0b159b78e0c28944d98a96685882e9c41",
      "0xcA11bde05977b3631167028862bE2a173976CA11",
      kernelFactory,
      account
    ] as const)
      expect(parse(wrap(target, compressed))).toBeNull()
    // The creation through the Staker, as a UserOperation deploys.
    const { staker } = resolveSliceWalletDeployment({ chainId: 31_337 })
    if (staker === null) throw new Error("Local development names a Staker.")
    const staked = getKernelStakerFactoryArgs({
      factory: creation.factory,
      factoryData: creation.factoryData,
      staker
    })
    expect(parse(wrap(staked.factory, staked.factoryData))).toBeNull()
  })

  test("is compressed otherwise than the compressor writes it", () => {
    // The first run of 31 zero bytes after the selector, as 15 and 16.
    const bytes = compressed.slice(2)
    const at = bytes.indexOf("001e", 8)
    expect(at % 2).toBe(0)
    const respelled =
      `0x${bytes.slice(0, at)}000e000f${bytes.slice(at + 4)}` as Hex
    expect(respelled).not.toBe(compressed)
    // The contract expands both to the same call.
    expect(decompressKernelErc6492BootstrapCalldata(respelled)).toBe(
      creation.factoryData
    )
    expect(parse(wrap(helper, respelled))).toBeNull()
    // The call itself, not compressed: the helper would run it all the same.
    expect(parse(wrap(helper, creation.factoryData))).toBeNull()
  })

  test("names KernelFactory's other function, or a creation of another account", () => {
    const [packages, index] = decodeFunctionData({
      abi: kernelFactoryAbi,
      data: creation.factoryData
    }).args
    expect(
      parse(
        wrap(
          kernelFactory,
          encodeFunctionData({
            abi: kernelFactoryAbi,
            args: [packages, index],
            functionName: "getAddress"
          })
        )
      )
    ).toBeNull()
    const elsewhere = getSliceWalletAccountCreation({
      chainId: 31_337,
      credential: root,
      index: 1n
    })
    expect(
      parse(
        wrap(
          helper,
          compressKernelErc6492BootstrapCalldata(elsewhere.factoryData)
        )
      )
    ).toBeNull()
    // For that account it is its own.
    expect(
      parse(wrap(kernelFactory, elsewhere.factoryData), elsewhere.account)
    ).toBe(rootSignature)
  })

  test("is a wrapper encoded another way than its one encoding", () => {
    // The same three values with the two byte strings stored in the other
    // order: Solidity's decoder reads it, and it is not the one encoding.
    const preparation = creation.factoryData
    const head = encodeAbiParameters(
      [{ type: "address" }, { type: "uint256" }, { type: "uint256" }],
      [
        kernelFactory,
        0x60n + 32n + BigInt(Math.ceil((rootSignature.length - 2) / 64) * 32),
        0x60n
      ]
    )
    const tail = (bytes: Hex) =>
      encodeAbiParameters([{ type: "bytes" }], [bytes]).slice(66)
    const reordered = concat([
      head,
      `0x${tail(rootSignature)}`,
      `0x${tail(preparation)}`,
      erc6492Suffix
    ])
    const ordered = wrap(kernelFactory, preparation)
    expect(reordered.length).toBe(ordered.length)
    expect(
      decodeAbiParameters(
        [{ type: "address" }, { type: "bytes" }, { type: "bytes" }],
        reordered.slice(0, -64) as Hex
      ).slice(1)
    ).toEqual([preparation, rootSignature])
    expect(parse(ordered)).toBe(rootSignature)
    expect(parse(reordered)).toBeNull()
  })

  test("has bytes after any of its parts", () => {
    const more = (hex: Hex) => `${hex}00` as Hex
    // After the compressed bytes: a run cut short, and one more byte.
    expect(parse(wrap(helper, more(compressed)))).toBeNull()
    expect(parse(wrap(helper, `${compressed}01`))).toBeNull()
    // After the creation's call, compressed.
    expect(
      parse(
        wrap(
          helper,
          compressKernelErc6492BootstrapCalldata(more(creation.factoryData))
        )
      )
    ).toBeNull()
    // After the wrapper, before its suffix.
    const body = wrap(kernelFactory, creation.factoryData).slice(0, -64) as Hex
    expect(parse(concat([body, "0x00", erc6492Suffix]))).toBeNull()
    expect(
      parse(concat([body, `0x${"00".repeat(32)}`, erc6492Suffix]))
    ).toBeNull()
    // After its suffix: no wrapper to Kernel, which reads a root's type.
    const trailing = more(wrap(kernelFactory, creation.factoryData))
    expect(parse(trailing)).toBe(trailing)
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
  const key = `0x04${"11".repeat(64)}` as const
  const other = `0x04${"22".repeat(64)}` as const
  // A packed passkey approval: its signer (P256KeyVerifier, then `x ‖ y`),
  // then `r ‖ s`, its authenticator data and its client data tail.
  const approval = (publicKey: Hex) =>
    concat([
      "0x01",
      "0x0054",
      sliceWalletKernelAddresses.p256KeyVerifier,
      slice(publicKey, 1),
      "0x0069",
      `0x${"33".repeat(64)}`,
      "0x0025",
      `0x${"44".repeat(37)}`,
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
