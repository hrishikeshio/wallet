import { describe, expect, test } from "bun:test"
import {
  bytesToHex,
  concatHex,
  decodeFunctionData,
  encodeFunctionData,
  type Hex,
  hexToBytes,
  parseErc6492Signature,
  serializeErc6492Signature
} from "viem"
import { sliceWalletKernelAddresses } from "../protocol/index"
import { kernelFactoryAbi } from "../protocol/kernel"
import {
  compressKernelErc6492BootstrapCalldata,
  decompressKernelErc6492BootstrapCalldata
} from "../protocol/kernel/calldataCompression"
import { serializeKernelErc6492Signature } from "./erc6492Bootstrap"

const decompressCalldata = decompressKernelErc6492BootstrapCalldata

describe("Kernel v4 ERC-6492 bootstrap", () => {
  const runs = concatHex([
    "0xac9650d8",
    bytesToHex(new Uint8Array(128)),
    bytesToHex(new Uint8Array(32).fill(0xff)),
    "0x1234"
  ])

  test("matches Solady calldata compression semantics", () => {
    const compressed = compressKernelErc6492BootstrapCalldata(runs)

    expect(decompressCalldata(compressed)).toBe(runs)
    expect(hexToBytes(compressed).length).toBeLessThan(
      hexToBytes(runs).length / 10
    )
  })

  // What LibZip.cdCompress (solady 0.1.26) answers for each input, run once
  // in Foundry: a run is two bytes, a zero run ends at 128 bytes and a 0xff
  // run at 32, and the first four bytes are negated.
  test("writes the bytes LibZip writes", () => {
    for (const [input, compressed] of [
      ["0x", "0x"],
      ["0x00", "0xffff"],
      ["0xff", "0xff7f"],
      ["0x12345678", "0xedcba987"],
      ["0x1234567800", "0xedcba9870000"],
      [`0x12345678${"00".repeat(129)}ab`, "0xedcba987007f0000ab"],
      [`0x12345678${"ff".repeat(33)}ab`, "0xedcba987009f0080ab"],
      ["0x1234567800ff00", "0xedcba987000000800000"]
    ] as const) {
      expect(compressKernelErc6492BootstrapCalldata(input)).toBe(compressed)
      expect(decompressCalldata(compressed)).toBe(input)
    }
  })

  const factoryData = encodeFunctionData({
    abi: kernelFactoryAbi,
    args: [
      [
        {
          internalData: "0x",
          module: "0x0000000000000000000000000000000000001234",
          moduleData: bytesToHex(new Uint8Array(2_000)),
          moduleType: 1n
        }
      ],
      7n
    ],
    functionName: "deploy"
  })
  const innerSignature = `0x${"22".repeat(512)}` as const

  test("compresses the KernelFactory call through the bootstrap factory", () => {
    const plain = serializeKernelErc6492Signature({
      factory: sliceWalletKernelAddresses.factory,
      factoryData,
      kernelFactory: sliceWalletKernelAddresses.factory,
      signature: innerSignature
    })
    const compact = serializeKernelErc6492Signature({
      bootstrapFactory: sliceWalletKernelAddresses.erc6492BootstrapFactory,
      factory: sliceWalletKernelAddresses.factory,
      factoryData,
      kernelFactory: sliceWalletKernelAddresses.factory,
      signature: innerSignature
    })
    const parsed = parseErc6492Signature(compact)
    if (parsed.address === undefined || parsed.data === undefined) {
      throw new Error("Expected a compact ERC-6492 proof.")
    }
    const bootstrapCall = decodeFunctionData({
      abi: kernelFactoryAbi,
      data: decompressCalldata(parsed.data)
    })

    expect(parsed.address).toBe(
      sliceWalletKernelAddresses.erc6492BootstrapFactory
    )
    expect(parsed.signature).toBe(innerSignature)
    expect(bootstrapCall.functionName).toBe("deploy")
    expect(bootstrapCall.args[1]).toBe(7n)
    expect(decompressCalldata(parsed.data)).toBe(factoryData)
    expect(hexToBytes(compact).length).toBeLessThan(
      hexToBytes(plain).length / 2
    )
  })

  test("carries the KernelFactory call where no bootstrap factory is deployed", () => {
    expect(
      parseErc6492Signature(
        serializeKernelErc6492Signature({
          factory: sliceWalletKernelAddresses.factory,
          factoryData,
          kernelFactory: sliceWalletKernelAddresses.factory,
          signature: innerSignature
        })
      )
    ).toEqual({
      address: sliceWalletKernelAddresses.factory,
      data: factoryData,
      signature: innerSignature
    })
  })

  // A deterministic stream of bytes heavy in 0x00 and 0xff, in runs of every
  // length around the two limits.
  const mixed = (seed: number, length: number) => {
    let state = seed
    const bytes = new Uint8Array(length)
    for (let index = 0; index < length; ) {
      state = (Math.imul(state, 1_664_525) + 1_013_904_223) >>> 0
      const value = [0x00, 0xff, state >>> 24][state % 3] as number
      const run = 1 + ((state >>> 8) % 140)
      for (let count = 0; count < run && index < length; count += 1)
        bytes[index++] = value
    }
    return bytesToHex(bytes)
  }

  test("decompresses what it compresses, back to the same bytes", () => {
    const vectors: Hex[] = [
      "0x",
      "0x00",
      "0xff",
      "0x000000",
      "0xffffff",
      "0x00000000",
      "0xffffffff",
      "0xac9650d8",
      runs,
      factoryData,
      innerSignature,
      bytesToHex(new Uint8Array(127)),
      bytesToHex(new Uint8Array(128)),
      bytesToHex(new Uint8Array(129)),
      bytesToHex(new Uint8Array(300)),
      bytesToHex(new Uint8Array(31).fill(0xff)),
      bytesToHex(new Uint8Array(32).fill(0xff)),
      bytesToHex(new Uint8Array(33).fill(0xff)),
      bytesToHex(new Uint8Array(100).fill(0xff)),
      ...Array.from({ length: 64 }, (_, seed) => mixed(seed + 1, 37 * seed))
    ]
    for (const input of vectors) {
      const compressed = compressKernelErc6492BootstrapCalldata(input)
      expect(decompressCalldata(compressed)).toBe(input)
      // And the compressor's output has one spelling.
      expect(
        compressKernelErc6492BootstrapCalldata(decompressCalldata(compressed))
      ).toBe(compressed)
    }
  })

  test("expands another spelling of a run to the same bytes", () => {
    // Four zero bytes as one run, and as two runs of two.
    expect(decompressCalldata("0xedcba9870003")).toBe("0x1234567800000000")
    expect(decompressCalldata("0xedcba98700010001")).toBe("0x1234567800000000")
    expect(compressKernelErc6492BootstrapCalldata("0x1234567800000000")).toBe(
      "0xedcba9870003"
    )
  })

  test("refuses what the compressor never writes", () => {
    // A run with no length, at the end and inside the negated bytes.
    expect(() => decompressCalldata("0xedcba98700")).toThrow("inside a run")
    expect(() => decompressCalldata("0xedcbff")).toThrow("inside a run")
    // 33 bytes of 0xff in one run, and the most a control byte can ask.
    expect(() => decompressCalldata("0xedcba98700a0")).toThrow("over 32")
    expect(() => decompressCalldata("0xedcba98700ff")).toThrow("over 32")
    expect(decompressCalldata("0xedcba987009f")).toBe(
      `0x12345678${"ff".repeat(32)}`
    )
  })

  test("does not compress another factory's call", () => {
    const factory = "0x0000000000000000000000000000000000001234"
    expect(
      serializeKernelErc6492Signature({
        bootstrapFactory: sliceWalletKernelAddresses.erc6492BootstrapFactory,
        factory,
        factoryData: "0x1234",
        kernelFactory: sliceWalletKernelAddresses.factory,
        signature: "0x5678"
      })
    ).toBe(
      serializeErc6492Signature({
        address: factory,
        data: "0x1234",
        signature: "0x5678"
      })
    )
  })
})
