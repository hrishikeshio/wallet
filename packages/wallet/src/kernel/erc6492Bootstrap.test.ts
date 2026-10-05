import { describe, expect, test } from "bun:test"
import {
  bytesToHex,
  concatHex,
  decodeFunctionData,
  encodeFunctionData,
  hexToBytes,
  parseErc6492Signature,
  serializeErc6492Signature
} from "viem"
import { sliceWalletKernelAddresses } from "../protocol/index"
import { kernelFactoryAbi } from "../protocol/kernel"
import {
  compressKernelErc6492BootstrapCalldata,
  serializeKernelErc6492Signature
} from "./erc6492Bootstrap"

const decompressCalldata = (data: `0x${string}`) => {
  const input = hexToBytes(data)
  const output: number[] = []
  let offset = 0
  while (offset < input.length) {
    const byte = input[offset] ^ (offset < 4 ? 0xff : 0)
    offset += 1
    if (byte !== 0) {
      output.push(byte)
      continue
    }
    const control = input[offset] ^ (offset < 4 ? 0xff : 0)
    offset += 1
    const length = (control & 0x7f) + 1
    const value = control >> 7 === 1 ? 0xff : 0
    for (let index = 0; index < length; index += 1) output.push(value)
  }
  return bytesToHex(Uint8Array.from(output))
}

describe("Kernel v4 ERC-6492 bootstrap", () => {
  test("matches Solady calldata compression semantics", () => {
    const input = concatHex([
      "0xac9650d8",
      bytesToHex(new Uint8Array(128)),
      bytesToHex(new Uint8Array(32).fill(0xff)),
      "0x1234"
    ])
    const compressed = compressKernelErc6492BootstrapCalldata(input)

    expect(decompressCalldata(compressed)).toBe(input)
    expect(hexToBytes(compressed).length).toBeLessThan(
      hexToBytes(input).length / 10
    )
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
