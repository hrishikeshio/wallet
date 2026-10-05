import {
  type Address,
  bytesToHex,
  type Hex,
  hexToBytes,
  isAddressEqual,
  serializeErc6492Signature
} from "viem"

const appendCompressedByte = (output: number[], byte: number) => {
  output.push(output.length < 4 ? byte ^ 0xff : byte)
}

/** Matches Solady LibZip.cdCompress for calldata consumed by cdFallback. */
export const compressKernelErc6492BootstrapCalldata = (data: Hex): Hex => {
  const input = hexToBytes(data)
  const output: number[] = []
  let zeroRun = 0
  let ffRun = 0

  const appendRun = (value: 0 | 1, length: number) => {
    appendCompressedByte(output, 0)
    appendCompressedByte(output, length - 1 + value * 0x80)
  }
  const flushZeroRun = () => {
    if (zeroRun === 0) return
    appendRun(0, zeroRun)
    zeroRun = 0
  }
  const flushFfRun = () => {
    if (ffRun === 0) return
    appendRun(1, ffRun)
    ffRun = 0
  }

  for (const byte of input) {
    if (byte === 0) {
      flushFfRun()
      zeroRun += 1
      if (zeroRun === 0x80) flushZeroRun()
      continue
    }
    if (byte === 0xff) {
      flushZeroRun()
      ffRun += 1
      if (ffRun === 0x20) flushFfRun()
      continue
    }
    flushFfRun()
    flushZeroRun()
    appendCompressedByte(output, byte)
  }
  flushFfRun()
  flushZeroRun()
  return bytesToHex(Uint8Array.from(output))
}

/**
 * Wraps a counterfactual account's signature in its ERC-6492 deployment: the
 * KernelFactory call, compressed through Slice's bootstrap factory where it is
 * deployed. Verifiers simulate it without any stake or approval.
 */
export const serializeKernelErc6492Signature = ({
  bootstrapFactory,
  factory,
  factoryData,
  kernelFactory,
  signature
}: {
  bootstrapFactory?: Address
  factory: Address
  factoryData: Hex
  kernelFactory: Address
  signature: Hex
}): Hex =>
  serializeErc6492Signature(
    bootstrapFactory !== undefined && isAddressEqual(factory, kernelFactory)
      ? {
          address: bootstrapFactory,
          data: compressKernelErc6492BootstrapCalldata(factoryData),
          signature
        }
      : { address: factory, data: factoryData, signature }
  )
