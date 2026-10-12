import { bytesToHex, type Hex, hexToBytes } from "viem"

/** The longest runs LibZip writes: 128 zero bytes, 32 bytes of 0xff. */
const maximumZeroRun = 0x80
const maximumFfRun = 0x20

// LibZip negates the first four bytes, so a compressed call reaches its
// target's fallback and never one of its functions.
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
      if (zeroRun === maximumZeroRun) flushZeroRun()
      continue
    }
    if (byte === 0xff) {
      flushZeroRun()
      ffRun += 1
      if (ffRun === maximumFfRun) flushFfRun()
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
 * The calldata Solady's LibZip.cdFallback expands compressed calldata to, as
 * LibZip.cdDecompress does. It throws on what the compressor never writes
 * and the contract reads loosely: a run cut short at the end, or one of more
 * than 32 bytes of 0xff.
 *
 * Other spellings of the same bytes (a run written in two parts) expand all
 * the same. A reader that takes only the compressor's own output compresses
 * the answer again and compares.
 */
export const decompressKernelErc6492BootstrapCalldata = (data: Hex): Hex => {
  const input = hexToBytes(data)
  const output: number[] = []
  let offset = 0
  const next = () => {
    const byte = (input[offset] ?? 0) ^ (offset < 4 ? 0xff : 0)
    offset += 1
    return byte
  }
  while (offset < input.length) {
    const byte = next()
    if (byte !== 0) {
      output.push(byte)
      continue
    }
    if (offset === input.length)
      throw new Error("Compressed calldata ends inside a run.")
    const control = next()
    const length = (control & 0x7f) + 1
    const value = control < 0x80 ? 0 : 0xff
    if (value === 0xff && length > maximumFfRun)
      throw new Error("Compressed calldata has a run of 0xff over 32 bytes.")
    for (let index = 0; index < length; index += 1) output.push(value)
  }
  return bytesToHex(Uint8Array.from(output))
}
