/**
 * The most bytes a recovery finish's signature takes: Kernel's and
 * WeightedSigner's framing around every guardian's approval of the largest
 * recovery, sixteen composite keys' (about 8 KB each, a leanSPHINCS
 * signature and an elliptic-curve one).
 */
export const recoveryFinishSignatureLimit = 160 * 1024

/**
 * Lossless zero-run encoding for ABI signatures. Each control byte describes
 * 1–128 bytes: high bit set means zeroes; otherwise literal bytes follow.
 * Literal runs may contain isolated zeroes. Raw bytes win when packing grows.
 */
export const packRecoverySignature = (bytes: Uint8Array) => {
  const packed: number[] = []
  let offset = 0
  while (offset < bytes.length) {
    if (bytes[offset] === 0 && bytes[offset + 1] === 0) {
      let length = 2
      while (length < 128 && bytes[offset + length] === 0) length++
      packed.push(0x80 | (length - 1))
      offset += length
    } else {
      const start = offset++
      while (
        offset < bytes.length &&
        offset - start < 128 &&
        !(bytes[offset] === 0 && bytes[offset + 1] === 0)
      )
        offset++
      packed.push(offset - start - 1, ...bytes.slice(start, offset))
    }
  }
  return Uint8Array.from(packed)
}

/** The declared, bounded output size is enforced before every write. */
export const unpackRecoverySignature = (packed: Uint8Array, length: number) => {
  if (length < 1 || length > recoveryFinishSignatureLimit)
    throw new Error("Bad signature length.")
  const bytes = new Uint8Array(length)
  let offset = 0
  let written = 0
  while (offset < packed.length) {
    const control = packed[offset++]
    if (control === undefined) throw new Error("Missing signature block.")
    const count = (control & 0x7f) + 1
    if (written + count > length) throw new Error("Signature too long.")
    if ((control & 0x80) === 0) {
      if (offset + count > packed.length)
        throw new Error("Signature block truncated.")
      bytes.set(packed.subarray(offset, offset + count), written)
      offset += count
    }
    written += count
  }
  if (written !== length) throw new Error("Signature too short.")
  return bytes
}
