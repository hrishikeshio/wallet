import { type Hex, hexToBytes, isHex, keccak256, size } from "viem"

/*
 * leanSPHINCS verification, as Ethereum specifies it (ethereum/EthLib's
 * `EthLib/Cryptography/Sphincs` at c4474ed4, now kept in leanEthereum/leanVM's
 * `formal/Statement/LeanSphincs.lean`): the parameters and byte layout are
 * that specification's, and its test vectors are this one's. Signing is
 * leanVM's, never here.
 */
export const sliceWalletLeanSphincsKeyBytes = 32
export const sliceWalletLeanSphincsSignatureBytes = 7_740

const hashBytes = 16
const forsTrees = 24
const forsHeight = 10
const chains = 64
const targetSum = 128
const layerHeights = [8, 8, 10] as const

const addressType = {
  encoding: 7,
  forsRoots: 4,
  forsTree: 3,
  tree: 2,
  wotsHash: 0,
  wotsPublicKey: 1
} as const

/** The addressed hash calls of one key, in one buffer. */
const createHasher = (seed: Uint8Array) => {
  const buffer = new Uint8Array(48 + chains * hashBytes)
  const view = new DataView(buffer.buffer)
  buffer.set(seed)
  return (
    layer: number,
    tree: number,
    type: number,
    words: readonly [number, number, number],
    ...values: readonly Uint8Array[]
  ) => {
    view.setUint32(16, layer)
    view.setUint32(20, 0)
    view.setUint32(24, 0)
    view.setUint32(28, tree)
    view.setUint32(32, type)
    view.setUint32(36, words[0])
    view.setUint32(40, words[1])
    view.setUint32(44, words[2])
    let length = 48
    for (const value of values) {
      buffer.set(value, length)
      length += value.length
    }
    return keccak256(buffer.subarray(0, length), "bytes").subarray(0, hashBytes)
  }
}

const bit = (bytes: Uint8Array, position: number) =>
  ((bytes[position >> 3] ?? 0) >> (7 - (position & 7))) & 1

/**
 * Whether `signature` is `publicKey`'s leanSPHINCS signature of the 32-byte
 * `message`. It never throws: anything malformed verifies as false.
 */
export const verifySliceWalletLeanSphincs = ({
  message,
  publicKey,
  signature
}: {
  message: Hex
  publicKey: Hex
  signature: Hex
}): boolean => {
  if (
    ![message, publicKey, signature].every((value) =>
      isHex(value, { strict: true })
    ) ||
    size(message) !== 32 ||
    size(publicKey) !== sliceWalletLeanSphincsKeyBytes ||
    size(signature) !== sliceWalletLeanSphincsSignatureBytes
  )
    return false
  const key = hexToBytes(publicKey)
  const bytes = hexToBytes(signature)
  const hash = createHasher(key.subarray(0, hashBytes))
  let offset = 0
  const take = (length: number) => {
    offset += length
    return bytes.subarray(offset - length, offset)
  }

  const digestInput = new Uint8Array(84)
  digestInput.set(take(hashBytes))
  digestInput.set(key, hashBytes)
  digestInput.set(hexToBytes(message), 48)
  const digest = new Uint8Array(64)
  digest.set(keccak256(digestInput, "bytes"))
  digestInput[83] = 1
  digest.set(keccak256(digestInput, "bytes"), 32)
  // The digest's bytes 30 to 32 name the bottom tree (18 bits), byte 33 its leaf.
  let tree =
    (((digest[30] ?? 0) << 16) | ((digest[31] ?? 0) << 8) | (digest[32] ?? 0)) &
    0x3ffff
  let leaf = digest[33] ?? 0

  const climb = (
    start: Uint8Array,
    position: number,
    height: number,
    node: (
      level: number,
      index: number,
      left: Uint8Array,
      right: Uint8Array
    ) => Uint8Array
  ) => {
    let value = start
    for (let level = 1; level <= height; level++) {
      const sibling = take(hashBytes)
      const index = position >> level
      value =
        (position >> (level - 1)) & 1
          ? node(level, index, sibling, value)
          : node(level, index, value, sibling)
    }
    return value
  }

  const roots: Uint8Array[] = []
  for (let fors = 0; fors < forsTrees; fors++) {
    let index = fors
    for (let position = 0; position < forsHeight; position++)
      index = index * 2 + bit(digest, forsHeight * fors + position)
    const words = (level: number, node: number) => [leaf, level, node] as const
    roots.push(
      climb(
        hash(0, tree, addressType.forsTree, words(0, index), take(hashBytes)),
        index,
        forsHeight,
        (level, node, left, right) =>
          hash(0, tree, addressType.forsTree, words(level, node), left, right)
      )
    )
  }
  let signed = hash(0, tree, addressType.forsRoots, [leaf, 0, 0], ...roots)

  for (const [layer, height] of layerHeights.entries()) {
    const digits = hash(
      layer,
      tree,
      addressType.encoding,
      [leaf, 0, 0],
      signed,
      take(4)
    ).slice()
    const digit = (chain: number) =>
      bit(digits, 2 * chain) * 2 + bit(digits, 2 * chain + 1)
    let sum = 0
    for (let chain = 0; chain < chains; chain++) sum += digit(chain)
    if (sum !== targetSum) return false
    const ends: Uint8Array[] = []
    for (let chain = 0; chain < chains; chain++) {
      let value = take(hashBytes)
      for (let step = digit(chain); step < 3; step++)
        value = hash(
          layer,
          tree,
          addressType.wotsHash,
          [leaf, chain, step],
          value
        )
      ends.push(value)
    }
    const currentTree = tree
    signed = climb(
      hash(layer, tree, addressType.wotsPublicKey, [leaf, 0, 0], ...ends),
      leaf,
      height,
      (level, node, left, right) =>
        hash(
          layer,
          currentTree,
          addressType.tree,
          [0, level, node],
          left,
          right
        )
    )
    // The next layer's key signs this tree's root.
    const nextHeight = layerHeights[layer + 1] ?? 0
    leaf = tree & ((1 << nextHeight) - 1)
    tree = tree >> nextHeight
  }
  return signed.every((byte, index) => byte === key[hashBytes + index])
}
