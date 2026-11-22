import { describe, expect, test } from "bun:test"
import {
  bytesToHex,
  concat,
  decodeAbiParameters,
  encodeAbiParameters,
  type Hex,
  hexToBigInt,
  hexToBytes,
  keccak256,
  pad,
  sha256,
  slice,
  toHex,
  zeroHash
} from "viem"
import {
  compressSliceWalletP256PublicKey,
  createSliceWalletRootSalt,
  decodeSliceWalletPasskeyApproval,
  encodeSliceWalletPasskeyApproval,
  encodeSliceWalletRootInstallData,
  getSliceWalletRootInstallHash,
  getSliceWalletRootMessageApprovalHash,
  getSliceWalletRootOperationApprovalHash,
  isSliceWalletRootInstallData,
  isSliceWalletRootOwner,
  readSliceWalletRootInstallData,
  sliceWalletRootCreationSalt,
  toSliceWalletRootInstallHash,
  verifySliceWalletPasskeyApproval
} from "./weightedRoot"

const validator = "0x00000000000000000000000000000000000000ab" as const
const p256Order =
  0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n

/** EIP-712 as WeightedValidator writes it, from its own type strings. */
const domainSeparator = (chainId?: number) =>
  chainId === undefined
    ? keccak256(
        encodeAbiParameters(
          [
            { type: "bytes32" },
            { type: "bytes32" },
            { type: "bytes32" },
            { type: "address" }
          ],
          [
            keccak256(
              toHex(
                "EIP712Domain(string name,string version,address verifyingContract)"
              )
            ),
            keccak256(toHex("WeightedValidator")),
            keccak256(toHex("0.0.1")),
            validator
          ]
        )
      )
    : keccak256(
        encodeAbiParameters(
          [
            { type: "bytes32" },
            { type: "bytes32" },
            { type: "bytes32" },
            { type: "uint256" },
            { type: "address" }
          ],
          [
            keccak256(
              toHex(
                "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
              )
            ),
            keccak256(toHex("WeightedValidator")),
            keccak256(toHex("0.0.1")),
            BigInt(chainId),
            validator
          ]
        )
      )

const typedHash = (
  separator: Hex,
  typeString: string,
  hash: Hex,
  installHash: Hex
) =>
  keccak256(
    concat([
      "0x1901",
      separator,
      keccak256(
        encodeAbiParameters(
          [{ type: "bytes32" }, { type: "bytes32" }, { type: "bytes32" }],
          [keccak256(toHex(typeString)), hash, installHash]
        )
      )
    ])
  )

const generatePasskey = async () => {
  const keyPair = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"]
  )
  const publicKey = bytesToHex(
    new Uint8Array(await crypto.subtle.exportKey("raw", keyPair.publicKey))
  )
  return { keyPair, publicKey }
}

/** A copy WebCrypto takes: its own ArrayBuffer. */
const buffer = (hex: Hex) => {
  const bytes = hexToBytes(hex)
  const copy = new Uint8Array(new ArrayBuffer(bytes.length))
  copy.set(bytes)
  return copy
}

const toBase64Url = (bytes: Uint8Array) =>
  btoa(String.fromCharCode(...bytes))
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replace(/=+$/, "")

/**
 * A WebAuthn assertion of `challenge`, as a browser returns it, with
 * `tail` as the client data after the challenge.
 */
const assert = async (
  privateKey: CryptoKey,
  challenge: Hex,
  tail = '","origin":"https://id.slice.so","crossOrigin":false}'
) => {
  const authenticatorData = concat([
    sha256(toHex("id.slice.so")),
    "0x1d",
    "0x00000000"
  ])
  const clientDataJSON = `{"type":"webauthn.get","challenge":"${toBase64Url(hexToBytes(challenge))}${tail}`
  const message = concat([authenticatorData, sha256(toHex(clientDataJSON))])
  const signature = new Uint8Array(
    await crypto.subtle.sign(
      { hash: "SHA-256", name: "ECDSA" },
      privateKey,
      buffer(message)
    )
  )
  return {
    authenticatorData,
    clientDataJSON,
    r: hexToBigInt(bytesToHex(signature.slice(0, 32))),
    s: hexToBigInt(bytesToHex(signature.slice(32)))
  }
}

/** What WeightedThresholdBase reads from a type-1 approval and checks. */
const verifyAsTheValidator = async (approval: Hex, hash: Hex) => {
  const bytes = hexToBytes(approval)
  expect(bytes[0]).toBe(1)
  const key = bytes.slice(1, 34)
  const r = bytes.slice(34, 66)
  const s = bytes.slice(66, 98)
  const authLength = (bytes[98] ?? 0) * 256 + (bytes[99] ?? 0)
  const authenticatorData = bytes.slice(100, 100 + authLength)
  const tailAt = 100 + authLength
  const tailLength = (bytes[tailAt] ?? 0) * 256 + (bytes[tailAt + 1] ?? 0)
  const tail = bytes.slice(tailAt + 2, tailAt + 2 + tailLength)
  expect(tailAt + 2 + tailLength).toBe(bytes.length)
  expect(hexToBigInt(bytesToHex(s))).toBeLessThanOrEqual(p256Order / 2n)
  const clientDataJSON = concat([
    toHex(
      `{"type":"webauthn.get","challenge":"${toBase64Url(hexToBytes(hash))}`
    ),
    bytesToHex(tail)
  ])
  const publicKey = await crypto.subtle.importKey(
    "raw",
    buffer(bytesToHex(key)),
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["verify"]
  )
  return crypto.subtle.verify(
    { hash: "SHA-256", name: "ECDSA" },
    publicKey,
    buffer(concat([bytesToHex(r), bytesToHex(s)])),
    buffer(concat([bytesToHex(authenticatorData), sha256(clientDataJSON)]))
  )
}

describe("the weighted root", () => {
  test("installs its owners in ascending id, each at weight 1, threshold 1, under its salt", () => {
    const key = (x: number, y: number) =>
      concat(["0x04", pad(toHex(x), { size: 32 }), pad(toHex(y), { size: 32 })])
    const first = key(3, 4)
    const second = key(5, 6)
    // The owner id is the low 20 bytes of keccak(x ‖ y), as the contracts derive it.
    const idOf = (publicKey: Hex) =>
      slice(keccak256(slice(publicKey, 1)), 12).toLowerCase()
    const ids = [idOf(first), idOf(second)].sort((left, right) =>
      hexToBigInt(left as Hex) < hexToBigInt(right as Hex) ? -1 : 1
    )
    const salt = keccak256(toHex("salt"))
    const data = encodeSliceWalletRootInstallData({
      owners: [{ publicKey: second }, { publicKey: first }],
      salt
    })
    const [owners, weights, threshold, read] = decodeAbiParameters(
      [
        { type: "address[]" },
        { type: "uint24[]" },
        { type: "uint24" },
        { type: "bytes32" }
      ],
      data
    )
    expect(owners.map((owner) => owner.toLowerCase())).toEqual(ids)
    expect(weights).toEqual([1, 1])
    expect(threshold).toBe(1)
    expect(read).toBe(salt)
    // The install hash is the data's keccak, as the validator stores it.
    expect(
      getSliceWalletRootInstallHash({
        owners: [{ publicKey: first }, { publicKey: second }],
        salt
      })
    ).toBe(keccak256(data))
    expect(
      readSliceWalletRootInstallData(data)?.owners.map((owner) =>
        owner.toLowerCase()
      )
    ).toEqual(ids)
    // Unsalted, padded, unsorted or repeated owners are no root install.
    const reordered = encodeAbiParameters(
      [
        { type: "address[]" },
        { type: "uint24[]" },
        { type: "uint24" },
        { type: "bytes32" }
      ],
      [[...owners].reverse(), weights, threshold, salt]
    )
    expect(isSliceWalletRootInstallData(reordered)).toBe(false)
    expect(
      isSliceWalletRootInstallData(
        encodeAbiParameters(
          [{ type: "address[]" }, { type: "uint24[]" }, { type: "uint24" }],
          [owners, weights, threshold]
        )
      )
    ).toBe(false)
    expect(isSliceWalletRootInstallData(concat([data, "0x00"]))).toBe(false)
    expect(() =>
      encodeSliceWalletRootInstallData({
        owners: [{ publicKey: first }, { publicKey: first }],
        salt
      })
    ).toThrow("one or more distinct passkeys")
    expect(() =>
      encodeSliceWalletRootInstallData({ owners: [], salt })
    ).toThrow("one or more distinct passkeys")
    expect(isSliceWalletRootOwner({ owners, publicKey: first })).toBe(true)
    expect(
      isSliceWalletRootOwner({
        owners: owners.slice(0, 1),
        publicKey: key(7, 8)
      })
    ).toBe(false)
  })

  test("a new root's salt is fresh, and an account's creation uses zero", () => {
    expect(sliceWalletRootCreationSalt as Hex).toBe(pad("0x00", { size: 32 }))
    const first = createSliceWalletRootSalt()
    expect(hexToBytes(first)).toHaveLength(32)
    expect(createSliceWalletRootSalt()).not.toBe(first)
  })

  test("approvals sign Kernel's hash with the install hash, as the validator rebuilds it", () => {
    const hash = keccak256(toHex("Kernel's hash"))
    const installHash = keccak256(toHex("install"))
    expect(
      getSliceWalletRootOperationApprovalHash({
        chainId: 8453,
        installHash,
        replayable: false,
        userOperationHash: hash,
        validator
      })
    ).toBe(
      typedHash(
        domainSeparator(8453),
        "WeightedUserOperation(bytes32 userOpHash,bytes32 installHash)",
        hash,
        installHash
      )
    )
    expect(
      getSliceWalletRootOperationApprovalHash({
        chainId: 8453,
        installHash,
        replayable: true,
        userOperationHash: hash,
        validator
      })
    ).toBe(
      typedHash(
        domainSeparator(),
        "WeightedUserOperation(bytes32 userOpHash,bytes32 installHash)",
        hash,
        installHash
      )
    )
    expect(
      getSliceWalletRootMessageApprovalHash({ hash, installHash, validator })
    ).toBe(
      typedHash(
        domainSeparator(),
        "WeightedMessage(bytes32 hash,bytes32 installHash)",
        hash,
        installHash
      )
    )
  })

  test("an account without code signs under the install its creation makes", () => {
    const publicKey = concat([
      "0x04",
      pad("0x03", { size: 32 }),
      pad("0x04", { size: 32 })
    ])
    const installed = keccak256(toHex("installed"))
    expect(
      toSliceWalletRootInstallHash({
        creationOwners: [{ publicKey }],
        read: zeroHash
      })
    ).toBe(
      keccak256(
        encodeSliceWalletRootInstallData({
          owners: [{ publicKey }],
          salt: sliceWalletRootCreationSalt
        })
      )
    )
    expect(
      toSliceWalletRootInstallHash({
        creationOwners: [{ publicKey }],
        read: installed
      })
    ).toBe(installed)
  })

  test("packs a passkey assertion the way the validator verifies it", async () => {
    const { keyPair, publicKey } = await generatePasskey()
    const challenge = keccak256(toHex("approval"))
    const assertion = await assert(keyPair.privateKey, challenge)
    const approval = encodeSliceWalletPasskeyApproval({
      ...assertion,
      challenge,
      publicKey
    })
    expect(slice(approval, 1, 34)).toBe(
      compressSliceWalletP256PublicKey(publicKey)
    )
    expect(await verifyAsTheValidator(approval, challenge)).toBe(true)
    // Read back, and verified off chain as the registry does, origin included.
    expect(decodeSliceWalletPasskeyApproval(approval).clientDataTail).toBe(
      assertion.clientDataJSON.slice(
        `{"type":"webauthn.get","challenge":"${toBase64Url(hexToBytes(challenge))}`
          .length
      )
    )
    expect(
      verifySliceWalletPasskeyApproval({
        approval,
        challenge,
        idOrigin: "https://id.slice.so",
        publicKey
      })
    ).toBe(true)
    expect(
      verifySliceWalletPasskeyApproval({
        approval,
        challenge: keccak256(toHex("another")),
        idOrigin: "https://id.slice.so",
        publicKey
      })
    ).toBe(false)
    expect(
      verifySliceWalletPasskeyApproval({
        approval,
        challenge,
        idOrigin: "https://evil.example",
        publicKey
      })
    ).toBe(false)
    expect(() =>
      decodeSliceWalletPasskeyApproval(concat([approval, "0x00"]))
    ).toThrow()
    // Another hash rebuilds other client data: the signature no longer holds.
    expect(
      await verifyAsTheValidator(approval, keccak256(toHex("another")))
    ).toBe(false)
    // A high s is folded to the low half, which the verifier requires.
    const high = encodeSliceWalletPasskeyApproval({
      ...assertion,
      challenge,
      publicKey,
      s: p256Order - assertion.s
    })
    expect(high).toBe(approval)
  })

  test("reads a client data tail that starts with a BOM byte for byte", async () => {
    const { keyPair, publicKey } = await generatePasskey()
    const challenge = keccak256(toHex("approval"))
    const tail = '\uFEFF","origin":"https://id.slice.so","crossOrigin":false}'
    const assertion = await assert(keyPair.privateKey, challenge, tail)
    const approval = encodeSliceWalletPasskeyApproval({
      ...assertion,
      challenge,
      publicKey
    })
    // The validator hashes the tail as packed, BOM included.
    expect(await verifyAsTheValidator(approval, challenge)).toBe(true)
    const { clientDataTail } = decodeSliceWalletPasskeyApproval(approval)
    expect(clientDataTail).toBe(tail)
    expect(toHex(clientDataTail)).toBe(
      bytesToHex(hexToBytes(approval).slice(-hexToBytes(toHex(tail)).length))
    )
    expect(toHex(clientDataTail).startsWith("0xefbbbf")).toBe(true)
  })

  test("refuses an assertion of another challenge or out of field order", async () => {
    const { keyPair, publicKey } = await generatePasskey()
    const challenge = keccak256(toHex("approval"))
    const assertion = await assert(keyPair.privateKey, challenge)
    expect(() =>
      encodeSliceWalletPasskeyApproval({
        ...assertion,
        challenge: keccak256(toHex("another")),
        publicKey
      })
    ).toThrow("not of this challenge")
    expect(() =>
      encodeSliceWalletPasskeyApproval({
        ...assertion,
        challenge,
        clientDataJSON: `{"challenge":"x",${assertion.clientDataJSON.slice(1)}`,
        publicKey
      })
    ).toThrow("not of this challenge")
  })
})
