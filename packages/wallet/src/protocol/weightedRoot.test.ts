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
  encodeSliceWalletCompositeKey,
  getSliceWalletCompositeKeyDigest
} from "./compositeKey"
import { verifySliceWalletLeanSphincs } from "./leanSphincs"
import {
  getSliceWalletOwnerCompositeKey,
  sliceWalletOwnerVerifiers
} from "./ownerKey"
import {
  getTestLeanSphincsSeed,
  getTestLeanSphincsSigner,
  testOwnerKey
} from "./test/testOwnerKey"
import { encodeSliceWalletKeyApproval } from "./weightedApproval"
import {
  createSliceWalletRootSalt,
  decodeSliceWalletPasskeyApproval,
  decodeSliceWalletPasskeySignature,
  decodeSliceWalletRootApproval,
  encodeSliceWalletPasskeySignature,
  encodeSliceWalletRootApproval,
  encodeSliceWalletRootInstallData,
  getSliceWalletRootApprovalHash,
  getSliceWalletRootInstallHash,
  getSliceWalletRootMessageApprovalHash,
  getSliceWalletRootOperationApprovalHash,
  isSliceWalletRootInstallData,
  isSliceWalletRootOwner,
  readSliceWalletRootInstallData,
  sliceWalletRootCreationSalt,
  verifySliceWalletP256KeyApproval,
  verifySliceWalletRootApproval
} from "./weightedRoot"

const validator = "0x00000000000000000000000000000000000000ab" as const
/** WeightedValidator's install data, as the contract decodes it. */
const installParameters = [
  { type: "address[]" },
  { type: "uint24[]" },
  { type: "uint24" },
  { type: "bytes32" }
] as const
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
  const passkey = bytesToHex(
    new Uint8Array(await crypto.subtle.exportKey("raw", keyPair.publicKey))
  )
  // The owner's key: the passkey's, then a leanSPHINCS key.
  const secret = crypto.randomUUID()
  const publicKey = testOwnerKey(passkey, secret)
  const signLeanSphincs = (message: Hex) =>
    bytesToHex(
      getTestLeanSphincsSigner().sign({
        message: hexToBytes(message),
        publicKey: hexToBytes(slice(publicKey, 65)),
        seed: getTestLeanSphincsSeed(secret)
      })
    )
  return { keyPair, passkey, publicKey, signLeanSphincs }
}

/**
 * An owner's composite key as CompositeKeyVerifier reads it, built from its
 * layout: threshold 2, two members, the passkey's signer (P256KeyVerifier ‖
 * x ‖ y) and the leanSPHINCS key's (its verifier ‖ key), each after its
 * 2-byte length, and no salt.
 */
const compositeKeyOf = (publicKey: Hex) =>
  concat([
    "0x02",
    "0x02",
    "0x0054",
    sliceWalletOwnerVerifiers.passkey,
    slice(publicKey, 1, 65),
    "0x0034",
    sliceWalletOwnerVerifiers.leanSphincs,
    slice(publicKey, 65)
  ]).toLowerCase() as Hex

/**
 * What an owner's members sign for `hash`, as CompositeKeyVerifier builds it:
 * the EIP-712 hash of `CompositeKeyApproval(bytes32 hash)` under
 * `CompositeKeyVerifier`, version `1`, its address and no chain id.
 */
const digestOf = (hash: Hex) =>
  keccak256(
    concat([
      "0x1901",
      keccak256(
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
            keccak256(toHex("CompositeKeyVerifier")),
            keccak256(toHex("1")),
            sliceWalletOwnerVerifiers.composite
          ]
        )
      ),
      keccak256(
        encodeAbiParameters(
          [{ type: "bytes32" }, { type: "bytes32" }],
          [keccak256(toHex("CompositeKeyApproval(bytes32 hash)")), hash]
        )
      )
    ])
  )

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

/**
 * What P256KeyVerifier checks of a passkey's signature for `hash`: `r ‖ s`
 * (`s` in the low half), the authenticator data after its 2-byte length,
 * and the client data rebuilt from `hash` and the tail, under the key
 * `x ‖ y`.
 */
const verifyAsP256KeyVerifier = async (key: Hex, signature: Hex, hash: Hex) => {
  const bytes = hexToBytes(signature)
  const r = bytes.slice(0, 32)
  const s = bytes.slice(32, 64)
  const authLength = (bytes[64] ?? 0) * 256 + (bytes[65] ?? 0)
  const authenticatorData = bytes.slice(66, 66 + authLength)
  const tail = bytes.slice(66 + authLength)
  expect(hexToBigInt(bytesToHex(s))).toBeLessThanOrEqual(p256Order / 2n)
  const clientDataJSON = concat([
    toHex(
      `{"type":"webauthn.get","challenge":"${toBase64Url(hexToBytes(hash))}`
    ),
    bytesToHex(tail)
  ])
  const publicKey = await crypto.subtle.importKey(
    "raw",
    buffer(concat(["0x04", key])),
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

/**
 * What WeightedThresholdBase and CompositeKeyVerifier read from an owner's
 * approval of the root's `hash`: kind 1, its signer CompositeKeyVerifier
 * then the owner's composite key, and its signature, for each member that
 * signs, `index ‖ length ‖ signature`; the passkey's checked as
 * P256KeyVerifier does and the leanSPHINCS key's as LeanSphincsVerifier
 * does, both of the key's digest of `hash`.
 */
const verifyAsTheVerifiers = async (
  approval: Hex,
  hash: Hex,
  publicKey: Hex
) => {
  const bytes = hexToBytes(approval)
  expect(bytes[0]).toBe(1)
  const signerLength = (bytes[1] ?? 0) * 256 + (bytes[2] ?? 0)
  const signer = bytesToHex(bytes.slice(3, 3 + signerLength))
  expect(signer).toBe(
    concat([
      sliceWalletOwnerVerifiers.composite,
      compositeKeyOf(publicKey)
    ]).toLowerCase() as Hex
  )
  const signatureAt = 3 + signerLength + 2
  const signatureLength =
    (bytes[signatureAt - 2] ?? 0) * 256 + (bytes[signatureAt - 1] ?? 0)
  expect(signatureAt + signatureLength).toBe(bytes.length)
  const signature = bytes.slice(signatureAt)
  // Two entries, the passkey's (index 0), then the leanSPHINCS key's (1).
  expect(signature[0]).toBe(0)
  const passkeyEnd = 3 + (signature[1] ?? 0) * 256 + (signature[2] ?? 0)
  expect(signature[passkeyEnd]).toBe(1)
  const leanSphincsLength =
    (signature[passkeyEnd + 1] ?? 0) * 256 + (signature[passkeyEnd + 2] ?? 0)
  expect(passkeyEnd + 3 + leanSphincsLength).toBe(signature.length)
  const digest = digestOf(hash)
  return (
    (await verifyAsP256KeyVerifier(
      slice(publicKey, 1, 65),
      bytesToHex(signature.slice(3, passkeyEnd)),
      digest
    )) &&
    verifySliceWalletLeanSphincs({
      message: digest,
      publicKey: slice(publicKey, 65),
      signature: bytesToHex(signature.slice(passkeyEnd + 3))
    })
  )
}

describe("the weighted root", () => {
  test("installs its owners in ascending id, each at weight 1, threshold 1, under its salt", () => {
    // An owner's key: a passkey's `0x04 ‖ x ‖ y`, then a leanSPHINCS key.
    const key = (x: number, y: number) =>
      concat([
        "0x04",
        pad(toHex(x), { size: 32 }),
        pad(toHex(y), { size: 32 }),
        pad(toHex(x * y), { size: 32 })
      ])
    const first = key(3, 4)
    const second = key(5, 6)
    // An owner's id is the low 20 bytes of keccak(CompositeKeyVerifier ‖
    // its composite key), as the contracts derive it.
    const idOf = (publicKey: Hex) =>
      slice(
        keccak256(
          concat([
            sliceWalletOwnerVerifiers.composite,
            compositeKeyOf(publicKey)
          ])
        ),
        12
      ).toLowerCase()
    const ids = [idOf(first), idOf(second)].sort((left, right) =>
      hexToBigInt(left as Hex) < hexToBigInt(right as Hex) ? -1 : 1
    )
    const salt = keccak256(toHex("salt"))
    const data = encodeSliceWalletRootInstallData({
      owners: [{ publicKey: second }, { publicKey: first }],
      salt
    })
    const [owners, weights, threshold, read] = decodeAbiParameters(
      installParameters,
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
    // It reads back as its owners and salt.
    const readBack = readSliceWalletRootInstallData(data)
    expect(readBack?.owners.map((owner) => owner.toLowerCase())).toEqual(ids)
    expect(readBack?.salt).toBe(salt)
    // Unsalted, padded, unsorted or repeated owners are no root install.
    const reordered = encodeAbiParameters(installParameters, [
      [...owners].reverse(),
      weights,
      threshold,
      salt
    ])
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
    ).toThrow("one or more distinct owners")
    expect(() =>
      encodeSliceWalletRootInstallData({ owners: [], salt })
    ).toThrow("one or more distinct owners")
    expect(isSliceWalletRootOwner({ owners, publicKey: first })).toBe(true)
    expect(
      isSliceWalletRootOwner({
        owners: owners.slice(0, 1),
        publicKey: key(7, 8)
      })
    ).toBe(false)
  })

  test("takes no root install but its owners at weight 1, threshold 1", () => {
    const owners = [`0x${"22".repeat(20)}`, `0x${"33".repeat(20)}`] as const
    const salt = keccak256(toHex("salt"))
    const install = (weights: readonly number[], threshold: number) =>
      encodeAbiParameters(installParameters, [owners, weights, threshold, salt])
    expect(readSliceWalletRootInstallData(install([1, 1], 1))).toEqual({
      owners: [...owners],
      salt
    })
    for (const data of [
      install([1, 2], 1),
      install([1, 1], 2),
      install([1, 1], 0),
      // The owner groups' layout: a groups bitmap and two thresholds.
      encodeAbiParameters(
        [
          { type: "address[]" },
          { type: "uint24[]" },
          { type: "uint256" },
          { type: "uint24[2]" },
          { type: "bytes32" }
        ],
        [owners, [1, 1], 2n, [1, 1], salt]
      )
    ])
      expect(readSliceWalletRootInstallData(data)).toBeNull()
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
    // Kernel's hash: an operation's with its nonce, a message's without.
    expect(
      getSliceWalletRootApprovalHash({
        chainId: 8453,
        hash,
        installHash,
        nonce: 0n,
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
      getSliceWalletRootApprovalHash({
        chainId: 8453,
        hash,
        installHash,
        validator
      })
    ).toBe(
      getSliceWalletRootMessageApprovalHash({ hash, installHash, validator })
    )
  })

  test("packs an owner's approval the way the validator and its verifiers check it", async () => {
    const { keyPair, publicKey, signLeanSphincs } = await generatePasskey()
    const hash = keccak256(toHex("approval"))
    const challenge = getSliceWalletCompositeKeyDigest({ hash })
    const assertion = await assert(keyPair.privateKey, challenge)
    const leanSphincsSignature = signLeanSphincs(challenge)
    const approval = encodeSliceWalletRootApproval({
      assertion,
      challenge,
      leanSphincsSignature,
      publicKey
    })
    expect(await verifyAsTheVerifiers(approval, hash, publicKey)).toBe(true)
    // Read back, and verified off chain as the registry does, origin included.
    const decoded = decodeSliceWalletRootApproval(approval)
    expect(decoded.publicKey).toBe(publicKey.toLowerCase() as Hex)
    expect(decoded.leanSphincsSignature).toBe(leanSphincsSignature)
    expect(decoded.passkey.clientDataTail).toBe(
      assertion.clientDataJSON.slice(
        `{"type":"webauthn.get","challenge":"${toBase64Url(hexToBytes(challenge))}`
          .length
      )
    )
    const verifies = (input: { hash?: Hex; idOrigin?: string; key?: Hex }) =>
      verifySliceWalletRootApproval({
        approval,
        hash: input.hash ?? hash,
        idOrigin: input.idOrigin ?? "https://id.slice.so",
        publicKey: input.key ?? publicKey
      })
    expect(verifies({})).toBe(true)
    expect(verifies({ hash: keccak256(toHex("another")) })).toBe(false)
    expect(verifies({ idOrigin: "https://evil.example" })).toBe(false)
    expect(
      verifies({ key: testOwnerKey(slice(publicKey, 0, 65), "another") })
    ).toBe(false)
    expect(() =>
      decodeSliceWalletRootApproval(concat([approval, "0x00"]))
    ).toThrow()
    // Another hash is another digest: neither key's signature holds.
    expect(
      await verifyAsTheVerifiers(
        approval,
        keccak256(toHex("another")),
        publicKey
      )
    ).toBe(false)
    // A high s is folded to the low half, which the verifier requires.
    const high = encodeSliceWalletRootApproval({
      assertion: { ...assertion, s: p256Order - assertion.s },
      challenge,
      leanSphincsSignature,
      publicKey
    })
    expect(high).toBe(approval)
  })

  // leanSPHINCS pending
  test("an owner's key with a zero leanSPHINCS half is its passkey alone, which approves without a leanSPHINCS signature", async () => {
    const { keyPair, passkey, publicKey: full } = await generatePasskey()
    const publicKey = concat([passkey, zeroHash])
    expect(getSliceWalletOwnerCompositeKey(publicKey)).toBe(
      encodeSliceWalletCompositeKey({
        members: [
          concat([
            sliceWalletOwnerVerifiers.passkey,
            slice(passkey, 1)
          ]).toLowerCase() as Hex
        ],
        threshold: 1
      })
    )
    const hash = keccak256(toHex("approval"))
    const challenge = getSliceWalletCompositeKeyDigest({ hash })
    const approval = encodeSliceWalletRootApproval({
      assertion: await assert(keyPair.privateKey, challenge),
      challenge,
      leanSphincsSignature: "0x",
      publicKey
    })
    const decoded = decodeSliceWalletRootApproval(approval)
    expect(decoded.publicKey).toBe(publicKey.toLowerCase() as Hex)
    expect(decoded.leanSphincsSignature).toBeUndefined()
    const verifies = (input: { hash?: Hex; key?: Hex }) =>
      verifySliceWalletRootApproval({
        approval,
        hash: input.hash ?? hash,
        idOrigin: "https://id.slice.so",
        publicKey: input.key ?? publicKey
      })
    expect(verifies({})).toBe(true)
    expect(verifies({ hash: keccak256(toHex("another")) })).toBe(false)
    // It is no approval of the same passkey's key with its leanSPHINCS key.
    expect(verifies({ key: full })).toBe(false)
  })

  test("checks a P-256 key's own passkey approval as P256KeyVerifier does", async () => {
    const { keyPair, passkey } = await generatePasskey()
    const challenge = keccak256(toHex("approval"))
    const assertion = await assert(keyPair.privateKey, challenge)
    const signature = encodeSliceWalletPasskeySignature({
      ...assertion,
      challenge
    })
    expect(
      await verifyAsP256KeyVerifier(slice(passkey, 1), signature, challenge)
    ).toBe(true)
    const approval = encodeSliceWalletKeyApproval({
      signature,
      signer: concat([sliceWalletOwnerVerifiers.passkey, slice(passkey, 1)])
    })
    expect(decodeSliceWalletPasskeyApproval(approval).publicKey).toBe(
      passkey.toLowerCase() as Hex
    )
    const verifies = (input: { challenge?: Hex; idOrigin?: string }) =>
      verifySliceWalletP256KeyApproval({
        approval,
        challenge: input.challenge ?? challenge,
        idOrigin: input.idOrigin ?? "https://id.slice.so"
      })
    expect(verifies({})).toBe(true)
    expect(verifies({ challenge: keccak256(toHex("another")) })).toBe(false)
    expect(verifies({ idOrigin: "https://evil.example" })).toBe(false)
    expect(() =>
      decodeSliceWalletPasskeyApproval(concat([approval, "0x00"]))
    ).toThrow()
  })

  test("reads a client data tail that starts with a BOM byte for byte", async () => {
    const { keyPair, passkey } = await generatePasskey()
    const challenge = keccak256(toHex("approval"))
    const tail = '﻿","origin":"https://id.slice.so","crossOrigin":false}'
    const assertion = await assert(keyPair.privateKey, challenge, tail)
    const signature = encodeSliceWalletPasskeySignature({
      ...assertion,
      challenge
    })
    // The verifier hashes the tail as packed, BOM included.
    expect(
      await verifyAsP256KeyVerifier(slice(passkey, 1), signature, challenge)
    ).toBe(true)
    const { clientDataTail } = decodeSliceWalletPasskeySignature(signature)
    expect(clientDataTail).toBe(tail)
    expect(toHex(clientDataTail)).toBe(
      bytesToHex(hexToBytes(signature).slice(-hexToBytes(toHex(tail)).length))
    )
    expect(toHex(clientDataTail).startsWith("0xefbbbf")).toBe(true)
  })

  test("refuses an assertion of another challenge or out of field order", async () => {
    const { keyPair } = await generatePasskey()
    const challenge = keccak256(toHex("approval"))
    const assertion = await assert(keyPair.privateKey, challenge)
    expect(() =>
      encodeSliceWalletPasskeySignature({
        ...assertion,
        challenge: keccak256(toHex("another"))
      })
    ).toThrow("not of this challenge")
    expect(() =>
      encodeSliceWalletPasskeySignature({
        ...assertion,
        challenge,
        clientDataJSON: `{"challenge":"x",${assertion.clientDataJSON.slice(1)}`
      })
    ).toThrow("not of this challenge")
  })
})
