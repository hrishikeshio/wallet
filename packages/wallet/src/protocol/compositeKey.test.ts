import { describe, expect, test } from "bun:test"
import {
  bytesToHex,
  concat,
  encodeAbiParameters,
  type Hex,
  hexToBytes,
  keccak256,
  parseSignature,
  serializeCompactSignature,
  sha256,
  signatureToCompactSignature,
  slice,
  toHex
} from "viem"
import { privateKeyToAccount } from "viem/accounts"
import {
  encodeSliceWalletCompositeKey,
  encodeSliceWalletCompositeSignature,
  getSliceWalletCompositeKeyDigest,
  getSliceWalletCompositeKeyId,
  getSliceWalletCompositeKeySigner,
  getSliceWalletCompositeKeyTypedData,
  readSliceWalletCompositeKey,
  readSliceWalletCompositeSignature,
  verifySliceWalletCompositeSignature
} from "./compositeKey"
import { sliceWalletOwnerVerifiers } from "./ownerKey"
import {
  getTestLeanSphincsSeed,
  getTestLeanSphincsSigner
} from "./test/testOwnerKey"
import { encodeSliceWalletPasskeySignature } from "./weightedRoot"

const idOrigin = "https://id.slice.so"

/**
 * The EIP-712 hash CompositeKeyVerifier has members sign for `hash`, built
 * from its type strings: `CompositeKeyApproval(bytes32 hash)` under
 * `CompositeKeyVerifier`, version `1`, its address and no chain id.
 */
const compositeDigestOf = (hash: Hex) =>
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

/** An Ethereum wallet: its address, a composite key's member, and its signer. */
const wallet = (privateKey: Hex) => {
  const account = privateKeyToAccount(privateKey)
  return {
    member: account.address.toLowerCase() as Hex,
    sign: (digest: Hex) => account.sign({ hash: digest })
  }
}

/** A leanSPHINCS key under its verifier, and its signer. */
const leanSphincsKey = (secret: string) => {
  const seed = getTestLeanSphincsSeed(secret)
  const publicKey = getTestLeanSphincsSigner().publicKey(seed)
  return {
    member: concat([
      sliceWalletOwnerVerifiers.leanSphincs,
      bytesToHex(publicKey)
    ]).toLowerCase() as Hex,
    sign: (digest: Hex) =>
      bytesToHex(
        getTestLeanSphincsSigner().sign({
          message: hexToBytes(digest),
          publicKey,
          seed
        })
      )
  }
}

const toBase64Url = (bytes: Uint8Array) =>
  btoa(String.fromCharCode(...bytes))
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replace(/=+$/, "")

/** A passkey under P256KeyVerifier, and its signature at Slice ID's origin. */
const passkey = async () => {
  const pair = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"]
  )
  const raw = bytesToHex(
    new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey))
  )
  return {
    member: concat([
      sliceWalletOwnerVerifiers.passkey,
      slice(raw, 1)
    ]).toLowerCase() as Hex,
    sign: async (digest: Hex) => {
      const authenticatorData = concat([
        sha256(toHex("id.slice.so")),
        "0x05",
        "0x00000000"
      ])
      const clientDataJSON = `{"type":"webauthn.get","challenge":"${toBase64Url(hexToBytes(digest))}","origin":"${idOrigin}","crossOrigin":false}`
      const signed = new Uint8Array(
        await crypto.subtle.sign(
          { hash: "SHA-256", name: "ECDSA" },
          pair.privateKey,
          new Uint8Array(
            hexToBytes(
              concat([authenticatorData, sha256(toHex(clientDataJSON))])
            )
          )
        )
      )
      return encodeSliceWalletPasskeySignature({
        authenticatorData,
        challenge: digest,
        clientDataJSON,
        r: BigInt(bytesToHex(signed.slice(0, 32))),
        s: BigInt(bytesToHex(signed.slice(32)))
      })
    }
  }
}

const alice = wallet(keccak256(toHex("alice")))
const bob = wallet(keccak256(toHex("bob")))
const lean = leanSphincsKey("composite key")

describe("composite keys", () => {
  test("encode as CompositeKeyVerifier reads them, and read back", () => {
    const salt = "0xabcd" as Hex
    const key = encodeSliceWalletCompositeKey({
      members: [alice.member, lean.member],
      salt,
      threshold: 2
    })
    expect(key).toBe(
      concat([
        "0x02",
        "0x02",
        "0x0014",
        alice.member,
        "0x0034",
        lean.member,
        salt
      ]).toLowerCase() as Hex
    )
    expect(readSliceWalletCompositeKey(key)).toEqual({
      members: [alice.member, lean.member],
      salt,
      threshold: 2
    })
    // No salt is none, and the key's hex is lowercase whatever it is given.
    const unsalted = encodeSliceWalletCompositeKey({
      members: [alice.member.toUpperCase().replace("0X", "0x") as Hex],
      threshold: 1
    })
    expect(unsalted).toBe(concat(["0x01", "0x01", "0x0014", alice.member]))
    expect(readSliceWalletCompositeKey(unsalted).salt).toBe("0x")
  })

  test("refuse a key the verifier refuses, or one naming a member twice", () => {
    const encodes =
      (key: Parameters<typeof encodeSliceWalletCompositeKey>[0]) => () =>
        encodeSliceWalletCompositeKey(key)
    expect(encodes({ members: [alice.member], threshold: 0 })).toThrow(
      "threshold"
    )
    expect(encodes({ members: [alice.member], threshold: 2 })).toThrow(
      "threshold"
    )
    expect(encodes({ members: [], threshold: 1 })).toThrow("threshold")
    expect(
      encodes({ members: [slice(alice.member, 1)], threshold: 1 })
    ).toThrow("an address, or a verifier and its key")
    expect(
      encodes({ members: [`0x${"00".repeat(20)}`], threshold: 1 })
    ).toThrow("zero address")
    expect(
      encodes({
        members: [
          alice.member,
          alice.member.toUpperCase().replace("0X", "0x") as Hex
        ],
        threshold: 1
      })
    ).toThrow("each member once")
    expect(
      encodes({
        members: Array.from({ length: 256 }, (_, index) =>
          toHex(index + 1, { size: 20 })
        ),
        threshold: 1
      })
    ).toThrow("at most 255")
    expect(
      encodes({ members: [`0x${"11".repeat(65_536)}`], threshold: 1 })
    ).toThrow("too long")
    expect(encodes({ members: ["0x123"], threshold: 1 })).toThrow()
    expect(
      encodes({ members: [alice.member], salt: "0x1", threshold: 1 })
    ).toThrow("salt")
    // Reading refuses the same, and a member cut short.
    const key = encodeSliceWalletCompositeKey({
      members: [alice.member, bob.member],
      threshold: 1
    })
    for (const bad of [
      "0x01",
      slice(key, 0, 30),
      concat(["0x00", slice(key, 1)]),
      concat(["0x03", slice(key, 1)]),
      concat(["0x01", "0x02", "0x0014", alice.member, "0x0014", alice.member]),
      concat(["0x01", "0x01", "0x0013", slice(alice.member, 1)])
    ] as Hex[])
      expect(() => readSliceWalletCompositeKey(bad)).toThrow()
  })

  test("sign under CompositeKeyVerifier, whose signer names the id", () => {
    const key = encodeSliceWalletCompositeKey({
      members: [alice.member, lean.member],
      threshold: 2
    })
    const signer = getSliceWalletCompositeKeySigner(key)
    expect(signer).toBe(
      concat([sliceWalletOwnerVerifiers.composite, key]).toLowerCase() as Hex
    )
    expect(getSliceWalletCompositeKeyId(key).toLowerCase()).toBe(
      slice(keccak256(signer), 12)
    )
    expect(() => getSliceWalletCompositeKeySigner("0x0101")).toThrow()
  })

  test("have their members sign the EIP-712 digest of the hash, under any key that holds them", async () => {
    const key = encodeSliceWalletCompositeKey({
      members: [alice.member],
      threshold: 1
    })
    const hash = keccak256(toHex("hash"))
    const digest = getSliceWalletCompositeKeyDigest({ hash })
    expect(digest).toBe(compositeDigestOf(hash))
    // A wallet member signs it as typed data, and the signature holds.
    const signed = await privateKeyToAccount(
      keccak256(toHex("alice"))
    ).signTypedData(getSliceWalletCompositeKeyTypedData({ hash }))
    const verifiesUnder = (under: Hex) =>
      verifySliceWalletCompositeSignature({
        hash,
        key: under,
        signature: encodeSliceWalletCompositeSignature([
          { index: 0, signature: signed }
        ])
      })
    expect(verifiesUnder(key)).toBe(true)
    // The digest names no key: the same member's signature counts under
    // another key that holds it at the same index.
    expect(
      verifiesUnder(
        encodeSliceWalletCompositeKey({
          members: [alice.member, bob.member],
          threshold: 1
        })
      )
    ).toBe(true)
    expect(() =>
      getSliceWalletCompositeKeyDigest({ hash: slice(hash, 1) })
    ).toThrow("32-byte")
  })

  test("encode a signature in ascending index, and read it back", () => {
    const first = "0xaaaa" as Hex
    const second = "0xbbbbbb" as Hex
    const signature = encodeSliceWalletCompositeSignature([
      { index: 3, signature: second },
      { index: 1, signature: first }
    ])
    expect(signature).toBe(
      concat(["0x01", "0x0002", first, "0x03", "0x0003", second])
    )
    expect(readSliceWalletCompositeSignature(signature)).toEqual([
      { index: 1, signature: first },
      { index: 3, signature: second }
    ])
    expect(() => encodeSliceWalletCompositeSignature([])).toThrow()
    expect(() =>
      encodeSliceWalletCompositeSignature([
        { index: 1, signature: first },
        { index: 1, signature: second }
      ])
    ).toThrow("once")
    expect(() =>
      encodeSliceWalletCompositeSignature([{ index: 255, signature: first }])
    ).toThrow("0 to 254")
    expect(() =>
      encodeSliceWalletCompositeSignature([
        { index: 0, signature: `0x${"11".repeat(65_536)}` }
      ])
    ).toThrow("65,535")
    // Entries out of order, repeated or cut short are no signature.
    for (const bad of [
      concat(["0x03", "0x0002", first, "0x01", "0x0002", first]),
      concat(["0x01", "0x0002", first, "0x01", "0x0002", first]),
      concat(["0x01", "0x0003", first]),
      "0x0100"
    ] as Hex[])
      expect(() => readSliceWalletCompositeSignature(bad)).toThrow()
  })

  test("verify each member by its kind: an address, a leanSPHINCS key and a passkey", async () => {
    const key = await passkey()
    const composite = encodeSliceWalletCompositeKey({
      members: [alice.member, lean.member, key.member],
      threshold: 2
    })
    const hash = keccak256(toHex("approved"))
    const digest = getSliceWalletCompositeKeyDigest({ hash })
    const signatures = {
      alice: await alice.sign(digest),
      lean: lean.sign(digest),
      passkey: await key.sign(digest)
    }
    const verifies = (
      entries: Parameters<typeof encodeSliceWalletCompositeSignature>[0],
      input: { hash?: Hex; idOrigin?: string } = { idOrigin }
    ) =>
      verifySliceWalletCompositeSignature({
        hash: input.hash ?? hash,
        ...(input.idOrigin === undefined ? {} : { idOrigin: input.idOrigin }),
        key: composite,
        signature: encodeSliceWalletCompositeSignature(entries)
      })
    // A recovery code's pair, an address and a leanSPHINCS key.
    expect(
      verifies([
        { index: 0, signature: signatures.alice },
        { index: 1, signature: signatures.lean }
      ])
    ).toBe(true)
    // A passkey guardian's pair, a passkey and a leanSPHINCS key.
    expect(
      verifies([
        { index: 1, signature: signatures.lean },
        { index: 2, signature: signatures.passkey }
      ])
    ).toBe(true)
    // An address's signature as EIP-2098 writes it holds too.
    expect(
      verifies([
        {
          index: 0,
          signature: serializeCompactSignature(
            signatureToCompactSignature(parseSignature(signatures.alice))
          )
        },
        { index: 1, signature: signatures.lean }
      ])
    ).toBe(true)
    // Fewer or more members than the threshold, or another hash.
    expect(verifies([{ index: 0, signature: signatures.alice }])).toBe(false)
    expect(
      verifies([
        { index: 0, signature: signatures.alice },
        { index: 1, signature: signatures.lean },
        { index: 2, signature: signatures.passkey }
      ])
    ).toBe(false)
    expect(
      verifies(
        [
          { index: 0, signature: signatures.alice },
          { index: 1, signature: signatures.lean }
        ],
        { hash: keccak256(toHex("another")), idOrigin }
      )
    ).toBe(false)
    // A signature put under another member, or a member past the last.
    expect(
      verifies([
        { index: 0, signature: signatures.lean },
        { index: 1, signature: signatures.alice }
      ])
    ).toBe(false)
    expect(
      verifies([
        { index: 0, signature: signatures.alice },
        { index: 3, signature: signatures.lean }
      ])
    ).toBe(false)
    // An address's `v` must be 27 or 28, as ecrecover takes it.
    expect(
      verifies([
        {
          index: 0,
          signature: concat([
            slice(signatures.alice, 0, 64),
            toHex(Number(BigInt(slice(signatures.alice, 64))) - 27, { size: 1 })
          ])
        },
        { index: 1, signature: signatures.lean }
      ])
    ).toBe(false)
    // A passkey is checked only at an origin, and only at its own.
    expect(
      verifies(
        [
          { index: 1, signature: signatures.lean },
          { index: 2, signature: signatures.passkey }
        ],
        {}
      )
    ).toBe(false)
    expect(
      verifies(
        [
          { index: 1, signature: signatures.lean },
          { index: 2, signature: signatures.passkey }
        ],
        { idOrigin: "https://evil.example" }
      )
    ).toBe(false)
    // Bytes that are no signature verify nothing.
    expect(
      verifySliceWalletCompositeSignature({
        hash,
        idOrigin,
        key: composite,
        signature: "0x0100"
      })
    ).toBe(false)
  })

  test("verify a member that is a composite key itself, and refuse unknown verifiers", async () => {
    const inner = encodeSliceWalletCompositeKey({
      members: [bob.member, lean.member],
      threshold: 2
    })
    const unknown = concat([
      `0x${"ee".repeat(20)}`,
      "0x1234"
    ]).toLowerCase() as Hex
    const outer = encodeSliceWalletCompositeKey({
      members: [getSliceWalletCompositeKeySigner(inner), alice.member, unknown],
      threshold: 1
    })
    const hash = keccak256(toHex("nested"))
    const digest = getSliceWalletCompositeKeyDigest({ hash })
    // The inner key signs the outer digest as its own hash.
    const innerDigest = getSliceWalletCompositeKeyDigest({ hash: digest })
    const innerSignature = encodeSliceWalletCompositeSignature([
      { index: 0, signature: await bob.sign(innerDigest) },
      { index: 1, signature: lean.sign(innerDigest) }
    ])
    const verifies = (index: number, signature: Hex) =>
      verifySliceWalletCompositeSignature({
        hash,
        key: outer,
        signature: encodeSliceWalletCompositeSignature([{ index, signature }])
      })
    expect(verifies(0, innerSignature)).toBe(true)
    expect(verifies(1, await alice.sign(digest))).toBe(true)
    // The inner key's members signing the outer digest directly don't.
    expect(
      verifies(
        0,
        encodeSliceWalletCompositeSignature([
          { index: 0, signature: await bob.sign(digest) },
          { index: 1, signature: lean.sign(digest) }
        ])
      )
    ).toBe(false)
    // A verifier no deployment names checks nothing.
    expect(verifies(2, "0x00")).toBe(false)
  })
})
