import { describe, expect, test } from "bun:test"
import {
  type Address,
  concat,
  encodeAbiParameters,
  type Hex,
  hashTypedData,
  keccak256,
  maxUint256,
  numberToHex,
  size,
  slice,
  stringToHex,
  type TypedDataDefinition,
  toPrefixedMessage,
  zeroAddress,
  zeroHash
} from "viem"
import { privateKeyToAccount } from "viem/accounts"
import { anvil, base } from "viem/chains"
import {
  signKernelMessage,
  signKernelPermissionTypedData,
  signKernelTypedData
} from "./kernel/signatures"
import { getSliceWalletCompositeKeyDigest } from "./protocol/compositeKey"
import { sliceWalletKernelAddresses } from "./protocol/constants"
import { getKernelDomain } from "./protocol/kernel"
import {
  encodeKernelTypedDataSignTail,
  getKernelTypedDataSignHash,
  readKernelTypedDataSignTail
} from "./protocol/kernel/typedDataSign"
import type { SliceKernelValidator } from "./protocol/types/kernel"
import {
  encodeSliceWalletRootApproval,
  getSliceWalletRootInstallHash,
  getSliceWalletRootMessageApprovalHash,
  sliceWalletRootCreationSalt
} from "./protocol/weightedRoot"
import { createSliceWalletRegisteredKernelAccount } from "./rootValidator"
import {
  parseSliceWalletAccountSignature,
  readSliceWalletRootSignatureKey,
  verifySliceWalletRootSignature
} from "./server"
import { assertTestPasskey } from "./test/passkeyApproval"
import { createRootChain } from "./test/rootChain"
import { createTestOwner } from "./test/testOwner"

/** Local development's chain, where the manifest names the bootstrap factory. */
const localChain = {
  ...anvil,
  contracts: { multicall3: base.contracts.multicall3 }
} as const
const chainId = localChain.id
const idOrigin = "https://id.slice.so"
const token = "0x0000000000000000000000000000000000070ce4" as const
const spender = "0x0000000000000000000000000000000005be4de7" as const
const verifier = "0x3333333333333333333333333333333333333333" as const

const permitType =
  "Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)"

/**
 * A token permit, the typed data the contract tests have Kernel check
 * (`DenySignaturePolicyKernel.t.sol`): its type names itself first, so the
 * tail describes it in implicit mode.
 */
const permitOf = (owner: Address) =>
  ({
    domain: {
      chainId,
      name: "USD Coin",
      verifyingContract: token,
      version: "2"
    },
    message: {
      deadline: maxUint256,
      nonce: 0n,
      owner,
      spender,
      value: maxUint256
    },
    primaryType: "Permit",
    types: {
      Permit: [
        { name: "owner", type: "address" },
        { name: "spender", type: "address" },
        { name: "value", type: "uint256" },
        { name: "nonce", type: "uint256" },
        { name: "deadline", type: "uint256" }
      ]
    }
  }) as const

/**
 * A grant: it nests `AudienceScope`, which sorts before `Delegation`, so the
 * tail names its type (explicit mode). Its domain is another chain's than
 * the one the account signs on.
 */
const grantOf = (issuer: Address) =>
  ({
    domain: {
      chainId: 1,
      name: "ERC-8128 Delegation",
      verifyingContract: verifier,
      version: "1"
    },
    message: {
      audienceScopes: [{ audience: "https://api.example", scopes: ["base"] }],
      issuer: `eip155:1:${issuer}`
    },
    primaryType: "Delegation",
    types: {
      AudienceScope: [
        { name: "audience", type: "string" },
        { name: "scopes", type: "string[]" }
      ],
      Delegation: [
        { name: "issuer", type: "string" },
        { name: "audienceScopes", type: "AudienceScope[]" }
      ]
    }
  }) as const

const validatorOf = (
  signHash: SliceKernelValidator["signHash"]
): SliceKernelValidator => ({
  address: "0x2222222222222222222222222222222222222222",
  getEnableData: async () => "0x",
  getStubSignature: async () => "0x",
  signHash
})

/** `hex` with the byte at `index` inverted. */
const invert = (hex: Hex, index: number): Hex => {
  const at = 2 + index * 2
  const byte = (Number.parseInt(hex.slice(at, at + 2), 16) ^ 0xff)
    .toString(16)
    .padStart(2, "0")
  return `${hex.slice(0, at)}${byte}${hex.slice(at + 2)}` as Hex
}

/** A root owner, its account, and the root's own signer for it. */
const createFixture = async () => {
  // Owners: each a passkey and its leanSPHINCS key.
  const rootKey = await createTestOwner()
  const otherKey = await createTestOwner()
  const credential = {
    credentialIdHash: `0x${"aa".repeat(32)}`,
    publicKey: rootKey.publicKey
  } as const
  /** The root's install hash: the passkey the account was created with. */
  const installHash = getSliceWalletRootInstallHash({
    owners: [credential],
    salt: sliceWalletRootCreationSalt
  })
  /**
   * The root owner's packed approval of Kernel's `hash` as a message, under
   * the root's install hash, as WeightedValidator takes it: both of its
   * keys sign the same hash. `key` signs in its place, under its name.
   */
  const approveOver = async (
    hash: Hex,
    {
      key = rootKey,
      origin = idOrigin,
      topOrigin,
      under = installHash
    }: {
      key?: typeof rootKey
      origin?: string
      topOrigin?: string
      under?: Hex
    } = {}
  ) => {
    const challenge = getSliceWalletCompositeKeyDigest({
      hash: getSliceWalletRootMessageApprovalHash({
        hash,
        installHash: under,
        validator: sliceWalletKernelAddresses.weightedValidator
      })
    })
    return encodeSliceWalletRootApproval({
      assertion: await assertTestPasskey({
        challenge,
        key: key.key,
        origin,
        ...(topOrigin === undefined ? {} : { topOrigin })
      }),
      challenge,
      leanSphincsSignature: key.signLeanSphincs(challenge),
      publicKey: credential.publicKey
    })
  }
  const createAccount = ({
    chain = localChain,
    deployed = true,
    key,
    origin,
    topOrigin
  }: {
    chain?: typeof localChain | typeof base
    deployed?: boolean
    key?: typeof rootKey
    origin?: string
    topOrigin?: string
  } = {}) =>
    createSliceWalletRegisteredKernelAccount({
      chainId: chain.id,
      client: createRootChain({
        account: zeroAddress,
        chain,
        state: { deployed, owners: [credential.publicKey] }
      }).client,
      credential,
      rootSigner: (hash) =>
        approveOver(hash, {
          ...(key === undefined ? {} : { key }),
          ...(origin === undefined ? {} : { origin }),
          ...(topOrigin === undefined ? {} : { topOrigin })
        })
    })
  const root = await createAccount()
  const account = root.address
  const permit = permitOf(account)
  const hash = hashTypedData(permit)
  const signature = await root.signTypedData(permit)
  const tail = readKernelTypedDataSignTail(signature)
  if (tail === null) throw new Error("Expected a TypedDataSign tail.")
  const { signature: _rootSignature, ...contents } = tail
  const verify = (
    given: Partial<Parameters<typeof verifySliceWalletRootSignature>[0]> = {}
  ) =>
    verifySliceWalletRootSignature({
      account,
      chainId,
      installHash,
      hash,
      idOrigin,
      publicKey: credential.publicKey,
      signature,
      ...given
    })
  return {
    account,
    approveOver,
    installHash,
    contents,
    createAccount,
    hash,
    otherKey,
    permit,
    publicKey: credential.publicKey,
    root,
    signature,
    /** The hash the passkey signed for `permit`. */
    signed: getKernelTypedDataSignHash({ account, chainId, ...contents }),
    verify
  }
}

describe("a root's typed-data signature, checked with no chain", () => {
  test("verifies for the passkey that signed, in both contents modes", async () => {
    const { account, installHash, publicKey, root, signature, verify } =
      await createFixture()
    expect(verify()).toBe(true)
    expect(readKernelTypedDataSignTail(signature)).toMatchObject({
      contentsName: "Permit",
      contentsType: permitType
    })

    const grant = grantOf(account)
    const grantSignature = await root.signTypedData(grant)
    expect(
      verifySliceWalletRootSignature({
        account,
        chainId,
        installHash,
        hash: hashTypedData(grant),
        idOrigin,
        publicKey,
        signature: grantSignature
      })
    ).toBe(true)
    // Explicit mode: the types sorted by name, then the contents' name.
    const grantType =
      "AudienceScope(string audience,string[] scopes)Delegation(string issuer,AudienceScope[] audienceScopes)"
    expect(readKernelTypedDataSignTail(grantSignature)).toMatchObject({
      contentsName: "Delegation",
      contentsType: grantType
    })
    expect(
      grantSignature.endsWith(
        concat([
          stringToHex(`${grantType}Delegation`),
          numberToHex(grantType.length + 10, { size: 2 })
        ]).slice(2)
      )
    ).toBe(true)
    // The same bytes in another hex case are the same signature and account.
    expect(verify({ signature: `0x${signature.slice(2).toUpperCase()}` })).toBe(
      true
    )
    expect(verify({ account: account.toLowerCase() as Address })).toBe(true)
  })

  test("the signer signs the hash the verifier rebuilds, the one of the typed data it shows", async () => {
    const { account } = await createFixture()
    const permit = permitOf(account)
    const grant = grantOf(account)
    for (const { asked, source } of [
      { asked: hashTypedData(permit), source: permit },
      { asked: hashTypedData(grant), source: grant }
    ]) {
      const seen: { hash: Hex; shown: Hex }[] = []
      const signature = await signKernelTypedData({
        account,
        chainId,
        source,
        validator: validatorOf(async (hash, context) => {
          if (context.purpose !== "typed_data")
            throw new Error("Expected typed data.")
          seen.push({
            hash,
            shown: hashTypedData(
              context.typedData as Parameters<typeof hashTypedData>[0]
            )
          })
          return "0x1234"
        })
      })
      const tail = readKernelTypedDataSignTail(signature)
      if (tail === null) throw new Error("Expected a TypedDataSign tail.")
      const { signature: rootSignature, ...contents } = tail
      expect(rootSignature).toBe("0x001234")
      const rebuilt = getKernelTypedDataSignHash({
        account,
        chainId,
        ...contents
      })
      expect(seen).toEqual([{ hash: rebuilt, shown: rebuilt }])
      expect(
        keccak256(
          concat(["0x1901", contents.appDomainSeparator, contents.contents])
        )
      ).toBe(asked)
    }
  })

  test("the hash is the one the contract tests have Kernel check", async () => {
    const { account, contents, signed } = await createFixture()
    // `DenySignaturePolicyKernel.t.sol`, `_message`: the `TypedDataSign` form.
    expect(signed).toBe(
      keccak256(
        concat([
          "0x1901",
          contents.appDomainSeparator,
          keccak256(
            encodeAbiParameters(
              [
                { type: "bytes32" },
                { type: "bytes32" },
                { type: "bytes32" },
                { type: "bytes32" },
                { type: "uint256" },
                { type: "address" },
                { type: "bytes32" }
              ],
              [
                keccak256(
                  stringToHex(
                    `TypedDataSign(Permit contents,string name,string version,uint256 chainId,address verifyingContract,bytes32 salt)${permitType}`
                  )
                ),
                contents.contents,
                keccak256(stringToHex("Kernel")),
                keccak256(stringToHex("0.4.0")),
                BigInt(chainId),
                account,
                zeroHash
              ]
            )
          )
        ])
      )
    )
  })

  test("reads the SDK's pinned typed-data layout, whose inner bytes are no assertion", () => {
    // `kernel/adapter.test.ts`: the root's signature of `Example(uint256 value)`
    // for 0x1111…1111 on Base, around a placeholder for the assertion.
    const pinned =
      "0x0012346b5840a7962d8ffb33edb6b3d1b825957db9afda0847f1446173b1c293aedbad533e2bbe16dfdb1a34f01f55af12def73590188bf92bf338ce00e2b30a6607af4578616d706c652875696e743235362076616c7565290016"
    expect(readKernelTypedDataSignTail(pinned)).toEqual({
      appDomainSeparator:
        "0x6b5840a7962d8ffb33edb6b3d1b825957db9afda0847f1446173b1c293aedbad",
      contents:
        "0x533e2bbe16dfdb1a34f01f55af12def73590188bf92bf338ce00e2b30a6607af",
      contentsName: "Example",
      contentsType: "Example(uint256 value)",
      signature: "0x001234"
    })
    expect(
      verifySliceWalletRootSignature({
        account: "0x1111111111111111111111111111111111111111",
        chainId: base.id,
        installHash: zeroHash,
        hash: keccak256(
          concat([
            "0x1901",
            "0x6b5840a7962d8ffb33edb6b3d1b825957db9afda0847f1446173b1c293aedbad",
            "0x533e2bbe16dfdb1a34f01f55af12def73590188bf92bf338ce00e2b30a6607af"
          ])
        ),
        idOrigin,
        // An owner's key: a passkey's, then a leanSPHINCS key.
        publicKey: `0x04${"11".repeat(64)}${"22".repeat(32)}`,
        signature: pinned
      })
    ).toBe(false)
  })

  test("an undeployed account's signature is the same, inside an ERC-6492 wrapper the caller takes off", async () => {
    const { installHash, createAccount, publicKey } = await createFixture()
    for (const chain of [localChain, base]) {
      const undeployed = await createAccount({ chain, deployed: false })
      const account = undeployed.address
      const permit = permitOf(account)
      const given = {
        account,
        chainId: chain.id,
        installHash,
        hash: hashTypedData(permit),
        idOrigin,
        publicKey
      }
      const wrapped = await undeployed.signTypedData(permit)
      expect(wrapped.endsWith("6492".repeat(16))).toBe(true)
      expect(
        verifySliceWalletRootSignature({ ...given, signature: wrapped })
      ).toBe(false)

      const read = parseSliceWalletAccountSignature({
        account,
        signature: wrapped
      })
      if (read === null) throw new Error("Expected a root signature.")
      expect(read.startsWith("0x00")).toBe(true)
      expect(
        verifySliceWalletRootSignature({ ...given, signature: read })
      ).toBe(true)

      // A deployed account's is the bare signature, in the same layout.
      const deployed = await createAccount({ chain })
      const bare = await deployed.signTypedData(permit)
      expect(
        parseSliceWalletAccountSignature({ account, signature: bare })
      ).toBe(bare)
      expect(
        verifySliceWalletRootSignature({ ...given, signature: bare })
      ).toBe(true)
      const tailOf = (signature: Hex) => {
        const { signature: _signature, ...tail } =
          readKernelTypedDataSignTail(signature) ?? {}
        return tail
      }
      expect(tailOf(read)).toEqual(tailOf(bare))
    }
  })

  test("refuses another key, account, chain, digest, origin or install hash", async () => {
    const { account, createAccount, otherKey, permit, publicKey, verify } =
      await createFixture()
    expect(verify({ publicKey: otherKey.publicKey })).toBe(false)
    // The same owner under another salt is another install.
    expect(
      verify({
        installHash: getSliceWalletRootInstallHash({
          owners: [{ publicKey }],
          salt: `0x${"5a".repeat(32)}`
        })
      })
    ).toBe(false)
    expect(
      verify({ account: "0x1111111111111111111111111111111111111111" })
    ).toBe(false)
    expect(verify({ chainId: base.id })).toBe(false)
    expect(verify({ hash: hashTypedData(grantOf(account)) })).toBe(false)
    expect(verify({ hash: invert(hashTypedData(permit), 31) })).toBe(false)
    expect(verify({ idOrigin: "https://id.example" })).toBe(false)
    // Signed by another key, or at another origin, for the same account.
    for (const signer of [
      await createAccount({ key: otherKey }),
      await createAccount({ origin: "https://id.example" })
    ]) {
      expect(signer.address).toBe(account)
      expect(verify({ signature: await signer.signTypedData(permit) })).toBe(
        false
      )
    }
  })

  test("refuses a permission's, a validator's and a message's signature", async () => {
    const { account, approveOver, contents, hash, permit, signed, verify } =
      await createFixture()
    const tail = encodeKernelTypedDataSignTail(contents)
    const assertion = await approveOver(signed)
    expect(verify({ signature: concat(["0x00", assertion, tail]) })).toBe(true)

    // The same passkey as a permission's signer: only the kind differs.
    const key = privateKeyToAccount(`0x${"66".repeat(32)}`)
    const permitted = await signKernelPermissionTypedData({
      account,
      chainId,
      permission: {
        id: "0x12345678",
        policies: [],
        signer: {
          account: {
            ...key,
            signMessage: async ({ message }) => {
              if (
                typeof message === "string" ||
                typeof message.raw !== "string"
              )
                throw new Error("Expected a raw hash.")
              expect(message.raw).toBe(signed)
              return approveOver(message.raw)
            }
          },
          address: key.address,
          data: "0x",
          stubSignature: "0x1234"
        }
      },
      source: permit
    })
    expect(permitted.startsWith("0x0212345678")).toBe(true)
    expect(verify({ signature: permitted })).toBe(false)
    expect(
      verify({ signature: concat(["0x02", "0x12345678", assertion, tail]) })
    ).toBe(false)
    expect(
      verify({ signature: concat(["0x01", verifier, assertion, tail]) })
    ).toBe(false)
    expect(verify({ signature: concat(["0x01", assertion, tail]) })).toBe(false)

    // The root's signature of the same hash as a message: Kernel's
    // `PersonalSign`, which has no tail, and none makes it typed data's.
    const personalSign = hashTypedData({
      domain: getKernelDomain({ account, chainId }),
      message: { prefixed: toPrefixedMessage({ raw: hash }) },
      primaryType: "PersonalSign",
      types: { PersonalSign: [{ name: "prefixed", type: "bytes" }] }
    })
    const message = await signKernelMessage({
      account,
      chainId,
      message: { raw: hash },
      validator: validatorOf(async (challenge) => {
        expect(challenge).toBe(personalSign)
        return approveOver(challenge)
      })
    })
    expect(verify({ signature: message })).toBe(false)
    expect(verify({ signature: concat([message, tail]) })).toBe(false)
  })

  test("refuses a TypedDataSign signed for every chain", async () => {
    const { account, approveOver, contents, permit, verify } =
      await createFixture()
    // Kernel also takes, in this layout, a `TypedDataSign` without the chain
    // id (`DenySignaturePolicyKernel.t.sol`, `ReplayableTypedDataSign`). The
    // root signer writes none.
    const replayable = hashTypedData({
      domain: permit.domain,
      message: {
        contents: permit.message,
        name: "Kernel",
        salt: zeroHash,
        verifyingContract: account,
        version: "0.4.0"
      },
      primaryType: "TypedDataSign",
      types: {
        ...permit.types,
        TypedDataSign: [
          { name: "contents", type: "Permit" },
          { name: "name", type: "string" },
          { name: "version", type: "string" },
          { name: "verifyingContract", type: "address" },
          { name: "salt", type: "bytes32" }
        ]
      }
    })
    expect(
      verify({
        signature: concat([
          "0x00",
          await approveOver(replayable),
          encodeKernelTypedDataSignTail(contents)
        ])
      })
    ).toBe(false)
  })

  test("refuses every other spelling of the tail and of the assertion", async () => {
    const { approveOver, contents, signature, signed, verify } =
      await createFixture()
    const assertion = await approveOver(signed)
    const tailOf = (description: string, length = description.length) =>
      concat([
        contents.appDomainSeparator,
        contents.contents,
        stringToHex(description),
        numberToHex(length, { size: 2 })
      ])
    const withTail = (tail: Hex) => concat(["0x00", assertion, tail])
    expect(tailOf(permitType)).toBe(encodeKernelTypedDataSignTail(contents))
    expect(verify({ signature: withTail(tailOf(permitType)) })).toBe(true)

    // Explicit mode where implicit mode names the type: Kernel rebuilds the
    // same hash from it, the signer never writes it.
    expect(verify({ signature: withTail(tailOf(`${permitType}Permit`)) })).toBe(
      false
    )
    // A length that is not the description's.
    for (const length of [permitType.length - 1, permitType.length + 1, 0])
      expect(verify({ signature: withTail(tailOf(permitType, length)) })).toBe(
        false
      )
    // Bytes Kernel's decoder skips after the assertion.
    expect(
      verify({
        signature: concat(["0x00", assertion, zeroHash, tailOf(permitType)])
      })
    ).toBe(false)
    // Truncated and extended, at either end.
    expect(
      verify({ signature: slice(signature, 0, size(signature) - 1) })
    ).toBe(false)
    expect(verify({ signature: slice(signature, 1) })).toBe(false)
    expect(verify({ signature: concat([signature, "0x00"]) })).toBe(false)
    expect(verify({ signature: concat(["0x00", signature]) })).toBe(false)
    expect(verify({ signature: concat([signature, tailOf(permitType)]) })).toBe(
      false
    )
    // No tail, or no assertion.
    expect(verify({ signature: concat(["0x00", assertion]) })).toBe(false)
    expect(verify({ signature: withTail("0x") })).toBe(false)
    expect(verify({ signature: concat(["0x00", tailOf(permitType)]) })).toBe(
      false
    )
    expect(verify({ signature: tailOf(permitType) })).toBe(false)
  })

  test("refuses the signature with any one byte inverted", async () => {
    const { signature, verify } = await createFixture()
    const accepted: number[] = []
    for (let index = 0; index < size(signature); index += 1) {
      if (verify({ signature: invert(signature, index) })) accepted.push(index)
    }
    expect(accepted).toEqual([])
  })

  test("refuses a contents name Kernel refuses, and a tail with no type", async () => {
    const { account, approveOver, contents, root, signed, verify } =
      await createFixture()
    // Kernel takes no name that starts with a lowercase letter.
    const lowercase = {
      ...permitOf(account),
      primaryType: "permit",
      types: { permit: permitOf(account).types.Permit }
    } as const
    const signature = await root.signTypedData(lowercase)
    expect(readKernelTypedDataSignTail(signature)).toBeNull()
    expect(verify({ hash: hashTypedData(lowercase), signature })).toBe(false)

    for (const description of [
      "Permit",
      "(address owner)",
      "Permit)",
      "Per mit(address owner)",
      "Per,mit(address owner)",
      "Permit(address owner)Per(mit",
      "Permit(address owner)\0"
    ]) {
      const tail = concat([
        contents.appDomainSeparator,
        contents.contents,
        stringToHex(description),
        numberToHex(description.length, { size: 2 })
      ])
      expect(readKernelTypedDataSignTail(tail)).toBeNull()
      expect(
        verify({ signature: concat(["0x00", await approveOver(signed), tail]) })
      ).toBe(false)
    }
  })

  test("answers false for malformed input, and never throws", async () => {
    const { verify } = await createFixture()
    const malformed = [
      { signature: "0x" },
      { signature: "0x00" },
      { signature: "0x0" },
      { signature: "00" },
      { signature: "0xzz" },
      { signature: undefined },
      { hash: "0x1234" },
      { hash: `0x${"zz".repeat(32)}` },
      { publicKey: "0x04" },
      { publicKey: `0x02${"11".repeat(32)}` },
      { publicKey: `0x05${"11".repeat(64)}` },
      { account: "0x1234" },
      { account: "not an address" },
      { chainId: 0 },
      { chainId: -1 },
      { chainId: 1.5 },
      { chainId: Number.NaN },
      { idOrigin: "not an origin" },
      { idOrigin: "" },
      { installHash: "0x1234" },
      { installHash: undefined }
    ] as unknown as Parameters<typeof verify>[0][]
    for (const given of malformed) expect(verify(given)).toBe(false)
    expect(verify()).toBe(true)
  })

  test("the signer signs no typed data whose tail would not rebuild the hash it shows", async () => {
    const { account, permit } = await createFixture()
    const domainType = [
      { name: "name", type: "string" },
      { name: "version", type: "string" },
      { name: "chainId", type: "uint256" },
      { name: "verifyingContract", type: "address" }
    ]
    let asked = 0
    const sign = (source: unknown) =>
      signKernelTypedData({
        account,
        chainId,
        source: source as TypedDataDefinition,
        validator: validatorOf(async () => {
          asked += 1
          return "0x1234"
        })
      })
    // Typed data that declares its own domain type, as viem derives it.
    await sign({
      ...permit,
      types: { ...permit.types, EIP712Domain: domainType }
    })
    expect(asked).toBe(1)
    // The chain id as a string hashes as the number, in the shown form and
    // in Kernel's rebuild alike, so it is signed.
    await sign({
      ...permit,
      domain: { ...permit.domain, chainId: String(chainId) },
      types: { ...permit.types, EIP712Domain: domainType }
    })
    expect(asked).toBe(2)
    // With the domain's fields in another order, the tail's separator is not
    // the app's: Kernel would refuse the signature, so the key is not asked
    // for one.
    await expect(
      sign({
        ...permit,
        types: { ...permit.types, EIP712Domain: [...domainType].reverse() }
      })
    ).rejects.toThrow("Kernel cannot check a signature of this typed data.")
    expect(asked).toBe(2)
  })
})

describe("the passkey a root's typed-data signature names", () => {
  test("is the key of its approval, at Slice ID's origin, over the hash asked", async () => {
    const {
      account,
      createAccount,
      hash,
      otherKey,
      permit,
      publicKey,
      signature
    } = await createFixture()
    const read = (
      given: Partial<Parameters<typeof readSliceWalletRootSignatureKey>[0]> = {}
    ) =>
      readSliceWalletRootSignatureKey({ hash, idOrigin, signature, ...given })
    // The passkey's own key: the owner's first 65 bytes.
    expect(read()).toBe(slice(publicKey, 0, 65))
    // Another hash, origin, or layout names none.
    expect(read({ hash: hashTypedData(grantOf(account)) })).toBeNull()
    expect(read({ idOrigin: "https://id.example" })).toBeNull()
    expect(read({ signature: slice(signature, 1) })).toBeNull()
    expect(read({ signature: "0x" })).toBeNull()
    // Made at another origin, it names none.
    const elsewhere = await createAccount({ origin: "https://id.example" })
    expect(
      read({ signature: await elsewhere.signTypedData(permit) })
    ).toBeNull()
    // Made in Slice ID's dialog that another site embeds, it names its key.
    const embedded = await createAccount({ topOrigin: "https://shop.example" })
    expect(read({ signature: await embedded.signTypedData(permit) })).toBe(
      slice(publicKey, 0, 65)
    )
    // It names the key the approval carries; only a chain that took the
    // signature says that key signed it.
    expect(read()).not.toBe(slice(otherKey.publicKey, 0, 65))
  })
})
