import { describe, expect, it, mock } from "bun:test"
import {
  createPublicClient,
  custom,
  decodeAbiParameters,
  getAddress,
  type Hex,
  keccak256,
  size,
  toHex
} from "viem"
import { anvil, base } from "viem/chains"
import { readSliceWalletRoot } from "./protocol/authorization"
import { resolveSliceWalletDeployment } from "./protocol/kernel"
import { sliceWalletLeanSphincsSignatureBytes } from "./protocol/leanSphincs"
import { getSliceWalletOwnerId } from "./protocol/ownerKey"
import { testOwnerKey } from "./protocol/test/testOwnerKey"
import { readSliceWalletKeyApproval } from "./protocol/weightedApproval"
import {
  decodeSliceWalletRootApproval,
  encodeSliceWalletRootApproval,
  encodeSliceWalletRootInstallData,
  getSliceWalletRootApprovalHash,
  getSliceWalletRootInstallHash,
  sliceWalletRootCreationSalt,
  verifySliceWalletRootApproval
} from "./protocol/weightedRoot"
import {
  createSliceWalletLocalRootSigner,
  createSliceWalletRootValidator,
  getSliceWalletRootDummySignature,
  sliceWalletWebAuthnDummySignature
} from "./rootValidator"
import { createRootChain } from "./test/rootChain"
import { createTestOwner, testOwnerSigner } from "./test/testOwner"

const account = "0x1000000000000000000000000000000000000001" as const

/** An owner's key: a passkey's, then a leanSPHINCS key. */
const publicKey = testOwnerKey(
  "0x04000000000000000000000000000000000000000000000000000000000000007b00000000000000000000000000000000000000000000000000000000000001c8"
)

describe("Slice wallet root validator state", () => {
  it("uses Slice ID's origin and RP data in a WebAuthn signer's stub assertion", () => {
    const parameters = [
      { name: "authenticatorData", type: "bytes" },
      { name: "clientDataJSON", type: "string" },
      { name: "responseTypeLocation", type: "uint256" },
      { name: "r", type: "uint256" },
      { name: "s", type: "uint256" },
      { name: "usePrecompiled", type: "bool" }
    ] as const
    const [authData, clientData] = decodeAbiParameters(
      parameters,
      sliceWalletWebAuthnDummySignature
    )

    expect(authData).toStartWith(
      "0x13085a59125258551c2c6c1a9a2dfe55b47f15da2771433e9280f0083916e2a4"
    )
    expect(clientData).toContain('"origin":"https://id.slice.so"')
    // An embedded prompt's client data, with Chrome's extra key: the
    // authenticator signs no more than its operation was estimated with.
    expect(clientData).toContain('"crossOrigin":true,"topOrigin":')
    expect(clientData).toContain('"other_keys_can_be_added_here"')
  })

  it("estimates the root with one approval as long as an owner's, by no key a root holds", () => {
    for (const [chainId, origin, rpIdHash] of [
      [
        base.id,
        "https://id.slice.so",
        "0x13085a59125258551c2c6c1a9a2dfe55b47f15da2771433e9280f0083916e2a4"
      ],
      [
        anvil.id,
        "http://localhost",
        "0x49960de5880e8c687434170f6476605b8fe4aeb9a28632c7995cf3ba831d9763"
      ]
    ] as const) {
      // An owner's real approval at its largest: its passkey's assertion in
      // Slice ID's dialog embedded on a site with a 64-character origin,
      // with the key Chrome adds to some assertions, then its leanSPHINCS
      // key's signature.
      const real = encodeSliceWalletRootApproval({
        assertion: {
          authenticatorData: `${rpIdHash}1d00000000`,
          clientDataJSON: `{"type":"webauthn.get","challenge":"${"A".repeat(43)}","origin":"${origin}","crossOrigin":true,"topOrigin":"https://${"0".repeat(56)}","other_keys_can_be_added_here":"do not compare clientDataJSON against a template. See https://goo.gl/yabPex"}`,
          r: 1n,
          s: 1n
        },
        challenge: `0x${"00".repeat(32)}`,
        leanSphincsSignature: `0x${"ff".repeat(sliceWalletLeanSphincsSignatureBytes)}`,
        publicKey
      })
      const stub = getSliceWalletRootDummySignature(chainId)
      expect(size(stub)).toBe(size(real))
      // One approval, by a signer no root holds and at no verifier, with no
      // zero byte in its signer or signature: its call data costs what the
      // real approval's does.
      const { signature, signer } = readSliceWalletKeyApproval(stub)
      expect(signer).toBe(
        `0x${"ff".repeat(size(readSliceWalletKeyApproval(real).signer))}`
      )
      expect(signature).toBe(`0x${"ff".repeat(size(signature))}`)
    }
  })

  it("reads the root's install hash and which named owners it holds in one call, and none without code", async () => {
    const other = testOwnerKey(
      `0x04${"00".repeat(31)}2a${"00".repeat(31)}2b`,
      "another owner"
    )
    const owner = getAddress(getSliceWalletOwnerId(publicKey))
    const stranger = getAddress(getSliceWalletOwnerId(other))
    const salt = `0x${"5a".repeat(32)}` as const
    const held = createRootChain({
      account,
      state: { deployed: true, owners: [publicKey], salt }
    })
    expect(
      await readSliceWalletRoot({
        account,
        chainId: 8453,
        client: held.client,
        owners: [owner, stranger]
      })
    ).toEqual({
      installHash: keccak256(
        encodeSliceWalletRootInstallData({ owners: [{ publicKey }], salt })
      ),
      owners: [owner],
      signers: [owner]
    })
    expect(held.requests).toEqual(["eth_call"])
    // Kernel's root another validation, or no code: no owner, no install.
    for (const state of [
      { deployed: true, owners: "other" },
      { deployed: false, owners: [publicKey] }
    ] as const)
      expect(
        await readSliceWalletRoot({
          account,
          chainId: 8453,
          client: createRootChain({ account, state }).client,
          owners: [owner]
        })
      ).toEqual({ installHash: null, owners: [], signers: [] })
  })

  it("names an owner a signer only while its weight alone reaches the threshold", async () => {
    const owner = getAddress(getSliceWalletOwnerId(publicKey))
    const read = (threshold: number) =>
      readSliceWalletRoot({
        account,
        chainId: 8453,
        client: createRootChain({
          account,
          state: { deployed: true, owners: [publicKey], threshold }
        }).client,
        owners: [owner]
      })
    expect(await read(1)).toMatchObject({ owners: [owner], signers: [owner] })
    // At a threshold above its weight it is still an owner, but can't sign
    // for the account alone.
    expect(await read(2)).toMatchObject({ owners: [owner], signers: [] })
  })

  it("signs a held owner's root approval under the chain's install hash, or its creation's without code", async () => {
    const owner = await createTestOwner()
    const salt = `0x${"5a".repeat(32)}` as const
    const sign = testOwnerSigner(owner)
    const validator = resolveSliceWalletDeployment({
      chainId: 8453
    }).rootValidator
    const userOperation = {
      callData: "0x" as Hex,
      callGasLimit: 1n,
      maxFeePerGas: 1n,
      maxPriorityFeePerGas: 1n,
      nonce: 0n,
      preVerificationGas: 1n,
      sender: account,
      signature: "0x" as Hex,
      verificationGasLimit: 1n
    }
    const hash = keccak256(toHex("Kernel's hash"))
    for (const [deployed, installHash] of [
      [
        true,
        getSliceWalletRootInstallHash({
          owners: [{ publicKey: owner.publicKey }],
          salt
        })
      ],
      [
        false,
        getSliceWalletRootInstallHash({
          owners: [{ publicKey: owner.publicKey }],
          salt: sliceWalletRootCreationSalt
        })
      ]
    ] as const) {
      const approval = await createSliceWalletLocalRootSigner({
        chainId: 8453,
        client: createRootChain({
          account,
          state: { deployed, owners: [owner.publicKey], salt }
        }).client,
        publicKey: owner.publicKey,
        sign
      })(hash, "user_operation", { purpose: "user_operation", userOperation })
      // One approval, the owner's, which names its key.
      expect(decodeSliceWalletRootApproval(approval).publicKey).toBe(
        owner.publicKey.toLowerCase() as Hex
      )
      expect(
        verifySliceWalletRootApproval({
          approval,
          hash: getSliceWalletRootApprovalHash({
            chainId: 8453,
            hash,
            installHash,
            nonce: userOperation.nonce,
            validator
          }),
          idOrigin: "https://id.slice.so",
          publicKey: owner.publicKey
        })
      ).toBe(true)
    }
  })

  it("signs under a given install hash without reading the chain, and Kernel's typed data as a message approval", async () => {
    const owner = await createTestOwner()
    const installHash = getSliceWalletRootInstallHash({
      owners: [{ publicKey: owner.publicKey }],
      salt: `0x${"6b".repeat(32)}`
    })
    const validator = resolveSliceWalletDeployment({
      chainId: 8453
    }).rootValidator
    const signer = createSliceWalletLocalRootSigner({
      chainId: 8453,
      // Any read would fail.
      client: createPublicClient({
        chain: base,
        transport: custom({
          request: async ({ method }) => {
            throw new Error(`Unexpected method: ${method}.`)
          }
        })
      }),
      publicKey: owner.publicKey,
      rootInstallHash: installHash,
      sign: testOwnerSigner(owner)
    })
    const hash = keccak256(toHex("Kernel's hash"))
    const verifies = (approval: Hex, nonce?: bigint) =>
      verifySliceWalletRootApproval({
        approval,
        hash: getSliceWalletRootApprovalHash({
          chainId: 8453,
          hash,
          installHash,
          ...(nonce === undefined ? {} : { nonce }),
          validator
        }),
        idOrigin: "https://id.slice.so",
        publicKey: owner.publicKey
      })
    const nonce = 7n
    const userOperation = {
      callData: "0x" as Hex,
      callGasLimit: 1n,
      maxFeePerGas: 1n,
      maxPriorityFeePerGas: 1n,
      nonce,
      preVerificationGas: 1n,
      sender: account,
      verificationGasLimit: 1n
    }
    expect(
      verifies(
        await signer(hash, "user_operation", {
          purpose: "user_operation",
          userOperation
        }),
        nonce
      )
    ).toBe(true)
    const typedData = {
      domain: { chainId: 8453, verifyingContract: account },
      message: { hash },
      primaryType: "Kernel",
      types: { Kernel: [{ name: "hash", type: "bytes32" }] }
    }
    expect(
      verifies(
        await signer(hash, "typed_data", { purpose: "typed_data", typedData })
      )
    ).toBe(true)
    await expect(
      signer(hash, "typed_data", {
        purpose: "typed_data",
        typedData: { ...typedData, domain: { chainId: 8453 } }
      })
    ).rejects.toThrow("The root request does not name its account.")
  })

  it("runs the malicious-transport drill before invoking the root signer", async () => {
    const rootSigner = mock(async () => "0x1234" as const)
    const validator = createSliceWalletRootValidator({
      chainId: base.id,
      credential: { credentialIdHash: `0x${"11".repeat(32)}`, publicKey },
      rootSigner
    })

    await expect(
      validator.signHash(`0x${"11".repeat(32)}`, {
        purpose: "user_operation",
        userOperation: {
          callData: "0x",
          callGasLimit: 3_000_001n,
          maxFeePerGas: 1n,
          maxPriorityFeePerGas: 1n,
          nonce: 0n,
          preVerificationGas: 1n,
          sender: account,
          signature: "0x",
          verificationGasLimit: 1n
        }
      })
    ).rejects.toThrow("gas safety envelope")
    expect(rootSigner).not.toHaveBeenCalled()
  })
})
