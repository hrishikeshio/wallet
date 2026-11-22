import { describe, expect, it, mock } from "bun:test"
import {
  createPublicClient,
  custom,
  decodeAbiParameters,
  getAddress,
  type Hex,
  hexToBytes,
  keccak256,
  size,
  toHex
} from "viem"
import { anvil, base } from "viem/chains"
import { generateSliceWalletP256KeyPair } from "./p256"
import { readSliceWalletRoot } from "./protocol/authorization"
import { resolveSliceWalletDeployment } from "./protocol/kernel"
import { getSliceWalletP256SignerId } from "./protocol/p256Server"
import {
  compressSliceWalletP256PublicKey,
  decodeSliceWalletPasskeyApproval,
  encodeSliceWalletRootInstallData,
  getSliceWalletRootApprovalHash,
  getSliceWalletRootInstallHash,
  getSliceWalletRootMessageApprovalHash,
  sliceWalletRootCreationSalt,
  verifySliceWalletPasskeyApproval
} from "./protocol/weightedRoot"
import {
  createSliceWalletLocalRootSigner,
  createSliceWalletRootValidator,
  getSliceWalletRootDummySignature,
  getSliceWalletWebAuthnDummySignature
} from "./rootValidator"
import { assertTestPasskey } from "./test/passkeyApproval"
import { createRootChain } from "./test/rootChain"

const account = "0x1000000000000000000000000000000000000001" as const
const publicKey =
  "0x04000000000000000000000000000000000000000000000000000000000000007b00000000000000000000000000000000000000000000000000000000000001c8" as const
const p256Order =
  0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n

describe("Slice wallet root validator state", () => {
  it("uses environment-matched origin and RP data in device stub assertions", () => {
    const parameters = [
      { name: "authenticatorData", type: "bytes" },
      { name: "clientDataJSON", type: "string" },
      { name: "responseTypeLocation", type: "uint256" },
      { name: "r", type: "uint256" },
      { name: "s", type: "uint256" },
      { name: "usePrecompiled", type: "bool" }
    ] as const
    const [productionAuthData, productionClientData] = decodeAbiParameters(
      parameters,
      getSliceWalletWebAuthnDummySignature(base.id)
    )
    const [developmentAuthData, developmentClientData] = decodeAbiParameters(
      parameters,
      getSliceWalletWebAuthnDummySignature(anvil.id)
    )

    expect(productionAuthData).toStartWith(
      "0x13085a59125258551c2c6c1a9a2dfe55b47f15da2771433e9280f0083916e2a4"
    )
    expect(productionClientData).toContain('"origin":"https://id.slice.so"')
    expect(developmentAuthData).toStartWith(
      "0x49960de5880e8c687434170f6476605b8fe4aeb9a28632c7995cf3ba831d9763"
    )
    expect(developmentClientData).toContain('"origin":"http://localhost"')
    // An embedded prompt's client data, with Chrome's extra key: the device
    // signs no more than its operation was estimated with.
    for (const clientData of [productionClientData, developmentClientData]) {
      expect(clientData).toContain('"crossOrigin":true,"topOrigin":')
      expect(clientData).toContain('"other_keys_can_be_added_here"')
    }
  })

  it("estimates the root with a packed approval at a real one's size, for the chain's origin", () => {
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
      const stub = decodeSliceWalletPasskeyApproval(
        getSliceWalletRootDummySignature(chainId)
      )
      expect(stub.authenticatorData).toStartWith(rpIdHash)
      expect(hexToBytes(stub.authenticatorData)).toHaveLength(37)
      expect(stub.clientDataTail).toContain(`"origin":"${origin}"`)
      // No smaller than a real one at its largest: Slice ID's dialog embedded
      // on slice.so, with the key Chrome adds to some assertions (331 bytes
      // on Base).
      expect(stub.clientDataTail).toContain('"crossOrigin":true,"topOrigin":')
      expect(stub.clientDataTail).toContain('"other_keys_can_be_added_here"')
      expect(
        size(getSliceWalletRootDummySignature(chainId))
      ).toBeGreaterThanOrEqual(331)
      // A valid key and a low s: the validator verifies it, and it fails.
      expect(stub.publicKey).toStartWith("0x03")
      expect(stub.s <= p256Order / 2n).toBe(true)
    }
  })

  it("reads the root's install hash and which named owners it holds in one call, and none without code", async () => {
    const other = `0x04${"00".repeat(31)}2a${"00".repeat(31)}2b` as const
    const owner = getAddress(getSliceWalletP256SignerId(publicKey))
    const stranger = getAddress(getSliceWalletP256SignerId(other))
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
    const owner = getAddress(getSliceWalletP256SignerId(publicKey))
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

  it("signs a held passkey's root approval under the chain's install hash, or its creation's without code", async () => {
    const keyPair = await generateSliceWalletP256KeyPair()
    const salt = `0x${"5a".repeat(32)}` as const
    const sign = (challenge: Hex) =>
      assertTestPasskey({ challenge, key: keyPair.privateKey })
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
          owners: [{ publicKey: keyPair.publicKeyHex }],
          salt
        })
      ],
      [
        false,
        getSliceWalletRootInstallHash({
          owners: [{ publicKey: keyPair.publicKeyHex }],
          salt: sliceWalletRootCreationSalt
        })
      ]
    ] as const) {
      const approval = await createSliceWalletLocalRootSigner({
        chainId: 8453,
        client: createRootChain({
          account,
          state: { deployed, owners: [keyPair.publicKeyHex], salt }
        }).client,
        publicKey: keyPair.publicKeyHex,
        sign
      })(hash, "user_operation", { purpose: "user_operation", userOperation })
      expect(decodeSliceWalletPasskeyApproval(approval).publicKey).toBe(
        compressSliceWalletP256PublicKey(keyPair.publicKeyHex)
      )
      expect(
        verifySliceWalletPasskeyApproval({
          approval,
          challenge: getSliceWalletRootApprovalHash({
            chainId: 8453,
            hash,
            installHash,
            nonce: userOperation.nonce,
            validator
          }),
          idOrigin: "https://id.slice.so",
          publicKey: keyPair.publicKeyHex
        })
      ).toBe(true)
    }
  })

  it("signs under a given install hash without reading the chain, and Kernel's typed data as a message approval", async () => {
    const keyPair = await generateSliceWalletP256KeyPair()
    const installHash = getSliceWalletRootInstallHash({
      owners: [{ publicKey: keyPair.publicKeyHex }],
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
      publicKey: keyPair.publicKeyHex,
      rootInstallHash: installHash,
      sign: (challenge) =>
        assertTestPasskey({ challenge, key: keyPair.privateKey })
    })
    const hash = keccak256(toHex("Kernel's hash"))
    const verifies = (approval: Hex, challenge: Hex) =>
      verifySliceWalletPasskeyApproval({
        approval,
        challenge,
        idOrigin: "https://id.slice.so",
        publicKey: keyPair.publicKeyHex
      })
    const nonce = 7n
    expect(
      verifies(
        await signer(hash, "user_operation", {
          purpose: "user_operation",
          userOperation: {
            callData: "0x",
            callGasLimit: 1n,
            maxFeePerGas: 1n,
            maxPriorityFeePerGas: 1n,
            nonce,
            preVerificationGas: 1n,
            sender: account,
            verificationGasLimit: 1n
          }
        }),
        getSliceWalletRootApprovalHash({
          chainId: 8453,
          hash,
          installHash,
          nonce,
          validator
        })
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
        await signer(hash, "typed_data", { purpose: "typed_data", typedData }),
        getSliceWalletRootMessageApprovalHash({
          hash,
          installHash,
          validator
        })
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
